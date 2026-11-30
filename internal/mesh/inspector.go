package mesh

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

//go:embed inspector_ui.html
var inspectorIndexHTML []byte

const (
	// DefaultInspectAddr is the loopback-only address for `flarelensd http --inspect`.
	DefaultInspectAddr = "127.0.0.1:4040"
	// DefaultInspectorMaxEntries bounds in-memory captured requests.
	DefaultInspectorMaxEntries = 200
	// MaxCapturedRequestBodyBytes caps buffered request bodies at 1 MiB so webhook HMAC payloads
	// are preserved byte-for-byte while multi-megabyte uploads stream through unbuffered.
	MaxCapturedRequestBodyBytes = 1 << 20
	// MaxCapturedResponseBodyBytes caps buffered response bodies at 256 KiB.
	MaxCapturedResponseBodyBytes = 256 << 10
)

// CapturedRequest represents an HTTP/webhook exchange recorded by the local Funnel proxy.
type CapturedRequest struct {
	ID                string              `json:"id"`
	Seq               uint64              `json:"seq"`
	Timestamp         time.Time           `json:"timestamp"`
	DurationMs        float64             `json:"duration_ms"`
	Method            string              `json:"method"`
	Path              string              `json:"path"`
	RawQuery          string              `json:"raw_query,omitempty"`
	RequestURI        string              `json:"request_uri"`
	Proto             string              `json:"proto"`
	Host              string              `json:"host"`
	RemoteAddr        string              `json:"remote_addr,omitempty"`
	Provider          string              `json:"provider"`
	EventType         string              `json:"event_type,omitempty"`
	DeliveryID        string              `json:"delivery_id,omitempty"`
	SignatureHeader   string              `json:"signature_header,omitempty"`
	RequestHeaders    map[string][]string `json:"request_headers"`
	RequestBody       string              `json:"request_body"`
	RequestBodyBase64 string              `json:"request_body_base64,omitempty"`
	RequestIsBinary   bool                `json:"request_is_binary,omitzero"`
	RequestSize       int64               `json:"request_size"`
	RequestTruncated  bool                `json:"request_truncated,omitzero"`
	Status            int                 `json:"status"`
	StatusText        string              `json:"status_text"`
	ResponseHeaders   map[string][]string `json:"response_headers"`
	ResponseBody      string              `json:"response_body"`
	ResponseSize      int64               `json:"response_size"`
	ResponseTruncated bool                `json:"response_truncated,omitzero"`
	ReplayOf          string              `json:"replay_of,omitempty"`
	ReplayCount       int                 `json:"replay_count,omitzero"`

	rawRequestBody []byte
}

// ReplayOverride allows optional overrides when replaying a captured request from the Inspector UI.
type ReplayOverride struct {
	Method  string            `json:"method,omitempty"`
	Path    string            `json:"path,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    *string           `json:"body,omitempty"`
}

// InspectorConfig configures a local WebhookInspector instance.
type InspectorConfig struct {
	ListenAddr     string // Default: "127.0.0.1:4040"
	AllowAutoPort  bool   // Fall back to 127.0.0.1:4041..4049 if 4040 is busy
	TargetHost     string // Local app host, e.g. "127.0.0.1"
	TargetPort     int    // Local app port, e.g. 3000
	HostHeaderMode string // "rewrite", "preserve", or custom host
	MaxEntries     int    // Default: 200
	LogOut         io.Writer
}

// InspectorTunnelInfo describes the active tunnel attached to the inspector.
type InspectorTunnelInfo struct {
	PublicURL string `json:"public_url"`
	TargetURL string `json:"target_url"`
	Mode      string `json:"mode"`
}

// WebhookInspector captures inbound HTTP/webhook requests in a bounded ring buffer,
// streams live updates over SSE, and serves the local http://127.0.0.1:4040 UI & 1-click replay API.
type WebhookInspector struct {
	cfg        InspectorConfig
	maxEntries int
	seq        atomic.Uint64

	mu         sync.RWMutex
	entries    []*CapturedRequest // chronological (oldest -> newest)
	tunnelInfo InspectorTunnelInfo
	sseClients map[chan []byte]struct{}

	ln         net.Listener
	httpServer *http.Server
	replayHTTP *http.Client
}

// NewWebhookInspector initializes a new local Webhook Request Inspector.
func NewWebhookInspector(cfg InspectorConfig) (*WebhookInspector, error) {
	addr := cmp.Or(strings.TrimSpace(cfg.ListenAddr), DefaultInspectAddr)
	if strings.HasPrefix(addr, ":") {
		addr = "127.0.0.1" + addr
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid --inspect-addr %q (expected host:port, e.g. 127.0.0.1:4040): %w", cfg.ListenAddr, err)
	}
	host = cmp.Or(strings.TrimSpace(host), "127.0.0.1")
	if !isLoopbackHost(host) {
		return nil, fmt.Errorf("refusing to bind webhook inspector on non-loopback host %q (webhook headers and secrets must stay on 127.0.0.1/localhost)", host)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, fmt.Errorf("invalid inspector port %q", portStr)
	}
	cfg.ListenAddr = net.JoinHostPort(host, strconv.Itoa(port))
	cfg.TargetHost = cmp.Or(strings.TrimSpace(cfg.TargetHost), "127.0.0.1")

	maxEntries := cfg.MaxEntries
	if maxEntries <= 0 {
		maxEntries = DefaultInspectorMaxEntries
	}

	targetURL := fmt.Sprintf("http://%s", net.JoinHostPort(cfg.TargetHost, strconv.Itoa(cfg.TargetPort)))
	ins := &WebhookInspector{
		cfg:        cfg,
		maxEntries: maxEntries,
		entries:    make([]*CapturedRequest, 0, min(maxEntries, 64)),
		tunnelInfo: InspectorTunnelInfo{
			TargetURL: targetURL,
			Mode:      "initializing",
		},
		sseClients: make(map[chan []byte]struct{}),
		replayHTTP: &http.Client{
			Timeout: 30 * time.Second,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
	return ins, nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Start binds the loopback listener and starts serving the Inspector Web UI and API.
func (ins *WebhookInspector) Start(ctx context.Context) (string, error) {
	ln, err := ins.bindListener()
	if err != nil {
		return "", err
	}
	ins.ln = ln

	mux := http.NewServeMux()
	mux.HandleFunc("GET /", ins.handleUI)
	mux.HandleFunc("GET /api/info", ins.handleInfo)
	mux.HandleFunc("GET /api/requests", ins.handleListRequests)
	mux.HandleFunc("GET /api/requests/{id}", ins.handleGetRequest)
	mux.HandleFunc("POST /api/requests/{id}/replay", ins.handleReplayRequest)
	mux.HandleFunc("DELETE /api/requests", ins.handleClearRequests)
	mux.HandleFunc("GET /api/events", ins.handleSSE)

	ins.httpServer = &http.Server{
		Handler:           ins.loopbackGuardMiddleware(mux),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		_ = ins.httpServer.Serve(ln)
	}()

	context.AfterFunc(ctx, func() {
		_ = ins.Close()
	})

	return "http://" + ln.Addr().String(), nil
}

func (ins *WebhookInspector) bindListener() (net.Listener, error) {
	ln, err := net.Listen("tcp", ins.cfg.ListenAddr)
	if err == nil || !ins.cfg.AllowAutoPort {
		return ln, err
	}
	host, portStr, splitErr := net.SplitHostPort(ins.cfg.ListenAddr)
	basePort, pErr := strconv.Atoi(portStr)
	if splitErr != nil || pErr != nil || basePort == 0 {
		return nil, err
	}
	for offset := 1; offset <= 9; offset++ {
		cand := net.JoinHostPort(host, strconv.Itoa(basePort+offset))
		if altLn, altErr := net.Listen("tcp", cand); altErr == nil {
			return altLn, nil
		}
	}
	return net.Listen("tcp", net.JoinHostPort(host, "0"))
}

// Addr returns the bound `http://127.0.0.1:<port>` URL if started.
func (ins *WebhookInspector) URL() string {
	if ins == nil || ins.ln == nil {
		return ""
	}
	return "http://" + ins.ln.Addr().String()
}

// Close gracefully stops the Inspector HTTP server and closes active SSE streams.
func (ins *WebhookInspector) Close() error {
	if ins == nil {
		return nil
	}
	ins.mu.Lock()
	for ch := range ins.sseClients {
		close(ch)
		delete(ins.sseClients, ch)
	}
	srv := ins.httpServer
	ln := ins.ln
	ins.httpServer = nil
	ins.ln = nil
	ins.mu.Unlock()

	if srv != nil {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}
	if ln != nil {
		_ = ln.Close()
	}
	return nil
}

// SetTunnelInfo updates the active public tunnel URL & transport mode shown in the Inspector UI.
func (ins *WebhookInspector) SetTunnelInfo(publicURL, mode string) {
	if ins == nil {
		return
	}
	ins.mu.Lock()
	if publicURL != "" {
		ins.tunnelInfo.PublicURL = publicURL
	}
	if mode != "" {
		ins.tunnelInfo.Mode = mode
	}
	info := ins.tunnelInfo
	ins.mu.Unlock()

	ins.broadcastSSE("info", info)
}

// WrapHandler wraps an underlying reverse-proxy http.Handler so every non-WebSocket HTTP request
// and response is captured with byte-exact body fidelity for webhook signature verification & replay.
func (ins *WebhookInspector) WrapHandler(next http.Handler) http.Handler {
	if ins == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		origHeaders := cloneHeaderMap(r.Header)
		origHost := r.Host
		origURI := r.URL.RequestURI()
		origPath := r.URL.Path
		origQuery := r.URL.RawQuery

		// Pass WebSocket / protocol upgrade handshakes directly without buffering r.Body
		if isUpgradeRequest(r) {
			rec := &inspectorResponseRecorder{ResponseWriter: w, status: http.StatusSwitchingProtocols}
			next.ServeHTTP(rec, r)
			ins.recordCapturedExchange(&CapturedRequest{
				Timestamp:       start,
				DurationMs:      float64(time.Since(start).Microseconds()) / 1000.0,
				Method:          r.Method,
				Path:            origPath,
				RawQuery:        origQuery,
				RequestURI:      origURI,
				Proto:           r.Proto,
				Host:            origHost,
				RemoteAddr:      r.RemoteAddr,
				Provider:        "websocket",
				EventType:       "upgrade",
				RequestHeaders:  origHeaders,
				Status:          rec.status,
				StatusText:      http.StatusText(rec.status),
				ResponseHeaders: cloneHeaderMap(rec.Header()),
			})
			return
		}

		var capturedBody []byte
		var reqTruncated bool
		var reqTotalSize int64

		if r.Body != nil && r.Body != http.NoBody {
			buf, err := io.ReadAll(io.LimitReader(r.Body, MaxCapturedRequestBodyBytes+1))
			if err == nil {
				if len(buf) > MaxCapturedRequestBodyBytes {
					reqTruncated = true
					capturedBody = bytes.Clone(buf[:MaxCapturedRequestBodyBytes])
					reqTotalSize = max(r.ContentLength, int64(len(buf)))
					// Reconstruct stream so large uploads still pass cleanly to the local app
					r.Body = &readCloserCombo{
						Reader: io.MultiReader(bytes.NewReader(buf), r.Body),
						Closer: r.Body,
					}
				} else {
					_ = r.Body.Close()
					capturedBody = buf
					reqTotalSize = int64(len(buf))
					r.Body = io.NopCloser(bytes.NewReader(capturedBody))
					r.ContentLength = int64(len(capturedBody))
				}
			}
		}

		rec := &inspectorResponseRecorder{
			ResponseWriter: w,
			status:         http.StatusOK,
			maxBodyBytes:   MaxCapturedResponseBodyBytes,
		}
		next.ServeHTTP(rec, r)

		entry := buildCapturedEntry(
			start,
			time.Since(start),
			r.Method,
			origPath,
			origQuery,
			origURI,
			r.Proto,
			origHost,
			r.RemoteAddr,
			origHeaders,
			capturedBody,
			reqTotalSize,
			reqTruncated,
			rec.status,
			cloneHeaderMap(rec.Header()),
			rec.body.Bytes(),
			rec.totalWritten,
			rec.truncated,
			"",
		)
		ins.recordCapturedExchange(entry)
	})
}

func (ins *WebhookInspector) recordCapturedExchange(entry *CapturedRequest) *CapturedRequest {
	seq := ins.seq.Add(1)
	entry.Seq = seq
	entry.ID = fmt.Sprintf("req_%04d", seq)

	ins.mu.Lock()
	if len(ins.entries) >= ins.maxEntries {
		// Drop oldest entry and zero reference so GC reclaims buffered body immediately
		ins.entries[0] = nil
		ins.entries = ins.entries[1:]
	}
	ins.entries = append(ins.entries, entry)
	ins.mu.Unlock()

	ins.broadcastSSE("request", entry)
	return entry
}

// ListRequests returns captured requests ordered newest-first.
func (ins *WebhookInspector) ListRequests() []*CapturedRequest {
	ins.mu.RLock()
	defer ins.mu.RUnlock()
	out := make([]*CapturedRequest, 0, len(ins.entries))
	for i := len(ins.entries) - 1; i >= 0; i-- {
		cp := *ins.entries[i]
		out = append(out, &cp)
	}
	return out
}

// GetRequest looks up a captured request by ID.
func (ins *WebhookInspector) GetRequest(id string) (*CapturedRequest, bool) {
	ins.mu.RLock()
	defer ins.mu.RUnlock()
	idx := slices.IndexFunc(ins.entries, func(e *CapturedRequest) bool {
		return e.ID == id
	})
	if idx < 0 {
		return nil, false
	}
	cp := *ins.entries[idx]
	return &cp, true
}

// Clear empties the ring buffer and notifies connected Inspector UI clients.
func (ins *WebhookInspector) Clear() {
	ins.mu.Lock()
	clear(ins.entries)
	ins.entries = ins.entries[:0]
	ins.mu.Unlock()
	ins.broadcastSSE("clear", map[string]string{"status": "cleared"})
}

// Replay re-sends a captured request (preserving exact raw bytes unless overridden) directly to the local server.
func (ins *WebhookInspector) Replay(ctx context.Context, id string, override *ReplayOverride) (*CapturedRequest, error) {
	ins.mu.RLock()
	idx := slices.IndexFunc(ins.entries, func(e *CapturedRequest) bool {
		return e.ID == id
	})
	if idx < 0 {
		ins.mu.RUnlock()
		return nil, fmt.Errorf("captured request %q not found", id)
	}
	orig := ins.entries[idx]
	if orig.RequestTruncated && (override == nil || override.Body == nil) {
		ins.mu.RUnlock()
		return nil, errors.New("original request exceeded 1 MiB capture limit and cannot be replayed without an explicit body")
	}
	method := orig.Method
	reqURI := orig.RequestURI
	origHost := orig.Host
	headers := cloneHeaderMap(orig.RequestHeaders)
	rawBody := bytes.Clone(orig.rawRequestBody)
	ins.mu.RUnlock()

	if override != nil {
		if m := strings.TrimSpace(override.Method); m != "" {
			method = strings.ToUpper(m)
		}
		if p := strings.TrimSpace(override.Path); p != "" {
			if !strings.HasPrefix(p, "/") {
				p = "/" + p
			}
			reqURI = p
		}
		for k, v := range override.Headers {
			if strings.TrimSpace(k) != "" {
				http.Header(headers).Set(k, v)
			}
		}
		if override.Body != nil {
			rawBody = []byte(*override.Body)
		}
	}

	parsedRel, err := url.ParseRequestURI(cmp.Or(reqURI, "/"))
	if err != nil {
		return nil, fmt.Errorf("invalid replay URI %q: %w", reqURI, err)
	}

	targetAddr := net.JoinHostPort(ins.cfg.TargetHost, strconv.Itoa(ins.cfg.TargetPort))
	fullURL := fmt.Sprintf("http://%s%s", targetAddr, parsedRel.RequestURI())

	req, err := http.NewRequestWithContext(ctx, method, fullURL, bytes.NewReader(rawBody))
	if err != nil {
		return nil, err
	}

	for k, vals := range headers {
		lower := strings.ToLower(k)
		if lower == "content-length" || lower == "transfer-encoding" || lower == "connection" {
			continue
		}
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	if origHost != "" && req.Header.Get("X-Forwarded-Host") == "" {
		req.Header.Set("X-Forwarded-Host", origHost)
	}
	if req.Header.Get("X-Forwarded-Proto") == "" {
		req.Header.Set("X-Forwarded-Proto", "https")
	}
	req.Header.Set("X-FlareLens-Replay-Of", id)

	switch strings.ToLower(strings.TrimSpace(ins.cfg.HostHeaderMode)) {
	case "preserve":
		if origHost != "" {
			req.Host = origHost
		}
	case "", "rewrite":
		req.Host = fmt.Sprintf("localhost:%d", ins.cfg.TargetPort)
	default:
		req.Host = strings.TrimSpace(ins.cfg.HostHeaderMode)
	}
	req.ContentLength = int64(len(rawBody))

	start := time.Now()
	resp, doErr := ins.replayHTTP.Do(req)
	dur := time.Since(start)

	var status int
	var respHeaders map[string][]string
	var respBody []byte
	var respTotal int64
	var respTrunc bool

	if doErr != nil {
		status = http.StatusBadGateway
		respHeaders = map[string][]string{"Content-Type": {"text/plain; charset=utf-8"}}
		respBody = fmt.Appendf(nil, "FlareLens Inspector Replay: local server at %s is unreachable (%v)\n", targetAddr, doErr)
		respTotal = int64(len(respBody))
	} else {
		defer resp.Body.Close()
		status = resp.StatusCode
		respHeaders = cloneHeaderMap(resp.Header)
		buf, _ := io.ReadAll(io.LimitReader(resp.Body, MaxCapturedResponseBodyBytes+1))
		if len(buf) > MaxCapturedResponseBodyBytes {
			respTrunc = true
			respBody = buf[:MaxCapturedResponseBodyBytes]
			respTotal = max(resp.ContentLength, int64(len(buf)))
		} else {
			respBody = buf
			respTotal = int64(len(buf))
		}
	}

	replayed := buildCapturedEntry(
		start,
		dur,
		method,
		parsedRel.Path,
		parsedRel.RawQuery,
		parsedRel.RequestURI(),
		"HTTP/1.1",
		origHost,
		"127.0.0.1 (replay)",
		headers,
		rawBody,
		int64(len(rawBody)),
		false,
		status,
		respHeaders,
		respBody,
		respTotal,
		respTrunc,
		id,
	)
	recorded := ins.recordCapturedExchange(replayed)

	// Increment ReplayCount on original entry and broadcast update
	ins.mu.Lock()
	var updatedOrig *CapturedRequest
	if origIdx := slices.IndexFunc(ins.entries, func(e *CapturedRequest) bool { return e.ID == id }); origIdx >= 0 {
		ins.entries[origIdx].ReplayCount++
		cp := *ins.entries[origIdx]
		updatedOrig = &cp
	}
	ins.mu.Unlock()
	if updatedOrig != nil {
		ins.broadcastSSE("update", updatedOrig)
	}

	if ins.cfg.LogOut != nil {
		_, _ = fmt.Fprintf(ins.cfg.LogOut, "  %s  ↻ %-4s %-34s %d %s  (%.1fms, replay of %s)\n",
			start.Format("15:04:05"),
			method,
			truncatePath(parsedRel.RequestURI(), 34),
			status,
			http.StatusText(status),
			float64(dur.Microseconds())/1000.0,
			id,
		)
	}

	return recorded, nil
}

// loopbackGuardMiddleware protects local Inspector APIs against DNS rebinding and cross-origin browser requests.
func (ins *WebhookInspector) loopbackGuardMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hostOnly := r.Host
		if h, _, err := net.SplitHostPort(r.Host); err == nil {
			hostOnly = h
		}
		if hostOnly != "" && !isLoopbackHost(hostOnly) {
			http.Error(w, "Forbidden: invalid Host header", http.StatusForbidden)
			return
		}

		// Block cross-origin requests from arbitrary web tabs to mutating endpoints
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
				u, err := url.Parse(origin)
				if err != nil || !isLoopbackHost(u.Hostname()) {
					http.Error(w, "Forbidden: cross-origin inspector request rejected", http.StatusForbidden)
					return
				}
			}
			if r.Header.Get("X-FlareLens-Inspector") != "1" && !strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
				http.Error(w, "Forbidden: X-FlareLens-Inspector header required", http.StatusForbidden)
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}

func (ins *WebhookInspector) handleUI(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(inspectorIndexHTML)
}

func (ins *WebhookInspector) handleInfo(w http.ResponseWriter, _ *http.Request) {
	ins.mu.RLock()
	info := ins.tunnelInfo
	count := len(ins.entries)
	ins.mu.RUnlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"public_url":  info.PublicURL,
		"target_url":  info.TargetURL,
		"mode":        info.Mode,
		"max_entries": ins.maxEntries,
		"count":       count,
	})
}

func (ins *WebhookInspector) handleListRequests(w http.ResponseWriter, _ *http.Request) {
	ins.mu.RLock()
	info := ins.tunnelInfo
	ins.mu.RUnlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"info":     info,
		"requests": ins.ListRequests(),
	})
}

func (ins *WebhookInspector) handleGetRequest(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	entry, ok := ins.GetRequest(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "request not found"})
		return
	}
	writeJSON(w, http.StatusOK, entry)
}

func (ins *WebhookInspector) handleReplayRequest(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	var override ReplayOverride
	if r.ContentLength > 0 {
		if err := json.NewDecoder(io.LimitReader(r.Body, MaxCapturedRequestBodyBytes+4096)).Decode(&override); err != nil && !errors.Is(err, io.EOF) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON payload: " + err.Error()})
			return
		}
	}
	replayed, err := ins.Replay(r.Context(), id, &override)
	if err != nil {
		status := http.StatusBadRequest
		if strings.Contains(err.Error(), "not found") {
			status = http.StatusNotFound
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "replayed",
		"entry":  replayed,
	})
}

func (ins *WebhookInspector) handleClearRequests(w http.ResponseWriter, _ *http.Request) {
	ins.Clear()
	writeJSON(w, http.StatusOK, map[string]string{"status": "cleared"})
}

func (ins *WebhookInspector) handleSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	ch := make(chan []byte, 32)
	ins.mu.Lock()
	ins.sseClients[ch] = struct{}{}
	info := ins.tunnelInfo
	ins.mu.Unlock()

	defer func() {
		ins.mu.Lock()
		delete(ins.sseClients, ch)
		ins.mu.Unlock()
	}()

	if initPayload, err := formatSSEFrame("info", info); err == nil {
		_, _ = w.Write(initPayload)
		flusher.Flush()
	}

	keepAlive := time.NewTicker(20 * time.Second)
	defer keepAlive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case msg, open := <-ch:
			if !open {
				return
			}
			if _, err := w.Write(msg); err != nil {
				return
			}
			flusher.Flush()
		case <-keepAlive.C:
			if _, err := w.Write([]byte(": keepalive\n\n")); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func (ins *WebhookInspector) broadcastSSE(event string, payload any) {
	frame, err := formatSSEFrame(event, payload)
	if err != nil {
		return
	}
	ins.mu.RLock()
	defer ins.mu.RUnlock()
	for ch := range ins.sseClients {
		select {
		case ch <- frame:
		default:
			// Drop frame for slow browser tab rather than blocking live proxy traffic
		}
	}
}

func formatSSEFrame(event string, payload any) ([]byte, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return fmt.Appendf(nil, "event: %s\ndata: %s\n\n", event, raw), nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func buildCapturedEntry(
	start time.Time,
	dur time.Duration,
	method, path, rawQuery, reqURI, proto, host, remoteAddr string,
	reqHeaders map[string][]string,
	reqBody []byte,
	reqSize int64,
	reqTrunc bool,
	status int,
	respHeaders map[string][]string,
	respBody []byte,
	respSize int64,
	respTrunc bool,
	replayOf string,
) *CapturedRequest {
	provider, eventType, deliveryID, sigHeader := DetectWebhookMetadata(http.Header(reqHeaders), reqBody)

	var reqBodyStr, reqBodyB64 string
	var reqIsBin bool
	if len(reqBody) > 0 {
		if utf8.Valid(reqBody) {
			reqBodyStr = string(reqBody)
		} else {
			reqIsBin = true
			reqBodyB64 = base64.StdEncoding.EncodeToString(reqBody)
			reqBodyStr = fmt.Sprintf("[binary payload: %d bytes]", len(reqBody))
		}
	}

	var respBodyStr string
	if len(respBody) > 0 {
		if utf8.Valid(respBody) {
			respBodyStr = string(respBody)
		} else {
			respBodyStr = fmt.Sprintf("[binary response: %d bytes]", len(respBody))
		}
	}

	return &CapturedRequest{
		Timestamp:         start,
		DurationMs:        float64(dur.Microseconds()) / 1000.0,
		Method:            method,
		Path:              cmp.Or(path, "/"),
		RawQuery:          rawQuery,
		RequestURI:        cmp.Or(reqURI, "/"),
		Proto:             proto,
		Host:              host,
		RemoteAddr:        remoteAddr,
		Provider:          provider,
		EventType:         eventType,
		DeliveryID:        deliveryID,
		SignatureHeader:   sigHeader,
		RequestHeaders:    reqHeaders,
		RequestBody:       reqBodyStr,
		RequestBodyBase64: reqBodyB64,
		RequestIsBinary:   reqIsBin,
		RequestSize:       reqSize,
		RequestTruncated:  reqTrunc,
		Status:            status,
		StatusText:        http.StatusText(status),
		ResponseHeaders:   respHeaders,
		ResponseBody:      respBodyStr,
		ResponseSize:      respSize,
		ResponseTruncated: respTrunc,
		ReplayOf:          replayOf,
		rawRequestBody:    bytes.Clone(reqBody),
	}
}

// DetectWebhookMetadata identifies Stripe, Paystack, GitHub, Svix/Clerk, Slack, or generic webhook metadata
// without mutating headers or payload bytes.
func DetectWebhookMetadata(headers http.Header, body []byte) (provider, eventType, deliveryID, sigHeader string) {
	provider = "http"

	var parsed map[string]any
	if len(body) > 0 && len(body) <= MaxCapturedRequestBodyBytes && json.Valid(body) {
		_ = json.Unmarshal(body, &parsed)
	}

	switch {
	case headers.Get("Stripe-Signature") != "":
		provider = "stripe"
		sigHeader = "Stripe-Signature"
		if parsed != nil {
			eventType, _ = parsed["type"].(string)
			deliveryID, _ = parsed["id"].(string)
		}

	case headers.Get("X-Paystack-Signature") != "":
		provider = "paystack"
		sigHeader = "X-Paystack-Signature"
		if parsed != nil {
			eventType, _ = parsed["event"].(string)
			if dataObj, ok := parsed["data"].(map[string]any); ok {
				if ref, ok := dataObj["reference"].(string); ok {
					deliveryID = ref
				}
			}
		}

	case headers.Get("X-GitHub-Event") != "" || headers.Get("X-Hub-Signature-256") != "":
		provider = "github"
		if headers.Get("X-Hub-Signature-256") != "" {
			sigHeader = "X-Hub-Signature-256"
		} else if headers.Get("X-Hub-Signature") != "" {
			sigHeader = "X-Hub-Signature"
		}
		ghEvent := strings.TrimSpace(headers.Get("X-GitHub-Event"))
		deliveryID = strings.TrimSpace(headers.Get("X-GitHub-Delivery"))
		if parsed != nil {
			if action, ok := parsed["action"].(string); ok && action != "" && ghEvent != "" {
				eventType = ghEvent + "." + action
			}
		}
		eventType = cmp.Or(eventType, ghEvent)

	case headers.Get("Svix-Signature") != "" || headers.Get("Webhook-Signature") != "":
		provider = "svix"
		if headers.Get("Svix-Signature") != "" {
			sigHeader = "Svix-Signature"
			deliveryID = strings.TrimSpace(headers.Get("Svix-Id"))
		} else {
			sigHeader = "Webhook-Signature"
			deliveryID = strings.TrimSpace(headers.Get("Webhook-Id"))
		}
		if parsed != nil {
			eventType, _ = parsed["type"].(string)
		}

	case headers.Get("X-Slack-Signature") != "":
		provider = "slack"
		sigHeader = "X-Slack-Signature"
		if parsed != nil {
			if ev, ok := parsed["event"].(map[string]any); ok {
				eventType, _ = ev["type"].(string)
			}
			if eventType == "" {
				eventType, _ = parsed["type"].(string)
			}
		}

	default:
		if parsed != nil {
			if ev, ok := parsed["event"].(string); ok && ev != "" {
				eventType = ev
			} else if tp, ok := parsed["type"].(string); ok && tp != "" {
				eventType = tp
			}
		}
	}

	return provider, eventType, deliveryID, sigHeader
}

func cloneHeaderMap(h http.Header) map[string][]string {
	if len(h) == 0 {
		return map[string][]string{}
	}
	out := make(map[string][]string, len(h))
	maps.Copy(out, h.Clone())
	return out
}

func isUpgradeRequest(r *http.Request) bool {
	return strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") ||
		r.Header.Get("Upgrade") != ""
}

type readCloserCombo struct {
	io.Reader
	io.Closer
}

type inspectorResponseRecorder struct {
	http.ResponseWriter
	status       int
	wroteHeader  bool
	maxBodyBytes int
	body         bytes.Buffer
	totalWritten int64
	truncated    bool
}

func (r *inspectorResponseRecorder) WriteHeader(code int) {
	if !r.wroteHeader {
		r.status = code
		r.wroteHeader = true
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *inspectorResponseRecorder) Write(p []byte) (int, error) {
	if !r.wroteHeader {
		r.status = http.StatusOK
		r.wroteHeader = true
	}
	if r.maxBodyBytes > 0 && len(p) > 0 {
		rem := r.maxBodyBytes - r.body.Len()
		if rem > 0 {
			if len(p) <= rem {
				_, _ = r.body.Write(p)
			} else {
				_, _ = r.body.Write(p[:rem])
				r.truncated = true
			}
		} else {
			r.truncated = true
		}
	}
	n, err := r.ResponseWriter.Write(p)
	r.totalWritten += int64(n)
	return n, err
}

func (r *inspectorResponseRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := r.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("underlying ResponseWriter does not support hijacking")
	}
	return hj.Hijack()
}

func (r *inspectorResponseRecorder) Flush() {
	if fl, ok := r.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}
