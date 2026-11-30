package mesh

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// FunnelOptions configures `flarelensd http <port>` (Direct Cloudflare Edge QUIC or WireGuard + Traefik Mesh).
type FunnelOptions struct {
	Mode           string // "auto" (default: Direct CF Edge if configured, else WireGuard Mesh), "edge", or "mesh"
	LocalHost      string // Default: "127.0.0.1"
	LocalPort      int    // Required: e.g. 3000
	ListenIP       string // Defaults to MeshState.OverlayIP (e.g. "100.64.0.99")
	ListenPort     int    // Optional explicit mesh port (0 = ephemeral OS port)
	Subdomain      string // Optional requested subdomain (e.g. "billing-webhook")
	Domain         string // Optional full domain override (e.g. "dev-api.example.com")
	BasicAuth      string // Optional "username:password" Basic Auth guard
	HostHeader     string // "rewrite" (default: Host=localhost:<port>), "preserve", or explicit host string
	GatewayNode    string // Optional target gateway node_id override
	ControlURL     string
	AuthToken      string
	PeerID         string
	PublicKey      string
	SSHKeyPath     string
	CloudflaredBin string // Optional explicit path to `cloudflared` binary
	Inspect        bool   // Enable local http://127.0.0.1:4040 Webhook Request Inspector UI & 1-click replay buffer
	InspectAddr    string // Optional loopback address override (default: "127.0.0.1:4040")
	Quiet          bool
	Output         io.Writer
	HTTPClient     *http.Client
	Logger         *slog.Logger
}

// TunnelCreateResponse represents the Control Plane response from POST /api/v1/control/tunnels
type TunnelCreateResponse struct {
	Status        string `json:"status"`
	Mode          string `json:"mode"`
	CfTunnelToken string `json:"cf_tunnel_token"`
	Code          string `json:"code"`
	Tunnel        struct {
		TunnelID   string `json:"tunnel_id"`
		Domain     string `json:"domain"`
		PublicURL  string `json:"public_url"`
		NodeID     string `json:"node_id"`
		TargetIP   string `json:"target_ip"`
		TargetPort int    `json:"target_port"`
		LocalPort  int    `json:"local_port"`
		Mode       string `json:"mode"`
		ExpiresAt  string `json:"expires_at"`
	} `json:"tunnel"`
	Error string `json:"error"`
}

// SignMeshTunnelProof signs "flarelens-mesh-tunnel:<action>:<wg_pub>:<ts>" using the peer's
// Ed25519 sovereign SSH keypair (~/.flarelens/id_ed25519) so workstation users can open/close
// tunnels without root or INGEST_SECRET after running `sudo flarelensd login`.
func SignMeshTunnelProof(sshPrivKeyPath, action, wgPublicKey, timestamp string) (string, error) {
	if strings.TrimSpace(sshPrivKeyPath) == "" || strings.TrimSpace(wgPublicKey) == "" {
		return "", errors.New("missing ssh private key path or wireguard public key")
	}
	pemBytes, err := os.ReadFile(sshPrivKeyPath)
	if err != nil {
		return "", err
	}
	rawKey, err := ssh.ParseRawPrivateKey(pemBytes)
	if err != nil {
		return "", err
	}

	var edKey ed25519.PrivateKey
	switch k := rawKey.(type) {
	case *ed25519.PrivateKey:
		edKey = *k
	case ed25519.PrivateKey:
		edKey = k
	default:
		return "", errors.New("ssh private key is not ed25519")
	}

	msg := fmt.Sprintf("flarelens-mesh-tunnel:%s:%s:%s",
		strings.TrimSpace(action),
		strings.TrimSpace(wgPublicKey),
		strings.TrimSpace(timestamp),
	)
	sig := ed25519.Sign(edKey, []byte(msg))
	return base64.StdEncoding.EncodeToString(sig), nil
}

// ParseFunnelTarget parses "3000", ":3000", "localhost:3000", or "http://127.0.0.1:8080" into (host, port).
func ParseFunnelTarget(raw string) (string, int, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", 0, errors.New("target port is required (e.g. flarelensd http 3000)")
	}
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
		u, err := url.Parse(s)
		if err != nil {
			return "", 0, fmt.Errorf("invalid target URL %q: %w", raw, err)
		}
		s = u.Host
	}
	if strings.HasPrefix(s, ":") {
		s = "127.0.0.1" + s
	}
	if !strings.Contains(s, ":") {
		port, err := strconv.Atoi(s)
		if err != nil || port < 1 || port > 65535 {
			return "", 0, fmt.Errorf("invalid port %q (must be 1..65535)", raw)
		}
		return "127.0.0.1", port, nil
	}
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return "", 0, fmt.Errorf("invalid host:port %q: %w", raw, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("invalid port %q (must be 1..65535)", portStr)
	}
	return cmp.Or(strings.TrimSpace(host), "127.0.0.1"), port, nil
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := r.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("underlying ResponseWriter does not support hijacking")
	}
	return hj.Hijack()
}

func (r *statusRecorder) Flush() {
	if fl, ok := r.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}

// NewLocalFunnelHandler constructs an HTTP/WebSocket reverse proxy targeting http://<localHost>:<localPort>
// with optional constant-time Basic Auth, Host header rewriting, and live request logging.
func NewLocalFunnelHandler(
	localHost string,
	localPort int,
	basicAuth string,
	hostHeaderMode string,
	logOut io.Writer,
) (http.Handler, error) {
	return NewLocalFunnelHandlerWithInspector(localHost, localPort, basicAuth, hostHeaderMode, logOut, nil)
}

// NewLocalFunnelHandlerWithInspector constructs the local Funnel reverse proxy and attaches an optional
// WebhookInspector after Basic Auth verification so captured payloads preserve exact raw bytes for HMAC verification.
func NewLocalFunnelHandlerWithInspector(
	localHost string,
	localPort int,
	basicAuth string,
	hostHeaderMode string,
	logOut io.Writer,
	inspector *WebhookInspector,
) (http.Handler, error) {
	targetURL, err := url.Parse(fmt.Sprintf("http://%s", net.JoinHostPort(cmp.Or(localHost, "127.0.0.1"), strconv.Itoa(localPort))))
	if err != nil {
		return nil, err
	}

	var wantUser, wantPass string
	hasAuth := false
	if trimmedAuth := strings.TrimSpace(basicAuth); trimmedAuth != "" {
		u, p, ok := strings.Cut(trimmedAuth, ":")
		if !ok || u == "" || p == "" {
			return nil, errors.New("--auth must be formatted as username:password")
		}
		wantUser, wantPass, hasAuth = u, p, true
	}

	rp := httputil.NewSingleHostReverseProxy(targetURL)
	baseDirector := rp.Director
	mode := strings.TrimSpace(hostHeaderMode)
	rp.Director = func(req *http.Request) {
		origHost := req.Host
		baseDirector(req)
		if origHost != "" && req.Header.Get("X-Forwarded-Host") == "" {
			req.Header.Set("X-Forwarded-Host", origHost)
		}
		if req.Header.Get("X-Forwarded-Proto") == "" {
			req.Header.Set("X-Forwarded-Proto", "https")
		}
		switch strings.ToLower(mode) {
		case "preserve":
			req.Host = origHost
		case "", "rewrite":
			req.Host = fmt.Sprintf("localhost:%d", localPort)
		default:
			req.Host = mode
		}
	}
	rp.ErrorHandler = func(w http.ResponseWriter, r *http.Request, proxyErr error) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = fmt.Fprintf(w, "FlareLens Funnel: local server at %s:%d is unreachable (%v)\n", cmp.Or(localHost, "127.0.0.1"), localPort, proxyErr)
	}
	logOut = wrapSyncWriter(logOut)

	var coreProxy http.Handler = rp
	if inspector != nil {
		coreProxy = inspector.WrapHandler(rp)
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		if hasAuth {
			gotUser, gotPass, ok := r.BasicAuth()
			userOK := subtle.ConstantTimeCompare([]byte(gotUser), []byte(wantUser)) == 1
			passOK := subtle.ConstantTimeCompare([]byte(gotPass), []byte(wantPass)) == 1
			if !ok || !userOK || !passOK {
				w.Header().Set("WWW-Authenticate", `Basic realm="FlareLens Tunnel"`)
				http.Error(w, "Unauthorized", http.StatusUnauthorized)
				if logOut != nil {
					_, _ = fmt.Fprintf(logOut, "  %s  %-6s %-34s %d Unauthorized  (%.1fms)\n",
						start.Format("15:04:05"), r.Method, truncatePath(r.URL.RequestURI(), 34), http.StatusUnauthorized, float64(time.Since(start).Microseconds())/1000.0)
				}
				return
			}
		}

		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		coreProxy.ServeHTTP(rec, r)
		if logOut != nil {
			_, _ = fmt.Fprintf(logOut, "  %s  %-6s %-34s %d %s  (%.1fms)\n",
				start.Format("15:04:05"),
				r.Method,
				truncatePath(r.URL.RequestURI(), 34),
				rec.status,
				http.StatusText(rec.status),
				float64(time.Since(start).Microseconds())/1000.0,
			)
		}
	}), nil
}

type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (sw *syncWriter) Write(p []byte) (int, error) {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	return sw.w.Write(p)
}

func wrapSyncWriter(w io.Writer) io.Writer {
	if w == nil {
		return nil
	}
	if _, ok := w.(*syncWriter); ok {
		return w
	}
	return &syncWriter{w: w}
}

func truncatePath(p string, maxLen int) string {
	if len(p) <= maxLen {
		return p
	}
	return p[:maxLen-1] + "…"
}

// RunFunnel binds a WireGuard-scoped reverse proxy on the workstation, registers an ephemeral Traefik
// public HTTPS route on the Control Plane, renews the tunnel lease, and tears it down cleanly on ctx cancellation.
func RunFunnel(ctx context.Context, opts FunnelOptions) error {
	rawOut := opts.Output
	if rawOut == nil {
		rawOut = os.Stdout
	}
	out := wrapSyncWriter(rawOut)
	var logOut io.Writer
	if !opts.Quiet {
		logOut = out
	}

	localHost := cmp.Or(strings.TrimSpace(opts.LocalHost), "127.0.0.1")
	if opts.LocalPort < 1 || opts.LocalPort > 65535 {
		return fmt.Errorf("invalid local port %d", opts.LocalPort)
	}

	// Hydrate missing fields from saved MeshState (`sudo flarelensd login`)
	state, _ := LoadState()
	controlURL := strings.TrimRight(strings.TrimSpace(opts.ControlURL), "/")
	listenIP := strings.TrimSpace(opts.ListenIP)
	pubKey := strings.TrimSpace(opts.PublicKey)
	peerID := strings.TrimSpace(opts.PeerID)
	sshKeyPath := strings.TrimSpace(opts.SSHKeyPath)

	if state != nil {
		controlURL = cmp.Or(controlURL, strings.TrimRight(state.ControlURL, "/"))
		listenIP = cmp.Or(listenIP, state.OverlayIP)
		pubKey = cmp.Or(pubKey, state.PublicKey)
		peerID = cmp.Or(peerID, state.DeviceName)
		if sshKeyPath == "" {
			sshKeyPath = resolveReadableSSHKeyPath(state.PrivateKeyPath)
		}
	}
	if sshKeyPath == "" {
		sshKeyPath = resolveReadableSSHKeyPath("")
	}
	if pubKey == "" {
		if home, hErr := os.UserHomeDir(); hErr == nil && home != "" {
			if _, loadedPub, kErr := LoadOrGenerateKeypair(filepath.Join(home, ".flarelens", "mesh.key")); kErr == nil {
				pubKey = loadedPub
			}
		}
	}

	if controlURL == "" {
		return errors.New("not logged into FlareLens mesh (run 'sudo flarelensd login --control https://<your-control-plane>' first, or pass --control)")
	}

	var inspector *WebhookInspector
	var inspectorURL string
	if opts.Inspect || strings.TrimSpace(opts.InspectAddr) != "" {
		ins, insErr := NewWebhookInspector(InspectorConfig{
			ListenAddr:     cmp.Or(strings.TrimSpace(opts.InspectAddr), DefaultInspectAddr),
			AllowAutoPort:  strings.TrimSpace(opts.InspectAddr) == "",
			TargetHost:     localHost,
			TargetPort:     opts.LocalPort,
			HostHeaderMode: opts.HostHeader,
			LogOut:         logOut,
		})
		if insErr != nil {
			return insErr
		}
		boundURL, startErr := ins.Start(ctx)
		if startErr != nil {
			return fmt.Errorf("failed to start webhook inspector: %w", startErr)
		}
		defer ins.Close()
		inspector = ins
		inspectorURL = boundURL
	}

	handler, err := NewLocalFunnelHandlerWithInspector(localHost, opts.LocalPort, opts.BasicAuth, opts.HostHeader, logOut, inspector)
	if err != nil {
		return err
	}

	httpClient := opts.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 20 * time.Second}
	}

	mode := strings.ToLower(strings.TrimSpace(opts.Mode))
	switch mode {
	case "", "auto":
		mode = "auto"
	case "edge", "cf_edge", "cloudflare":
		mode = "edge"
	case "mesh", "wireguard", "wg":
		mode = "mesh"
	default:
		return fmt.Errorf("invalid --mode %q (expected 'auto', 'edge', or 'mesh')", opts.Mode)
	}

	// 1. Direct Cloudflare Edge QUIC Mode (Zero VPS hop, zero sudo, ~5-15ms local Cloudflare POP)
	// Skip auto-edge probe only when caller explicitly pinned a WireGuard ListenIP/ListenPort without --mode edge.
	explicitMeshBind := strings.TrimSpace(opts.Mode) == "" && (strings.TrimSpace(opts.ListenIP) != "" || opts.ListenPort > 0)
	if (mode == "auto" && !explicitMeshBind) || mode == "edge" {
		handled, edgeErr := tryRunCloudflareEdgeFunnel(
			ctx,
			opts,
			mode,
			localHost,
			controlURL,
			peerID,
			pubKey,
			sshKeyPath,
			handler,
			inspector,
			inspectorURL,
			httpClient,
			out,
		)
		if handled || edgeErr != nil {
			return edgeErr
		}
	}

	// 2. Sovereign WireGuard + Traefik Mesh Mode (Fallback or explicit --mode mesh)
	if listenIP == "" {
		return errors.New("no WireGuard overlay IP found (run 'sudo flarelensd login' first to bring up flarelens0)")
	}

	bindAddr := net.JoinHostPort(listenIP, strconv.Itoa(opts.ListenPort))
	ln, err := net.Listen("tcp", bindAddr)
	if err != nil {
		return fmt.Errorf("failed to bind WireGuard tunnel listener on %s (is flarelens0 active? try 'sudo flarelensd login'): %w", bindAddr, err)
	}
	defer ln.Close()

	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	assignedMeshPort, _ := strconv.Atoi(portStr)

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 15 * time.Second,
	}
	go func() {
		_ = srv.Serve(ln)
	}()
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	// Register tunnel on Control Plane
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	createBody := map[string]any{
		"mode":        "mesh",
		"peer_id":     peerID,
		"public_key":  pubKey,
		"target_ip":   listenIP,
		"target_port": assignedMeshPort,
		"local_port":  opts.LocalPort,
		"subdomain":   strings.TrimSpace(opts.Subdomain),
		"domain":      strings.TrimSpace(opts.Domain),
		"node_id":     strings.TrimSpace(opts.GatewayNode),
		"has_auth":    strings.TrimSpace(opts.BasicAuth) != "",
		"timestamp":   ts,
	}
	if opts.AuthToken == "" && sshKeyPath != "" && pubKey != "" {
		if sig, sigErr := SignMeshTunnelProof(sshKeyPath, "open", pubKey, ts); sigErr == nil {
			createBody["ssh_signature"] = sig
		}
	}

	rawCreate, _ := json.Marshal(createBody)
	createReq, err := http.NewRequestWithContext(ctx, http.MethodPost, controlURL+"/api/v1/control/tunnels", bytes.NewReader(rawCreate))
	if err != nil {
		return err
	}
	createReq.Header.Set("Content-Type", "application/json")
	if opts.AuthToken != "" {
		createReq.Header.Set("Authorization", "Bearer "+opts.AuthToken)
	}

	resp, err := httpClient.Do(createReq)
	if err != nil {
		return fmt.Errorf("failed to register tunnel with Control Plane (%s): %w", controlURL, err)
	}
	var createRes TunnelCreateResponse
	_ = json.NewDecoder(resp.Body).Decode(&createRes)
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return fmt.Errorf("tunnel registration rejected (HTTP %d): %s", resp.StatusCode, cmp.Or(createRes.Error, resp.Status))
	}

	tunnelID := createRes.Tunnel.TunnelID
	publicURL := cmp.Or(createRes.Tunnel.PublicURL, "https://"+createRes.Tunnel.Domain)

	// Guarantee clean tunnel teardown on Ctrl+C / SIGTERM
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		_ = closeTunnelRemote(closeCtx, httpClient, controlURL, opts.AuthToken, tunnelID, peerID, pubKey, sshKeyPath)
	}()

	authSummary := "open (public)"
	if strings.TrimSpace(opts.BasicAuth) != "" {
		authSummary = "HTTP Basic Auth enabled"
	}

	if inspector != nil {
		inspector.SetTunnelInfo(publicURL, "mesh")
	}

	_, _ = fmt.Fprintln(out, "================================================================")
	_, _ = fmt.Fprintln(out, "  🌐 FlareLens Public HTTPS Funnel (WireGuard + Traefik)")
	_, _ = fmt.Fprintln(out, "================================================================")
	_, _ = fmt.Fprintf(out, "  • Public URL   : %s\n", publicURL)
	_, _ = fmt.Fprintf(out, "  • Forwarding   : %s -> http://%s:%d\n", publicURL, localHost, opts.LocalPort)
	if inspectorURL != "" {
		_, _ = fmt.Fprintf(out, "  • Web Inspector: %s (live capture & 1-click replay)\n", inspectorURL)
	}
	_, _ = fmt.Fprintf(out, "  • Mesh Socket  : %s:%d (gateway: %s)\n", listenIP, assignedMeshPort, cmp.Or(createRes.Tunnel.NodeID, "auto"))
	_, _ = fmt.Fprintf(out, "  • Access Guard : %s\n", authSummary)
	_, _ = fmt.Fprintln(out, "----------------------------------------------------------------")
	_, _ = fmt.Fprintln(out, "  Press Ctrl+C to close tunnel and remove public route.")
	_, _ = fmt.Fprintln(out, "================================================================")

	ticker := time.NewTicker(45 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			_, _ = fmt.Fprintln(out, "\nClosing FlareLens tunnel and cleaning up Traefik route...")
			return nil
		case <-ticker.C:
			_ = renewTunnelRemote(ctx, httpClient, controlURL, opts.AuthToken, tunnelID, peerID, pubKey, sshKeyPath)
		}
	}
}

func renewTunnelRemote(
	ctx context.Context,
	client *http.Client,
	controlURL, authToken, tunnelID, peerID, pubKey, sshKeyPath string,
) error {
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	payload := map[string]string{
		"peer_id":    peerID,
		"public_key": pubKey,
		"timestamp":  ts,
	}
	if authToken == "" && sshKeyPath != "" && pubKey != "" {
		if sig, err := SignMeshTunnelProof(sshKeyPath, "renew", pubKey, ts); err == nil {
			payload["ssh_signature"] = sig
		}
	}
	body, _ := json.Marshal(payload)
	u := fmt.Sprintf("%s/api/v1/control/tunnels/%s/heartbeat", controlURL, url.PathEscape(tunnelID))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if authToken != "" {
		req.Header.Set("Authorization", "Bearer "+authToken)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}

func closeTunnelRemote(
	ctx context.Context,
	client *http.Client,
	controlURL, authToken, tunnelID, peerID, pubKey, sshKeyPath string,
) error {
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	payload := map[string]string{
		"peer_id":    peerID,
		"public_key": pubKey,
		"timestamp":  ts,
	}
	if authToken == "" && sshKeyPath != "" && pubKey != "" {
		if sig, err := SignMeshTunnelProof(sshKeyPath, "close", pubKey, ts); err == nil {
			payload["ssh_signature"] = sig
		}
	}
	body, _ := json.Marshal(payload)
	u := fmt.Sprintf("%s/api/v1/control/tunnels/%s", controlURL, url.PathEscape(tunnelID))
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if authToken != "" {
		req.Header.Set("Authorization", "Bearer "+authToken)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}

func resolveReadableSSHKeyPath(privateKeyHint string) string {
	candidate := resolveDefaultSSHKeyPath(privateKeyHint)
	if candidate != "" {
		if _, err := os.ReadFile(candidate); err == nil {
			return candidate
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		userKey := filepath.Join(home, ".flarelens", "id_ed25519")
		if _, rErr := os.ReadFile(userKey); rErr == nil {
			return userKey
		}
	}
	return candidate
}

func tryRunCloudflareEdgeFunnel(
	ctx context.Context,
	opts FunnelOptions,
	mode string,
	localHost string,
	controlURL string,
	peerID string,
	pubKey string,
	sshKeyPath string,
	handler http.Handler,
	inspector *WebhookInspector,
	inspectorURL string,
	httpClient *http.Client,
	out io.Writer,
) (bool, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		if mode == "edge" {
			return true, fmt.Errorf("failed to bind local edge proxy listener: %w", err)
		}
		return false, nil
	}

	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	localProxyPort, _ := strconv.Atoi(portStr)
	localProxyURL := fmt.Sprintf("http://127.0.0.1:%d", localProxyPort)

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 15 * time.Second,
	}
	go func() {
		_ = srv.Serve(ln)
	}()
	stopLocalSrv := func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		_ = ln.Close()
	}

	ts := strconv.FormatInt(time.Now().Unix(), 10)
	createBody := map[string]any{
		"mode":            mode,
		"local_proxy_url": localProxyURL,
		"peer_id":         peerID,
		"public_key":      pubKey,
		"local_port":      opts.LocalPort,
		"subdomain":       strings.TrimSpace(opts.Subdomain),
		"domain":          strings.TrimSpace(opts.Domain),
		"has_auth":        strings.TrimSpace(opts.BasicAuth) != "",
		"timestamp":       ts,
	}
	if opts.AuthToken == "" && sshKeyPath != "" && pubKey != "" {
		if sig, sigErr := SignMeshTunnelProof(sshKeyPath, "open", pubKey, ts); sigErr == nil {
			createBody["ssh_signature"] = sig
		}
	}

	rawCreate, _ := json.Marshal(createBody)
	createReq, err := http.NewRequestWithContext(ctx, http.MethodPost, controlURL+"/api/v1/control/tunnels", bytes.NewReader(rawCreate))
	if err != nil {
		stopLocalSrv()
		return true, err
	}
	createReq.Header.Set("Content-Type", "application/json")
	if opts.AuthToken != "" {
		createReq.Header.Set("Authorization", "Bearer "+opts.AuthToken)
	}

	resp, err := httpClient.Do(createReq)
	if err != nil {
		stopLocalSrv()
		return true, fmt.Errorf("failed to register tunnel with Control Plane (%s): %w", controlURL, err)
	}
	var createRes TunnelCreateResponse
	_ = json.NewDecoder(resp.Body).Decode(&createRes)
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		stopLocalSrv()
		// When running in default `auto` mode against a Control Plane without CF_EDGE_API_TOKEN,
		// transparently fall back to Sovereign WireGuard + Traefik Mesh mode.
		if mode == "auto" && (createRes.Code == "cf_edge_unavailable" || strings.Contains(strings.ToLower(createRes.Error), "target_ip")) {
			return false, nil
		}
		return true, fmt.Errorf("tunnel registration rejected (HTTP %d): %s", resp.StatusCode, cmp.Or(createRes.Error, resp.Status))
	}

	resolvedMode := cmp.Or(strings.TrimSpace(createRes.Mode), strings.TrimSpace(createRes.Tunnel.Mode))
	if resolvedMode != "cf_edge" || strings.TrimSpace(createRes.CfTunnelToken) == "" {
		stopLocalSrv()
		if mode == "auto" {
			return false, nil
		}
		return true, errors.New("control plane did not return a Cloudflare Edge QUIC connector token")
	}

	defer stopLocalSrv()

	tunnelID := createRes.Tunnel.TunnelID
	publicURL := cmp.Or(createRes.Tunnel.PublicURL, "https://"+createRes.Tunnel.Domain)

	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		_ = closeTunnelRemote(closeCtx, httpClient, controlURL, opts.AuthToken, tunnelID, peerID, pubKey, sshKeyPath)
	}()

	cfBin, binErr := EnsureCloudflaredBinary(ctx, opts.CloudflaredBin, out)
	if binErr != nil {
		return true, binErr
	}

	connHandle, connErr := StartCloudflaredEdgeConnector(ctx, cfBin, createRes.CfTunnelToken)
	if connErr != nil {
		return true, connErr
	}
	defer connHandle.Stop()

	authSummary := "open (public)"
	if strings.TrimSpace(opts.BasicAuth) != "" {
		authSummary = "HTTP Basic Auth enabled"
	}
	popSummary := strings.ToUpper(cmp.Or(connHandle.Protocol, "quic"))
	if connHandle.Location != "" {
		popSummary = fmt.Sprintf("%s • POP: %s • Zero VPS Hop", popSummary, connHandle.Location)
	} else {
		popSummary = fmt.Sprintf("%s • Zero VPS Hop", popSummary)
	}

	if inspector != nil {
		inspector.SetTunnelInfo(publicURL, "cf_edge")
	}

	_, _ = fmt.Fprintln(out, "================================================================")
	_, _ = fmt.Fprintln(out, "  ⚡ FlareLens Direct Edge HTTPS Funnel (Cloudflare QUIC)")
	_, _ = fmt.Fprintln(out, "================================================================")
	_, _ = fmt.Fprintf(out, "  • Public URL   : %s\n", publicURL)
	_, _ = fmt.Fprintf(out, "  • Forwarding   : %s -> http://%s:%d\n", publicURL, localHost, opts.LocalPort)
	if inspectorURL != "" {
		_, _ = fmt.Fprintf(out, "  • Web Inspector: %s (live capture & 1-click replay)\n", inspectorURL)
	}
	_, _ = fmt.Fprintf(out, "  • Edge Path    : %s\n", popSummary)
	_, _ = fmt.Fprintf(out, "  • Access Guard : %s\n", authSummary)
	_, _ = fmt.Fprintln(out, "----------------------------------------------------------------")
	_, _ = fmt.Fprintln(out, "  Press Ctrl+C to close tunnel and remove public DNS route.")
	_, _ = fmt.Fprintln(out, "================================================================")

	ticker := time.NewTicker(45 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			_, _ = fmt.Fprintln(out, "\nClosing FlareLens Direct Edge tunnel and cleaning up DNS route...")
			return true, nil
		case exitErr := <-connHandle.Done():
			if ctx.Err() != nil {
				return true, nil
			}
			if exitErr != nil {
				return true, fmt.Errorf("cloudflare edge connector exited unexpectedly: %w", exitErr)
			}
			return true, nil
		case <-ticker.C:
			_ = renewTunnelRemote(ctx, httpClient, controlURL, opts.AuthToken, tunnelID, peerID, pubKey, sshKeyPath)
		}
	}
}
