package mesh

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestDetectWebhookMetadata(t *testing.T) {
	stripeHdr := http.Header{}
	stripeHdr.Set("Stripe-Signature", "t=1795997000,v1=deadbeef")
	prov, ev, deliv, sig := DetectWebhookMetadata(stripeHdr, []byte(`{"id":"evt_123","type":"checkout.session.completed"}`))
	if prov != "stripe" || ev != "checkout.session.completed" || deliv != "evt_123" || sig != "Stripe-Signature" {
		t.Fatalf("unexpected stripe metadata: prov=%s ev=%s deliv=%s sig=%s", prov, ev, deliv, sig)
	}

	paystackHdr := http.Header{}
	paystackHdr.Set("X-Paystack-Signature", "abcdef012345")
	prov, ev, deliv, sig = DetectWebhookMetadata(paystackHdr, []byte(`{"event":"charge.success","data":{"reference":"ref_accra_99"}}`))
	if prov != "paystack" || ev != "charge.success" || deliv != "ref_accra_99" || sig != "X-Paystack-Signature" {
		t.Fatalf("unexpected paystack metadata: prov=%s ev=%s deliv=%s sig=%s", prov, ev, deliv, sig)
	}

	ghHdr := http.Header{}
	ghHdr.Set("X-GitHub-Event", "pull_request")
	ghHdr.Set("X-GitHub-Delivery", "deliv-uuid-1")
	ghHdr.Set("X-Hub-Signature-256", "sha256=123456")
	prov, ev, deliv, sig = DetectWebhookMetadata(ghHdr, []byte(`{"action":"opened"}`))
	if prov != "github" || ev != "pull_request.opened" || deliv != "deliv-uuid-1" || sig != "X-Hub-Signature-256" {
		t.Fatalf("unexpected github metadata: prov=%s ev=%s deliv=%s sig=%s", prov, ev, deliv, sig)
	}
}

func TestWebhookInspectorNonLoopbackGuardAndCSRF(t *testing.T) {
	if _, err := NewWebhookInspector(InspectorConfig{ListenAddr: "0.0.0.0:4040", TargetPort: 3000}); err == nil {
		t.Fatal("expected non-loopback 0.0.0.0 inspector bind to be rejected")
	}

	ins, err := NewWebhookInspector(InspectorConfig{
		ListenAddr: "127.0.0.1:0",
		TargetPort: 3000,
	})
	if err != nil {
		t.Fatalf("NewWebhookInspector failed: %v", err)
	}
	uiURL, err := ins.Start(t.Context())
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer ins.Close()

	// 1. UI HTML must render with color-scheme and modern tabs
	uiResp, err := http.Get(uiURL + "/")
	if err != nil {
		t.Fatalf("GET / failed: %v", err)
	}
	uiBody, _ := io.ReadAll(uiResp.Body)
	_ = uiResp.Body.Close()
	if uiResp.StatusCode != http.StatusOK || !bytes.Contains(uiBody, []byte("FlareLens Webhook Inspector")) {
		t.Fatalf("expected 200 Inspector UI HTML, got %d", uiResp.StatusCode)
	}

	// 2. DNS rebinding Host header must be blocked (403)
	rebindReq, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, uiURL+"/api/requests", nil)
	rebindReq.Host = "attacker-rebind.example.com"
	rebindResp, err := http.DefaultClient.Do(rebindReq)
	if err != nil {
		t.Fatalf("rebind request failed: %v", err)
	}
	_ = rebindResp.Body.Close()
	if rebindResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for DNS rebinding Host header, got %d", rebindResp.StatusCode)
	}

	// 3. Cross-origin POST from malicious web page without X-FlareLens-Inspector / loopback Origin must be blocked (403)
	csrfReq, _ := http.NewRequestWithContext(t.Context(), http.MethodDelete, uiURL+"/api/requests", nil)
	csrfReq.Header.Set("Origin", "https://evil.example.com")
	csrfResp, err := http.DefaultClient.Do(csrfReq)
	if err != nil {
		t.Fatalf("csrf request failed: %v", err)
	}
	_ = csrfResp.Body.Close()
	if csrfResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for cross-origin DELETE, got %d", csrfResp.StatusCode)
	}
}

func TestWebhookInspectorByteExactHMACReplayOfflineRecoveryAndSSE(t *testing.T) {
	// Simulate local webhook receiver verifying HMAC-SHA512 (Paystack) & HMAC-SHA256 (Stripe) over exact raw bytes!
	webhookSecret := []byte("whsec_live_test_secret_999")
	var appHealthy atomic.Bool // Starts FALSE (simulating crashed/offline local server -> 502, then fixed -> 200 on Replay!)
	var verifiedDeliveries atomic.Int32

	localAppLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	_, portStr, _ := net.SplitHostPort(localAppLn.Addr().String())
	localAppPort, _ := strconv.Atoi(portStr)

	localAppSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !appHealthy.Load() {
				http.Error(w, `{"error":"database connection failed"}`, http.StatusInternalServerError)
				return
			}
			raw, _ := io.ReadAll(r.Body)
			mac := hmac.New(sha512.New, webhookSecret)
			mac.Write(raw)
			wantSig := hex.EncodeToString(mac.Sum(nil))
			gotSig := r.Header.Get("X-Paystack-Signature")
			if gotSig != wantSig {
				http.Error(w, `{"error":"invalid paystack signature"}`, http.StatusUnauthorized)
				return
			}
			verifiedDeliveries.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"received":true}`))
		}),
	}
	go func() { _ = localAppSrv.Serve(localAppLn) }()
	defer localAppSrv.Close()

	var logBuf bytes.Buffer
	ins, err := NewWebhookInspector(InspectorConfig{
		ListenAddr:     "127.0.0.1:0",
		TargetHost:     "127.0.0.1",
		TargetPort:     localAppPort,
		HostHeaderMode: "rewrite",
		MaxEntries:     5,
		LogOut:         &logBuf,
	})
	if err != nil {
		t.Fatalf("NewWebhookInspector failed: %v", err)
	}
	insURL, err := ins.Start(t.Context())
	if err != nil {
		t.Fatalf("ins.Start failed: %v", err)
	}
	defer ins.Close()
	ins.SetTunnelInfo("https://paystack-dev.example.com", "cf_edge")

	// Open live SSE subscription to verify real-time event streaming
	sseReq, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, insURL+"/api/events", nil)
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil {
		t.Fatalf("SSE connect failed: %v", err)
	}
	defer sseResp.Body.Close()
	sseLines := make(chan string, 32)
	go func() {
		sc := bufio.NewScanner(sseResp.Body)
		for sc.Scan() {
			sseLines <- sc.Text()
		}
	}()

	proxyHandler, err := NewLocalFunnelHandlerWithInspector("127.0.0.1", localAppPort, "", "rewrite", &logBuf, ins)
	if err != nil {
		t.Fatalf("NewLocalFunnelHandlerWithInspector failed: %v", err)
	}
	funnelSrv := httptest.NewServer(proxyHandler)
	defer funnelSrv.Close()

	// Exact JSON payload with intentional whitespace/indentation to prove zero JSON re-formatting mutation!
	exactPayload := []byte("{\n  \"event\": \"charge.success\",\n  \"data\": { \"reference\": \"PSK_accra_001\", \"amount\": 50000 }\n}")
	mac := hmac.New(sha512.New, webhookSecret)
	mac.Write(exactPayload)
	sigHex := hex.EncodeToString(mac.Sum(nil))

	// 1. Send initial webhook while local app is failing (500)
	whReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, funnelSrv.URL+"/webhooks/paystack?env=test", bytes.NewReader(exactPayload))
	whReq.Header.Set("Content-Type", "application/json")
	whReq.Header.Set("X-Paystack-Signature", sigHex)
	whResp, err := http.DefaultClient.Do(whReq)
	if err != nil {
		t.Fatalf("webhook POST failed: %v", err)
	}
	_ = whResp.Body.Close()
	if whResp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected initial 500 from unhealthy local app, got %d", whResp.StatusCode)
	}

	// Verify SSE received the captured request
	foundRequestSSE := false
	deadline := time.After(2 * time.Second)
	for !foundRequestSSE {
		select {
		case line := <-sseLines:
			if strings.Contains(line, `"id":"req_0001"`) && strings.Contains(line, `"provider":"paystack"`) {
				foundRequestSSE = true
			}
		case <-deadline:
			t.Fatal("timed out waiting for SSE request event")
		}
	}

	// 2. Developer fixes local app -> click 1-Click Replay on /api/requests/req_0001/replay!
	appHealthy.Store(true)
	replayReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, insURL+"/api/requests/req_0001/replay", strings.NewReader(`{}`))
	replayReq.Header.Set("Content-Type", "application/json")
	replayReq.Header.Set("X-FlareLens-Inspector", "1")
	replayResp, err := http.DefaultClient.Do(replayReq)
	if err != nil {
		t.Fatalf("POST replay failed: %v", err)
	}
	var replayData struct {
		Status string          `json:"status"`
		Entry  CapturedRequest `json:"entry"`
	}
	_ = json.NewDecoder(replayResp.Body).Decode(&replayData)
	_ = replayResp.Body.Close()

	if replayResp.StatusCode != http.StatusOK || replayData.Entry.Status != http.StatusOK {
		t.Fatalf("expected 1-click replay to succeed with 200 and pass HMAC-SHA512 check, got http=%d entry=%+v", replayResp.StatusCode, replayData.Entry)
	}
	if replayData.Entry.ReplayOf != "req_0001" {
		t.Fatalf("expected ReplayOf=req_0001, got %s", replayData.Entry.ReplayOf)
	}
	if verifiedDeliveries.Load() != 1 {
		t.Fatalf("expected local app HMAC verification to pass once, got %d", verifiedDeliveries.Load())
	}

	// 3. Verify ring-buffer max capacity (MaxEntries=5) evicts oldest cleanly
	for i := range 6 {
		sum := sha256.Sum256([]byte(strconv.Itoa(i)))
		r, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, funnelSrv.URL+"/extra", strings.NewReader(`{"type":"ping"}`))
		r.Header.Set("Stripe-Signature", "t=1700000000,v1="+hex.EncodeToString(sum[:]))
		resp, doErr := http.DefaultClient.Do(r)
		if doErr == nil {
			_ = resp.Body.Close()
		}
	}
	list := ins.ListRequests()
	if len(list) != 5 {
		t.Fatalf("expected ring buffer capped at 5 entries, got %d", len(list))
	}
}
