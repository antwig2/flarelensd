package mesh

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseFunnelTarget(t *testing.T) {
	cases := []struct {
		in   string
		host string
		port int
	}{
		{"3000", "127.0.0.1", 3000},
		{":8080", "127.0.0.1", 8080},
		{"localhost:5173", "localhost", 5173},
		{"http://127.0.0.1:9000", "127.0.0.1", 9000},
	}
	for _, tc := range cases {
		h, p, err := ParseFunnelTarget(tc.in)
		if err != nil {
			t.Fatalf("ParseFunnelTarget(%q) unexpected error: %v", tc.in, err)
		}
		if h != tc.host || p != tc.port {
			t.Fatalf("ParseFunnelTarget(%q) = (%q, %d), want (%q, %d)", tc.in, h, p, tc.host, tc.port)
		}
	}
}

func TestRunFunnelRegistrationForwardingBasicAuthAndTeardown(t *testing.T) {
	// 1. Start mock developer localhost server
	var receivedHost, receivedFwdHost, receivedFwdProto string
	localApp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedHost = r.Host
		receivedFwdHost = r.Header.Get("X-Forwarded-Host")
		receivedFwdProto = r.Header.Get("X-Forwarded-Proto")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("webhook-accepted"))
	}))
	defer localApp.Close()

	appURL, _ := url.Parse(localApp.URL)
	_, appPortStr, _ := net.SplitHostPort(appURL.Host)
	appPort, _ := strconv.Atoi(appPortStr)

	// 2. Generate Ed25519 SSH keypair for keyless workstation tunnel auth
	keyDir := t.TempDir()
	sshPrivPath, _, err := EnsureSSHKeypair(keyDir)
	if err != nil {
		t.Fatalf("EnsureSSHKeypair: %v", err)
	}

	// 3. Mock Control Plane recording POST /api/v1/control/tunnels and DELETE /api/v1/control/tunnels/:id
	var (
		mu             sync.Mutex
		createdPayload map[string]any
		deletedIDs     []string
		meshTargetPort int
	)
	readyCh := make(chan struct{})

	cpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/control/tunnels":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			createdPayload = body
			meshTargetPort = int(body["target_port"].(float64))
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": "created",
				"tunnel": map[string]any{
					"tunnel_id":   "tun_test_01",
					"domain":      "my-dev.example.com",
					"public_url":  "https://my-dev.example.com",
					"node_id":     "gateway-1",
					"target_ip":   "127.0.0.1",
					"target_port": meshTargetPort,
					"local_port":  appPort,
				},
			})
			close(readyCh)

		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/v1/control/tunnels/"):
			id := strings.TrimPrefix(r.URL.Path, "/api/v1/control/tunnels/")
			mu.Lock()
			deletedIDs = append(deletedIDs, id)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"closed"}`))

		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer cpSrv.Close()

	ctx, cancel := context.WithCancel(t.Context())
	var outBuf bytes.Buffer
	errCh := make(chan error, 1)

	go func() {
		errCh <- RunFunnel(ctx, FunnelOptions{
			LocalHost:  "127.0.0.1",
			LocalPort:  appPort,
			ListenIP:   "127.0.0.1",
			Subdomain:  "my-dev",
			BasicAuth:  "demo:secret123",
			HostHeader: "rewrite",
			ControlURL: cpSrv.URL,
			PeerID:     "dev-laptop",
			PublicKey:  "wgPubKeyTest123=",
			SSHKeyPath: sshPrivPath,
			Output:     &outBuf,
		})
	}()

	select {
	case <-readyCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for tunnel registration")
	}

	mu.Lock()
	sig, _ := createdPayload["ssh_signature"].(string)
	targetPort := meshTargetPort
	mu.Unlock()

	if sig == "" {
		t.Fatal("expected Ed25519 ssh_signature in tunnel registration request")
	}

	funnelEndpoint := "http://127.0.0.1:" + strconv.Itoa(targetPort) + "/webhooks/stripe"

	// Unauthenticated request must return 401 when --auth is set
	unauthResp, err := http.Post(funnelEndpoint, "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("POST unauth: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without Basic Auth, got %d", unauthResp.StatusCode)
	}

	// Authenticated request simulating Traefik forwarding Public Host header
	authReq, _ := http.NewRequest(http.MethodPost, funnelEndpoint, strings.NewReader(`{"ok":true}`))
	authReq.Host = "my-dev.example.com"
	authReq.SetBasicAuth("demo", "secret123")
	authResp, err := http.DefaultClient.Do(authReq)
	if err != nil {
		t.Fatalf("POST auth: %v", err)
	}
	respBody, _ := io.ReadAll(authResp.Body)
	_ = authResp.Body.Close()

	if authResp.StatusCode != http.StatusCreated || string(respBody) != "webhook-accepted" {
		t.Fatalf("expected 201 webhook-accepted, got %d %q", authResp.StatusCode, string(respBody))
	}
	if receivedHost != "localhost:"+strconv.Itoa(appPort) {
		t.Fatalf("expected rewritten Host=localhost:%d, got %q", appPort, receivedHost)
	}
	if receivedFwdHost != "my-dev.example.com" || receivedFwdProto != "https" {
		t.Fatalf("expected X-Forwarded-Host=my-dev.example.com & Proto=https, got %q / %q", receivedFwdHost, receivedFwdProto)
	}

	// Cancel context (simulates Ctrl+C) -> must invoke DELETE /api/v1/control/tunnels/tun_test_01
	cancel()
	if runErr := <-errCh; runErr != nil {
		t.Fatalf("RunFunnel returned unexpected error: %v", runErr)
	}

	mu.Lock()
	gotDeleted := append([]string(nil), deletedIDs...)
	mu.Unlock()
	if len(gotDeleted) != 1 || gotDeleted[0] != "tun_test_01" {
		t.Fatalf("expected DELETE /api/v1/control/tunnels/tun_test_01 on exit, got %v", gotDeleted)
	}
}

func TestRunFunnelDirectCloudflareEdgeAndAutoFallback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell mock script test runs on unix")
	}

	var receivedHost string
	localApp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedHost = r.Host
		_, _ = w.Write([]byte("vite-edge-ok"))
	}))
	defer localApp.Close()

	appURL, _ := url.Parse(localApp.URL)
	_, appPortStr, _ := net.SplitHostPort(appURL.Host)
	appPort, _ := strconv.Atoi(appPortStr)

	// Create mock `cloudflared` script verifying TUNNEL_TOKEN is passed via env (not argv)
	binDir := t.TempDir()
	tokenSeenFile := filepath.Join(binDir, "token.txt")
	argsSeenFile := filepath.Join(binDir, "args.txt")
	mockCfScript := filepath.Join(binDir, "mock-cloudflared")
	scriptBody := "#!/bin/sh\n" +
		"printf '%s' \"$TUNNEL_TOKEN\" > \"" + tokenSeenFile + "\"\n" +
		"printf '%s' \"$*\" > \"" + argsSeenFile + "\"\n" +
		"echo '2026-11-29T01:00:00Z INF Registered tunnel connection connIndex=0 location=acc01 protocol=quic'\n" +
		"trap 'exit 0' INT TERM\n" +
		"while :; do sleep 0.1; done\n"
	if err := os.WriteFile(mockCfScript, []byte(scriptBody), 0755); err != nil {
		t.Fatalf("write mock cloudflared: %v", err)
	}

	keyDir := t.TempDir()
	sshPrivPath, _, err := EnsureSSHKeypair(keyDir)
	if err != nil {
		t.Fatalf("EnsureSSHKeypair: %v", err)
	}

	var (
		mu            sync.Mutex
		localProxyURL string
		deletedIDs    []string
	)
	readyCh := make(chan struct{})

	cpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/control/tunnels":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			localProxyURL, _ = body["local_proxy_url"].(string)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":          "active",
				"mode":            "cf_edge",
				"cf_tunnel_token": "eyJhIjoiY2YtZWRnZS10ZXN0LXRva2VuIn0=",
				"tunnel": map[string]any{
					"tunnel_id":  "tun_edge_01",
					"domain":     "fast-vite.example.com",
					"public_url": "https://fast-vite.example.com",
					"node_id":    "cloudflare-edge",
					"mode":       "cf_edge",
					"local_port": appPort,
				},
			})
			close(readyCh)

		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/v1/control/tunnels/"):
			id := strings.TrimPrefix(r.URL.Path, "/api/v1/control/tunnels/")
			mu.Lock()
			deletedIDs = append(deletedIDs, id)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"closed"}`))
		}
	}))
	defer cpSrv.Close()

	ctx, cancel := context.WithCancel(t.Context())
	var outBuf bytes.Buffer
	errCh := make(chan error, 1)

	go func() {
		errCh <- RunFunnel(ctx, FunnelOptions{
			Mode:           "auto",
			LocalHost:      "127.0.0.1",
			LocalPort:      appPort,
			Subdomain:      "fast-vite",
			ControlURL:     cpSrv.URL,
			PeerID:         "client-laptop",
			PublicKey:      "wgPubKeyEdge123=",
			SSHKeyPath:     sshPrivPath,
			CloudflaredBin: mockCfScript,
			Output:         &outBuf,
		})
	}()

	select {
	case <-readyCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Direct CF Edge tunnel registration")
	}

	// Wait briefly for mock cloudflared connector to write tokenSeenFile
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if info, statErr := os.Stat(tokenSeenFile); statErr == nil && info.Size() > 0 {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}

	gotToken, _ := os.ReadFile(tokenSeenFile)
	gotArgs, _ := os.ReadFile(argsSeenFile)
	if string(gotToken) != "eyJhIjoiY2YtZWRnZS10ZXN0LXRva2VuIn0=" {
		t.Fatalf("expected TUNNEL_TOKEN in cloudflared env, got %q", string(gotToken))
	}
	if strings.Contains(string(gotArgs), "eyJhIjoiY2YtZWRnZS10ZXN0LXRva2VuIn0=") {
		t.Fatalf("TUNNEL_TOKEN must never appear on process command line args: %q", string(gotArgs))
	}

	mu.Lock()
	proxyTarget := localProxyURL
	mu.Unlock()
	if !strings.HasPrefix(proxyTarget, "http://127.0.0.1:") {
		t.Fatalf("expected loopback local_proxy_url, got %q", proxyTarget)
	}

	// Simulate cloudflared forwarding an edge request to localProxyURL
	req, _ := http.NewRequest(http.MethodGet, proxyTarget+"/@vite/client", nil)
	req.Host = "fast-vite.example.com"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET via local edge proxy: %v", err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK || string(bodyBytes) != "vite-edge-ok" {
		t.Fatalf("expected 200 vite-edge-ok, got %d %q", resp.StatusCode, string(bodyBytes))
	}
	if receivedHost != "localhost:"+strconv.Itoa(appPort) {
		t.Fatalf("expected Host rewritten to localhost:%d, got %q", appPort, receivedHost)
	}

	cancel()
	if runErr := <-errCh; runErr != nil {
		t.Fatalf("RunFunnel (cf_edge) returned unexpected error: %v", runErr)
	}
	if !strings.Contains(outBuf.String(), "POP: acc01") {
		t.Fatalf("expected banner to report connected Cloudflare POP acc01, got:\n%s", outBuf.String())
	}

	mu.Lock()
	gotDeleted := append([]string(nil), deletedIDs...)
	mu.Unlock()
	if len(gotDeleted) != 1 || gotDeleted[0] != "tun_edge_01" {
		t.Fatalf("expected DELETE /api/v1/control/tunnels/tun_edge_01 on Ctrl+C, got %v", gotDeleted)
	}
}
