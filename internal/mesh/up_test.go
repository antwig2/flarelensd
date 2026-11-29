package mesh

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestRunUpLiveSyncAndKeyRotationSelfHeal(t *testing.T) {
	tmpDir := t.TempDir()
	statePath := filepath.Join(tmpDir, "mesh-state.json")
	t.Setenv("FLARELENS_STATE_PATH", statePath)

	sshPrivPath, sshPubAuthorized, err := EnsureSSHKeypair(tmpDir)
	if err != nil {
		t.Fatalf("EnsureSSHKeypair failed: %v", err)
	}
	wgKeyPath := filepath.Join(tmpDir, "mesh.key")
	_, wgPubKey, err := LoadOrGenerateKeypair(wgKeyPath)
	if err != nil {
		t.Fatalf("LoadOrGenerateKeypair failed: %v", err)
	}

	parsedSSHPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(sshPubAuthorized))
	if err != nil {
		t.Fatalf("ParseAuthorizedKey failed: %v", err)
	}
	cryptoPub, ok := parsedSSHPub.(ssh.CryptoPublicKey)
	if !ok {
		t.Fatal("expected ssh.CryptoPublicKey")
	}
	edPub, ok := cryptoPub.CryptoPublicKey().(ed25519.PublicKey)
	if !ok {
		t.Fatal("expected ed25519.PublicKey")
	}

	var gotSyncReq map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/control/mesh/sync" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&gotSyncReq)

		sigBytes, decErr := base64.StdEncoding.DecodeString(gotSyncReq["ssh_signature"])
		if decErr != nil {
			http.Error(w, "invalid base64 sig", http.StatusUnauthorized)
			return
		}
		msg := "flarelens-mesh-sync:" + gotSyncReq["public_key"] + ":" + gotSyncReq["timestamp"]
		if !ed25519.Verify(edPub, []byte(msg), sigBytes) {
			http.Error(w, `{"error":"invalid signature"}`, http.StatusUnauthorized)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":      "synced",
			"subnet":      "100.64.0.0/10",
			"key_rotated": true,
			"peer": map[string]any{
				"id":         "client-dev-workstation",
				"name":       "dev-workstation",
				"overlay_ip": "100.64.0.100",
				"public_key": gotSyncReq["public_key"],
			},
			"peers": []map[string]any{
				{
					"id":         "gateway-1",
					"name":       "gateway-1",
					"overlay_ip": "100.64.0.1",
					"public_key": "GWPUBKEY00000000000000000000000000000000000=",
					"endpoint":   "203.0.113.10:51820",
				},
				{
					"id":         "client-dev-workstation",
					"name":       "dev-workstation",
					"overlay_ip": "100.64.0.100",
					"public_key": gotSyncReq["public_key"],
				},
			},
		})
	}))
	defer srv.Close()

	initialState := &MeshState{
		DeviceName:     "dev-workstation",
		PublicKey:      "STALE_OLD_WG_PUB_KEY_000000000000000000000=",
		PrivateKeyPath: wgKeyPath,
		OverlayIP:      "100.64.0.100",
		Subnet:         "100.64.0.0/10",
		ControlURL:     srv.URL,
		Interface:      "flarelens0",
		ConfigPath:     filepath.Join(tmpDir, "flarelens-mesh.conf"),
	}
	if err := SaveState(initialState); err != nil {
		t.Fatalf("SaveState failed: %v", err)
	}

	var activatedIface, activatedIP string
	var activatedPeers []Peer
	res, err := RunUp(t.Context(), UpOptions{
		SSHKeyPath:   sshPrivPath,
		GOOS:         "linux",
		EffectiveUID: 1000,
		ActivateHook: func(_ context.Context, iface, assignedIP, _ string, _, _ string, peers []Peer, _ string) error {
			activatedIface = iface
			activatedIP = assignedIP
			activatedPeers = peers
			return nil
		},
	}, nil)
	if err != nil {
		t.Fatalf("RunUp failed: %v", err)
	}

	if !res.SyncedLive || !res.KeyRotated {
		t.Fatalf("expected SyncedLive=true and KeyRotated=true, got %+v", res)
	}
	if activatedIface != "flarelens0" || activatedIP != "100.64.0.100" {
		t.Fatalf("unexpected activation args: iface=%s ip=%s", activatedIface, activatedIP)
	}
	if len(activatedPeers) != 2 {
		t.Fatalf("expected 2 synced peers, got %d", len(activatedPeers))
	}
	if gotSyncReq["public_key"] != wgPubKey {
		t.Fatalf("expected current wgPubKey %s sent in sync, got %s", wgPubKey, gotSyncReq["public_key"])
	}

	reloaded, err := LoadState()
	if err != nil {
		t.Fatalf("LoadState after RunUp failed: %v", err)
	}
	if reloaded.PublicKey != wgPubKey || len(reloaded.Peers) != 2 {
		t.Fatalf("expected persisted state updated with rotated key and 2 peers, got %+v", reloaded)
	}
}

func TestRunUpOfflineFallbackAndRevokedSessionRejection(t *testing.T) {
	tmpDir := t.TempDir()
	statePath := filepath.Join(tmpDir, "mesh-state.json")
	t.Setenv("FLARELENS_STATE_PATH", statePath)

	sshPrivPath, _, err := EnsureSSHKeypair(tmpDir)
	if err != nil {
		t.Fatalf("EnsureSSHKeypair failed: %v", err)
	}
	wgKeyPath := filepath.Join(tmpDir, "mesh.key")
	_, wgPubKey, err := LoadOrGenerateKeypair(wgKeyPath)
	if err != nil {
		t.Fatalf("LoadOrGenerateKeypair failed: %v", err)
	}

	// 1. Unreachable control plane -> falls back cleanly to cached peers!
	cachedState := &MeshState{
		DeviceName:     "offline-laptop",
		PublicKey:      wgPubKey,
		PrivateKeyPath: wgKeyPath,
		OverlayIP:      "100.64.0.109",
		Subnet:         "100.64.0.0/10",
		ControlURL:     "http://127.0.0.1:1",
		Interface:      "flarelens0",
		ConfigPath:     filepath.Join(tmpDir, "flarelens-mesh.conf"),
		Peers: []Peer{
			{ID: "gw-1", Name: "gw-1", OverlayIP: "100.64.0.1", PublicKey: "GWPUB00000000000000000000000000000000000000="},
		},
	}
	if err := SaveState(cachedState); err != nil {
		t.Fatalf("SaveState failed: %v", err)
	}

	activated := false
	res, err := RunUp(t.Context(), UpOptions{
		SSHKeyPath:   sshPrivPath,
		GOOS:         "linux",
		EffectiveUID: 0,
		ActivateHook: func(_ context.Context, _, _ string, _ string, _, _ string, peers []Peer, _ string) error {
			activated = len(peers) == 1
			return nil
		},
	}, nil)
	if err != nil {
		t.Fatalf("expected offline fallback to succeed, got error: %v", err)
	}
	if !activated || res.SyncedLive || res.SyncWarning == "" {
		t.Fatalf("expected offline fallback warning with SyncedLive=false, got %+v", res)
	}

	// 2. Revoked peer (HTTP 401) -> MUST fail explicitly instead of silently activating!
	revokedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"peer_not_registered"}`))
	}))
	defer revokedSrv.Close()

	cachedState.ControlURL = revokedSrv.URL
	_ = SaveState(cachedState)

	_, err = RunUp(t.Context(), UpOptions{
		SSHKeyPath:   sshPrivPath,
		GOOS:         "linux",
		EffectiveUID: 0,
		ActivateHook: func(_ context.Context, _, _ string, _ string, _, _ string, _ []Peer, _ string) error {
			return nil
		},
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "flarelensd login") {
		t.Fatalf("expected revoked 401 error prompting flarelensd login, got: %v", err)
	}

	// 3. Non-root Linux invocation without ActivateHook -> clear sudo message
	_, err = RunUp(t.Context(), UpOptions{
		Offline:      true,
		GOOS:         "linux",
		EffectiveUID: 1000,
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "sudo flarelensd up") {
		t.Fatalf("expected non-root sudo error, got: %v", err)
	}
}
