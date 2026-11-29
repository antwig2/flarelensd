package mesh

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// UpOptions configures zero-browser WireGuard mesh reconnection from persisted state.
type UpOptions struct {
	InterfaceName string
	ControlURL    string
	AuthToken     string
	KeyPath       string
	SSHKeyPath    string
	Offline       bool
	GOOS          string
	EffectiveUID  int // -1 defaults to os.Geteuid()
	HTTPClient    *http.Client
	ActivateHook  func(ctx context.Context, iface, assignedIP, subnet, privKey, pubKey string, peers []Peer, deviceName string) error
}

// UpResult summarizes the outcome of a workstation mesh reconnect.
type UpResult struct {
	Interface   string        `json:"interface"`
	OverlayIP   string        `json:"overlay_ip"`
	Subnet      string        `json:"subnet"`
	PeerCount   int           `json:"peer_count"`
	SyncedLive  bool          `json:"synced_live"`
	KeyRotated  bool          `json:"key_rotated,omitzero"`
	ConfigPath  string        `json:"config_path"`
	Elapsed     time.Duration `json:"elapsed"`
	SyncWarning string        `json:"sync_warning,omitempty"`
}

type meshSyncResponse struct {
	Status     string `json:"status"`
	Subnet     string `json:"subnet"`
	KeyRotated bool   `json:"key_rotated"`
	Peer       Peer   `json:"peer"`
	Peers      []Peer `json:"peers"`
	Error      string `json:"error"`
	Code       string `json:"code"`
}

// SignMeshSyncProof produces a base64 Ed25519 signature over "flarelens-mesh-sync:<wg_pub>:<ts>"
// using the workstation's registered Ed25519 SSH private key (~/.flarelens/id_ed25519).
func SignMeshSyncProof(sshPrivKeyPath, wgPublicKey, timestamp string) (string, error) {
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

	msg := fmt.Appendf(nil, "flarelens-mesh-sync:%s:%s", strings.TrimSpace(wgPublicKey), strings.TrimSpace(timestamp))
	sig := ed25519.Sign(edKey, msg)
	return base64.StdEncoding.EncodeToString(sig), nil
}

// SyncMeshPeers queries POST /api/v1/control/mesh/sync to refresh the peer table without browser SSO.
func SyncMeshPeers(
	ctx context.Context,
	controlURL string,
	authToken string,
	deviceName string,
	wgPublicKey string,
	sshKeyPath string,
	httpClient *http.Client,
) (*meshSyncResponse, int, error) {
	endpoint := strings.TrimRight(strings.TrimSpace(controlURL), "/")
	if endpoint == "" {
		return nil, 0, errors.New("control plane URL is empty")
	}

	payload := map[string]string{
		"device_name": strings.TrimSpace(deviceName),
		"public_key":  strings.TrimSpace(wgPublicKey),
	}
	if strings.TrimSpace(deviceName) != "" {
		slug := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(deviceName), ".", "-"))
		if strings.HasPrefix(slug, "client-") {
			payload["peer_id"] = slug
		} else {
			payload["peer_id"] = "client-" + slug
		}
	}

	token := strings.TrimSpace(authToken)
	if token == "" && sshKeyPath != "" && wgPublicKey != "" {
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		if sig, err := SignMeshSyncProof(sshKeyPath, wgPublicKey, ts); err == nil {
			payload["timestamp"] = ts
			payload["ssh_signature"] = sig
		}
	}

	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, 0, err
	}

	syncCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(syncCtx, http.MethodPost, endpoint+"/api/v1/control/mesh/sync", bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	client := httpClient
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()

	var parsed meshSyncResponse
	_ = json.NewDecoder(resp.Body).Decode(&parsed)

	if resp.StatusCode != http.StatusOK {
		errMsg := cmp.Or(strings.TrimSpace(parsed.Error), fmt.Sprintf("HTTP %d", resp.StatusCode))
		return &parsed, resp.StatusCode, errors.New(errMsg)
	}

	return &parsed, resp.StatusCode, nil
}

// RunUp reconnects the local WireGuard mesh interface and MagicDNS directly from persisted state
// without opening a browser SSO session.
func RunUp(ctx context.Context, opts UpOptions, logger *slog.Logger) (*UpResult, error) {
	startTime := time.Now()
	if logger == nil {
		logger = slog.Default()
	}

	state, err := LoadState()
	if err != nil || state == nil {
		return nil, errors.New("no saved mesh session found; run 'sudo flarelensd login --control <url>' once to enroll this device")
	}

	iface := cmp.Or(strings.TrimSpace(opts.InterfaceName), strings.TrimSpace(state.Interface), "flarelens0")
	if err := ValidateInterfaceName(iface); err != nil {
		return nil, err
	}

	targetOS := cmp.Or(strings.TrimSpace(opts.GOOS), runtime.GOOS)
	euid := opts.EffectiveUID
	if euid < 0 {
		euid = os.Geteuid()
	}
	if targetOS == "linux" && opts.ActivateHook == nil && euid != 0 {
		return nil, fmt.Errorf("activating WireGuard interface %s on Linux requires root privileges; run: sudo flarelensd up", iface)
	}

	// Resolve WireGuard private key path (preferring state.PrivateKeyPath or $SUDO_USER ~/.flarelens/mesh.key)
	var sudoUID, sudoGID int
	hasSudoOwner := false
	var sudoHome string
	if sudoUser := strings.TrimSpace(os.Getenv("SUDO_USER")); sudoUser != "" && sudoUser != "root" {
		if usr, lookErr := user.Lookup(sudoUser); lookErr == nil && usr.HomeDir != "" {
			sudoHome = usr.HomeDir
			if _, e1 := fmt.Sscanf(usr.Uid, "%d", &sudoUID); e1 == nil {
				if _, e2 := fmt.Sscanf(usr.Gid, "%d", &sudoGID); e2 == nil {
					hasSudoOwner = true
				}
			}
		}
	}

	keyPath := cmp.Or(strings.TrimSpace(opts.KeyPath), strings.TrimSpace(state.PrivateKeyPath))
	if keyPath == "" {
		if sudoHome != "" {
			keyPath = filepath.Join(sudoHome, ".flarelens", "mesh.key")
		} else if home, hErr := os.UserHomeDir(); hErr == nil && home != "" {
			keyPath = filepath.Join(home, ".flarelens", "mesh.key")
		} else {
			keyPath = ".flarelens-mesh.key"
		}
	}

	privKey, pubKey, err := LoadOrGenerateKeypair(keyPath)
	if err != nil {
		return nil, fmt.Errorf("failed to load WireGuard keypair (%s): %w", keyPath, err)
	}
	if hasSudoOwner && strings.TrimSpace(os.Getenv("FLARELENS_STATE_PATH")) == "" {
		_ = os.Chown(keyPath, sudoUID, sudoGID)
	}

	sshKeyPath := cmp.Or(strings.TrimSpace(opts.SSHKeyPath), resolveDefaultSSHKeyPath(keyPath))
	controlURL := cmp.Or(strings.TrimSpace(opts.ControlURL), strings.TrimSpace(state.ControlURL))
	assignedIP := strings.TrimSpace(state.OverlayIP)
	subnet := cmp.Or(strings.TrimSpace(state.Subnet), "100.64.0.0/10")
	peers := state.Peers
	deviceName := strings.TrimSpace(state.DeviceName)
	if deviceName == "" {
		if host, hErr := os.Hostname(); hErr == nil && host != "" {
			deviceName = strings.ToLower(strings.ReplaceAll(host, ".", "-"))
		} else {
			deviceName = "workstation"
		}
	}

	syncedLive := false
	keyRotated := false
	var syncWarning string

	if !opts.Offline && controlURL != "" {
		syncResp, statusCode, syncErr := SyncMeshPeers(
			ctx,
			controlURL,
			opts.AuthToken,
			deviceName,
			pubKey,
			sshKeyPath,
			opts.HTTPClient,
		)
		if syncErr == nil && syncResp != nil {
			syncedLive = true
			keyRotated = syncResp.KeyRotated
			if ip := cmp.Or(strings.TrimSpace(syncResp.Peer.OverlayIP), strings.TrimSpace(syncResp.Peer.TailscaleIP)); ip != "" {
				assignedIP = ip
			}
			if s := strings.TrimSpace(syncResp.Subnet); s != "" {
				subnet = s
			}
			if len(syncResp.Peers) > 0 {
				peers = syncResp.Peers
			}
		} else if statusCode == http.StatusUnauthorized || statusCode == http.StatusForbidden {
			return nil, fmt.Errorf("mesh session is not registered or was revoked (%v); run 'sudo flarelensd login --control %s' to re-authenticate", syncErr, controlURL)
		} else if syncErr != nil {
			syncWarning = fmt.Sprintf("control plane unreachable (%v); using cached peer table (%d peer(s))", syncErr, len(peers))
			logger.Warn("Control plane sync unavailable during flarelensd up; falling back to cached mesh state", "warning", syncErr)
		}
	}

	if assignedIP == "" {
		return nil, errors.New("saved mesh state has no allocated overlay_ip; run 'sudo flarelensd login' once to initialize")
	}

	confPath := cmp.Or(strings.TrimSpace(state.ConfigPath), filepath.Join(filepath.Dir(keyPath), "flarelens-mesh.conf"))
	confContent := GenerateWireGuardConfig(privKey, assignedIP, peers)
	_ = os.MkdirAll(filepath.Dir(confPath), 0700)
	_ = os.WriteFile(confPath, []byte(confContent), 0600)
	if hasSudoOwner && strings.TrimSpace(os.Getenv("FLARELENS_STATE_PATH")) == "" {
		_ = os.Chown(confPath, sudoUID, sudoGID)
	}

	updatedState := &MeshState{
		DeviceName:     deviceName,
		PublicKey:      pubKey,
		PrivateKeyPath: keyPath,
		OverlayIP:      assignedIP,
		Subnet:         subnet,
		ControlURL:     controlURL,
		ApprovedBy:     state.ApprovedBy,
		Interface:      iface,
		ConfigPath:     confPath,
		Peers:          peers,
	}
	_ = SaveState(updatedState)

	if opts.ActivateHook != nil {
		if err := opts.ActivateHook(ctx, iface, assignedIP, subnet, privKey, pubKey, peers, deviceName); err != nil {
			return nil, err
		}
	} else if targetOS == "linux" {
		meshCfg := Config{
			Enabled:       true,
			InterfaceName: iface,
			ListenPort:    51820,
			OverlayIP:     assignedIP,
			Subnet:        subnet,
		}
		mgr := NewManager(meshCfg, privKey, pubKey, nil, logger)
		if err := mgr.InitInterface(ctx); err != nil {
			return nil, fmt.Errorf("failed to bring up WireGuard interface %s: %w", iface, err)
		}
		if err := mgr.SyncPeers(ctx, peers); err != nil {
			logger.Warn("Partial warning syncing WireGuard peers", "error", err)
		}

		dnsServer := NewMagicDNSServer(MagicDNSConfig{
			DomainSuffix:  ".mesh",
			InterfaceName: iface,
			SyncHostsFile: true,
		}, logger)
		dnsServer.UpdatePeers(peers, assignedIP, deviceName)
	}

	res := &UpResult{
		Interface:   iface,
		OverlayIP:   assignedIP,
		Subnet:      subnet,
		PeerCount:   len(peers),
		SyncedLive:  syncedLive,
		KeyRotated:  keyRotated,
		ConfigPath:  confPath,
		Elapsed:     time.Since(startTime),
		SyncWarning: syncWarning,
	}
	return res, nil
}
