package mesh

import (
	"encoding/json"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"time"
)

// MeshState represents persisted local device state for status and daemon synchronization
type MeshState struct {
	DeviceName     string    `json:"device_name"`
	PublicKey      string    `json:"public_key"`
	PrivateKeyPath string    `json:"private_key_path"`
	OverlayIP      string    `json:"overlay_ip"`
	Subnet         string    `json:"subnet"`
	ControlURL     string    `json:"control_url"`
	ApprovedBy     string    `json:"approved_by,omitempty"`
	Interface      string    `json:"interface"`
	ConfigPath     string    `json:"config_path"`
	Peers          []Peer    `json:"peers"`
	LastUpdated    time.Time `json:"last_updated"`
}

// DefaultStatePath resolves the standard location for persisting mesh state
func DefaultStatePath() string {
	if custom := os.Getenv("FLARELENS_STATE_PATH"); custom != "" {
		return custom
	}
	if os.Geteuid() == 0 {
		return "/var/lib/flarelens/mesh-state.json"
	}
	home, err := os.UserHomeDir()
	if err == nil && home != "" {
		return filepath.Join(home, ".flarelens", "mesh-state.json")
	}
	return ".flarelens-state.json"
}

// SaveState persists the mesh state to disk with secure permissions
func SaveState(state *MeshState) error {
	if state == nil {
		return fmt.Errorf("state is nil")
	}
	path := DefaultStatePath()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		path = ".flarelens-state.json"
	}

	state.LastUpdated = time.Now()
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal state: %w", err)
	}

	if err := os.WriteFile(path, data, 0644); err != nil {
		return err
	}

	// If running under sudo (and not overridden by FLARELENS_STATE_PATH), also mirror state to the invoking user's home directory
	if strings.TrimSpace(os.Getenv("FLARELENS_STATE_PATH")) == "" {
		if sudoUser := strings.TrimSpace(os.Getenv("SUDO_USER")); sudoUser != "" && sudoUser != "root" {
			if usr, err := user.Lookup(sudoUser); err == nil && usr.HomeDir != "" {
				userDir := filepath.Join(usr.HomeDir, ".flarelens")
				if err := os.MkdirAll(userDir, 0755); err == nil {
					userPath := filepath.Join(userDir, "mesh-state.json")
					if err := os.WriteFile(userPath, data, 0644); err == nil {
						var uid, gid int
						if _, err := fmt.Sscanf(usr.Uid, "%d", &uid); err == nil {
							if _, err := fmt.Sscanf(usr.Gid, "%d", &gid); err == nil {
								_ = os.Chown(userDir, uid, gid)
								_ = os.Chown(userPath, uid, gid)
							}
						}
					}
				}
			}
		}
	}

	return nil
}

// LoadState reads persisted mesh state from the standard paths (preferring $SUDO_USER on workstations)
func LoadState() (*MeshState, error) {
	if custom := strings.TrimSpace(os.Getenv("FLARELENS_STATE_PATH")); custom != "" {
		return LoadStateFromPath(custom)
	}

	var paths []string
	if sudoUser := strings.TrimSpace(os.Getenv("SUDO_USER")); sudoUser != "" && sudoUser != "root" {
		if usr, err := user.Lookup(sudoUser); err == nil && usr.HomeDir != "" {
			paths = append(paths, filepath.Join(usr.HomeDir, ".flarelens", "mesh-state.json"))
		}
	}

	paths = append(paths,
		DefaultStatePath(),
		"/var/lib/flarelens/mesh-state.json",
		"/etc/flarelens/mesh-state.json",
	)

	if home, err := os.UserHomeDir(); err == nil && home != "" {
		paths = append(paths, filepath.Join(home, ".flarelens", "mesh-state.json"))
	}
	paths = append(paths, ".flarelens-state.json")

	for _, p := range paths {
		if data, err := os.ReadFile(p); err == nil {
			var state MeshState
			if err := json.Unmarshal(data, &state); err == nil {
				return &state, nil
			}
		}
	}

	return nil, os.ErrNotExist
}

// LoadStateFromPath reads persisted mesh state from an explicit file path
func LoadStateFromPath(p string) (*MeshState, error) {
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var state MeshState
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, err
	}
	return &state, nil
}

// ClearState removes persisted mesh state files from standard locations and returns removed paths.
func ClearState(extraPaths ...string) []string {
	var candidates []string
	if custom := strings.TrimSpace(os.Getenv("FLARELENS_STATE_PATH")); custom != "" {
		candidates = append(candidates, custom)
	} else {
		candidates = []string{
			DefaultStatePath(),
			"/var/lib/flarelens/mesh-state.json",
			"/etc/flarelens/mesh-state.json",
			".flarelens-state.json",
		}
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			candidates = append(candidates, filepath.Join(home, ".flarelens", "mesh-state.json"))
		}
		if sudoUser := os.Getenv("SUDO_USER"); sudoUser != "" && sudoUser != "root" {
			if usr, err := user.Lookup(sudoUser); err == nil && usr.HomeDir != "" {
				candidates = append(candidates, filepath.Join(usr.HomeDir, ".flarelens", "mesh-state.json"))
			}
		}
	}
	candidates = append(candidates, extraPaths...)

	seen := make(map[string]struct{}, len(candidates))
	var removed []string
	for _, p := range candidates {
		clean := strings.TrimSpace(p)
		if clean == "" {
			continue
		}
		if _, exists := seen[clean]; exists {
			continue
		}
		seen[clean] = struct{}{}
		if err := os.Remove(clean); err == nil {
			removed = append(removed, clean)
		}
	}
	return removed
}
