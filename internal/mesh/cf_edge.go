package mesh

import (
	"archive/tar"
	"bufio"
	"cmp"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

var (
	cfConnLocationRe = regexp.MustCompile(`\blocation=([a-z0-9-]+)`)
	cfConnProtocolRe = regexp.MustCompile(`\bprotocol=([a-z0-9-]+)`)
)

// EdgeConnectorHandle represents a running `cloudflared tunnel run` child process connected to Cloudflare Edge.
type EdgeConnectorHandle struct {
	Location string
	Protocol string
	cmd      *exec.Cmd
	doneCh   chan error
	stopOnce sync.Once
	cancel   context.CancelFunc
}

// Done returns a channel that closes when the underlying cloudflared process exits.
func (h *EdgeConnectorHandle) Done() <-chan error {
	return h.doneCh
}

// Stop gracefully terminates the cloudflared connector process.
func (h *EdgeConnectorHandle) Stop() {
	if h == nil {
		return
	}
	h.stopOnce.Do(func() {
		if h.cancel != nil {
			h.cancel()
		}
		if h.cmd != nil && h.cmd.Process != nil {
			_ = h.cmd.Process.Signal(os.Interrupt)
		}
		select {
		case <-h.doneCh:
		case <-time.After(3 * time.Second):
			if h.cmd != nil && h.cmd.Process != nil {
				_ = h.cmd.Process.Kill()
			}
		}
	})
}

// EnsureCloudflaredBinary locates `cloudflared` on PATH or ~/.flarelens/bin, downloading the official
// Cloudflare release binary automatically if absent so developers never have to install anything manually.
func EnsureCloudflaredBinary(ctx context.Context, explicitPath string, out io.Writer) (string, error) {
	if custom := strings.TrimSpace(cmp.Or(explicitPath, os.Getenv("FLARELENS_CLOUDFLARED_BIN"))); custom != "" {
		if info, err := os.Stat(custom); err == nil && !info.IsDir() {
			return custom, nil
		}
		return "", fmt.Errorf("configured cloudflared binary not found at %s", custom)
	}

	if sysBin, err := exec.LookPath("cloudflared"); err == nil && sysBin != "" {
		return sysBin, nil
	}

	cacheBin, err := defaultCloudflaredCachePath()
	if err != nil {
		return "", err
	}
	if info, statErr := os.Stat(cacheBin); statErr == nil && info.Size() > 0 {
		return cacheBin, nil
	}

	dlURL, isTarGz, err := cloudflaredDownloadURL(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return "", err
	}

	if out != nil {
		_, _ = fmt.Fprintf(out, "  [*] Downloading Cloudflare QUIC connector to %s (one-time setup)...\n", cacheBin)
	}
	if err := os.MkdirAll(filepath.Dir(cacheBin), 0755); err != nil {
		return "", fmt.Errorf("create cloudflared cache dir: %w", err)
	}

	dlCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()

	req, err := http.NewRequestWithContext(dlCtx, http.MethodGet, dlURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("download cloudflared (%s): %w", dlURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download cloudflared returned HTTP %d", resp.StatusCode)
	}

	tmpPath := cacheBin + ".tmp"
	_ = os.Remove(tmpPath)

	if isTarGz {
		if err := extractCloudflaredTarGz(resp.Body, tmpPath); err != nil {
			_ = os.Remove(tmpPath)
			return "", err
		}
	} else {
		f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
		if err != nil {
			return "", err
		}
		if _, copyErr := io.Copy(f, resp.Body); copyErr != nil {
			_ = f.Close()
			_ = os.Remove(tmpPath)
			return "", copyErr
		}
		_ = f.Close()
	}

	_ = os.Chmod(tmpPath, 0755)
	if err := os.Rename(tmpPath, cacheBin); err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	return cacheBin, nil
}

func defaultCloudflaredCachePath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		home = "."
	}
	name := "cloudflared"
	if runtime.GOOS == "windows" {
		name = "cloudflared.exe"
	}
	return filepath.Join(home, ".flarelens", "bin", name), nil
}

func cloudflaredDownloadURL(goos, goarch string) (string, bool, error) {
	const base = "https://github.com/cloudflare/cloudflared/releases/latest/download/"
	switch goos {
	case "linux":
		switch goarch {
		case "amd64", "arm64":
			return base + "cloudflared-linux-" + goarch, false, nil
		}
	case "darwin":
		switch goarch {
		case "amd64", "arm64":
			return base + "cloudflared-darwin-" + goarch + ".tgz", true, nil
		}
	case "windows":
		if goarch == "amd64" {
			return base + "cloudflared-windows-amd64.exe", false, nil
		}
	}
	return "", false, fmt.Errorf("automatic cloudflared download is not supported on %s/%s; install cloudflared on PATH", goos, goarch)
}

func extractCloudflaredTarGz(r io.Reader, destPath string) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return fmt.Errorf("open cloudflared tgz: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag == tar.TypeReg && filepath.Base(hdr.Name) == "cloudflared" {
			f, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
			if err != nil {
				return err
			}
			if _, copyErr := io.Copy(f, tr); copyErr != nil {
				_ = f.Close()
				return copyErr
			}
			return f.Close()
		}
	}
	return errors.New("cloudflared binary not found inside release archive")
}

// StartCloudflaredEdgeConnector launches `cloudflared tunnel run` with TUNNEL_TOKEN passed via environment
// (never exposed on argv / `ps aux`) and waits until the first edge POP connection is registered.
func StartCloudflaredEdgeConnector(ctx context.Context, binPath, tunnelToken string) (*EdgeConnectorHandle, error) {
	cleanToken := strings.TrimSpace(tunnelToken)
	if cleanToken == "" {
		return nil, errors.New("empty Cloudflare tunnel token")
	}

	procCtx, procCancel := context.WithCancel(ctx)
	cmd := exec.CommandContext(
		procCtx,
		binPath,
		"tunnel",
		"--no-autoupdate",
		"--no-prechecks",
		"--edge-ip-version", "4",
		"--metrics", "127.0.0.1:0",
		"--grace-period", "3s",
		"run",
	)

	// Filter out any pre-existing TUNNEL_TOKEN and inject the ephemeral token strictly via environment
	env := make([]string, 0, len(os.Environ())+1)
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "TUNNEL_TOKEN=") {
			env = append(env, kv)
		}
	}
	env = append(env, "TUNNEL_TOKEN="+cleanToken)
	cmd.Env = env

	pr, pw := io.Pipe()
	cmd.Stdout = pw
	cmd.Stderr = pw

	if err := cmd.Start(); err != nil {
		procCancel()
		_ = pw.Close()
		_ = pr.Close()
		return nil, fmt.Errorf("start cloudflared: %w", err)
	}

	type regEvent struct {
		location string
		protocol string
	}
	readyCh := make(chan regEvent, 1)
	doneCh := make(chan error, 1)

	var tailMu sync.Mutex
	var recentLines []string

	go func() {
		defer pr.Close()
		scanner := bufio.NewScanner(pr)
		registeredSent := false
		for scanner.Scan() {
			line := scanner.Text()
			tailMu.Lock()
			if len(recentLines) >= 12 {
				recentLines = recentLines[1:]
			}
			recentLines = append(recentLines, line)
			tailMu.Unlock()

			if !registeredSent && (strings.Contains(line, "Registered tunnel connection") || strings.Contains(line, "Connection ") && strings.Contains(line, "registered")) {
				ev := regEvent{protocol: "quic"}
				if m := cfConnLocationRe.FindStringSubmatch(line); len(m) == 2 {
					ev.location = m[1]
				}
				if m := cfConnProtocolRe.FindStringSubmatch(line); len(m) == 2 {
					ev.protocol = m[1]
				}
				registeredSent = true
				readyCh <- ev
			}
		}
	}()

	go func() {
		waitErr := cmd.Wait()
		_ = pw.Close()
		doneCh <- waitErr
		close(doneCh)
	}()

	handle := &EdgeConnectorHandle{
		Protocol: "quic",
		cmd:      cmd,
		doneCh:   doneCh,
		cancel:   procCancel,
	}

	select {
	case ev := <-readyCh:
		handle.Location = ev.location
		handle.Protocol = cmp.Or(ev.protocol, "quic")
		return handle, nil
	case waitErr := <-doneCh:
		procCancel()
		tailMu.Lock()
		lastOut := strings.Join(recentLines, "\n")
		tailMu.Unlock()
		if lastOut != "" {
			return nil, fmt.Errorf("cloudflared exited before connecting (%v):\n%s", waitErr, lastOut)
		}
		return nil, fmt.Errorf("cloudflared exited before connecting: %w", waitErr)
	case <-time.After(35 * time.Second):
		// Even if log format differs on a future cloudflared build, keep running if process is still alive
		return handle, nil
	case <-ctx.Done():
		handle.Stop()
		return nil, ctx.Err()
	}
}
