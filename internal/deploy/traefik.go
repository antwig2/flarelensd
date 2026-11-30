package deploy

import (
	"cmp"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// TraefikRouteFlipper updates Traefik's dynamic file provider routing atomically
type TraefikRouteFlipper struct {
	dynamicDir string
}

func NewTraefikRouteFlipper(dynamicDir string) *TraefikRouteFlipper {
	if dynamicDir == "" {
		candidates := []string{
			"/etc/flarelens/traefik/routes",
			"/etc/traefik/dynamic/routes",
			"/etc/traefik/dynamic",
		}
		for _, c := range candidates {
			if _, err := os.Stat(c); err == nil {
				dynamicDir = c
				break
			}
		}
		if dynamicDir == "" {
			dynamicDir = "/etc/traefik/dynamic"
		}
	}
	return &TraefikRouteFlipper{
		dynamicDir: dynamicDir,
	}
}

var (
	traefikUpstreamURLRe = regexp.MustCompile(`url:\s*["']?http://[^:\s'"]+:\d+["']?`)
	traefikRuleLineRe    = regexp.MustCompile(`(?m)^(\s*rule:\s*)(["']?)(.*?)(["']?)\s*$`)
)

// FormatHostRule formats one or more domains into a Traefik Host(...) expression.
func FormatHostRule(domains ...string) string {
	clean := dedupeNonEmptyStrings(domains)
	if len(clean) == 0 {
		return ""
	}
	parts := make([]string, 0, len(clean))
	for _, d := range clean {
		parts = append(parts, fmt.Sprintf("Host(`%s`)", d))
	}
	return strings.Join(parts, " || ")
}

// SwitchRoute atomically points Traefik to the candidate container/port, updating existing route files or creating a new route
func (t *TraefikRouteFlipper) SwitchRoute(stack, service, targetHost string, targetPort int, domain string, aliases ...string) error {
	return t.SwitchRouteWithDomains(stack, service, targetHost, targetPort, []string{domain}, aliases...)
}

// SwitchRouteWithDomains atomically points Traefik to targetHost:targetPort and ensures all declared domains are routed.
func (t *TraefikRouteFlipper) SwitchRouteWithDomains(stack, service, targetHost string, targetPort int, domains []string, aliases ...string) error {
	if err := os.MkdirAll(t.dynamicDir, 0755); err != nil {
		return fmt.Errorf("failed to create traefik dynamic config directory: %w", err)
	}

	cleanDomains := dedupeNonEmptyStrings(domains)
	targetURL := fmt.Sprintf("http://%s:%d", targetHost, targetPort)

	cleanStack := strings.ToLower(strings.TrimSpace(stack))
	names := dedupeNonEmptyStrings(append([]string{service}, aliases...))
	candidates := make([]string, 0, len(names)*2)
	for _, name := range names {
		if cleanStack != "" {
			candidates = append(candidates,
				filepath.Join(t.dynamicDir, fmt.Sprintf("%s-%s.yml", cleanStack, name)),
				filepath.Join(t.dynamicDir, fmt.Sprintf("%s-%s.yaml", cleanStack, name)),
			)
		} else {
			candidates = append(candidates,
				filepath.Join(t.dynamicDir, fmt.Sprintf("%s.yml", name)),
				filepath.Join(t.dynamicDir, fmt.Sprintf("%s.yaml", name)),
			)
		}
	}

	for _, p := range candidates {
		if updated, err := updateTraefikRouteFileURL(p, targetURL, cleanDomains...); err == nil && updated {
			if filepath.Base(t.dynamicDir) == "routes" && cleanStack != "" {
				_ = os.Remove(filepath.Join(filepath.Dir(t.dynamicDir), fmt.Sprintf("%s-%s.yaml", cleanStack, service)))
			}
			t.scrubDomainsFromOtherRouteFiles(p, cleanDomains)
			return nil
		}
	}

	// Fallback: scan existing dynamic route files for matching Host(`domain`) rule (never crossing into a different stack prefix)
	if len(cleanDomains) > 0 {
		if entries, err := os.ReadDir(t.dynamicDir); err == nil {
			for _, entry := range entries {
				if entry.IsDir() {
					continue
				}
				name := entry.Name()
				if !strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml") {
					continue
				}
				if cleanStack != "" && !strings.HasPrefix(strings.ToLower(name), cleanStack+"-") {
					continue
				}
				fullPath := filepath.Join(t.dynamicDir, name)
				data, err := os.ReadFile(fullPath)
				if err != nil {
					continue
				}
				text := string(data)
				matched := false
				for _, d := range cleanDomains {
					if containsExactHostDomain(text, d) {
						matched = true
						break
					}
				}
				if matched {
					if updated, err := updateTraefikRouteFileURL(fullPath, targetURL, cleanDomains...); err == nil && updated {
						t.scrubDomainsFromOtherRouteFiles(fullPath, cleanDomains)
						return nil
					}
				}
			}
		}
	}

	// Fall back to generating clean Traefik router config pointing directly at targetHost:targetPort
	if len(cleanDomains) == 0 {
		return fmt.Errorf("cannot create Traefik route for %s-%s: domain is empty", stack, service)
	}
	routeKey := service
	if cleanStack != "" {
		routeKey = fmt.Sprintf("%s-%s", cleanStack, service)
	}
	var writeErr error
	if targetHost != "" && targetHost != "127.0.0.1" {
		writeErr = t.flipRouteURLWithDomains(routeKey, cleanDomains, targetURL)
	} else {
		writeErr = t.FlipRouteWithDomains(routeKey, cleanDomains, targetPort)
	}
	if writeErr == nil {
		t.scrubDomainsFromOtherRouteFiles(filepath.Join(t.dynamicDir, fmt.Sprintf("%s.yaml", routeKey)), cleanDomains)
	}
	return writeErr
}

func containsExactHostDomain(content, domain string) bool {
	if domain == "" {
		return false
	}
	return strings.Contains(content, "Host(`"+domain+"`)") ||
		strings.Contains(content, `Host("`+domain+`")`) ||
		strings.Contains(content, "Host('"+domain+"')")
}

// scrubDomainsFromOtherRouteFiles removes accidentally merged Host(`<domain>`) clauses from sibling route files
// so `uat` and `prod` domains never remain double-bound in a single Traefik router.
func (t *TraefikRouteFlipper) scrubDomainsFromOtherRouteFiles(activePath string, domains []string) {
	if len(domains) == 0 {
		return
	}
	entries, err := os.ReadDir(t.dynamicDir)
	if err != nil {
		return
	}
	cleanActive := filepath.Clean(activePath)
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml") {
			continue
		}
		fullPath := filepath.Clean(filepath.Join(t.dynamicDir, name))
		if fullPath == cleanActive {
			continue
		}
		raw, rErr := os.ReadFile(fullPath)
		if rErr != nil {
			continue
		}
		orig := string(raw)
		hasAny := false
		for _, d := range domains {
			if containsExactHostDomain(orig, d) {
				hasAny = true
				break
			}
		}
		if !hasAny {
			continue
		}
		loc := traefikRuleLineRe.FindStringSubmatchIndex(orig)
		if loc == nil {
			continue
		}
		prefix := orig[loc[2]:loc[3]]
		openQuote := orig[loc[4]:loc[5]]
		expr := strings.TrimSpace(orig[loc[6]:loc[7]])
		closeQuote := orig[loc[8]:loc[9]]

		var kept []string
		removedAny := false
		for p := range strings.SplitSeq(expr, "||") {
			trimmedPart := strings.TrimSpace(p)
			drop := false
			for _, d := range domains {
				if containsExactHostDomain(trimmedPart, d) {
					drop = true
					removedAny = true
					break
				}
			}
			if !drop && trimmedPart != "" {
				kept = append(kept, trimmedPart)
			}
		}
		if len(kept) == 0 {
			_ = os.Remove(fullPath)
			continue
		}
		if !removedAny {
			continue
		}
		newLine := fmt.Sprintf("%s%s%s%s", prefix, openQuote, strings.Join(kept, " || "), closeQuote)
		updated := orig[:loc[0]] + newLine + orig[loc[1]:]
		tmp := fullPath + ".tmp"
		if os.WriteFile(tmp, []byte(updated), 0644) == nil {
			_ = os.Rename(tmp, fullPath)
		} else {
			_ = os.Remove(tmp)
		}
	}
}

func ensureDomainsInTraefikRule(content string, domains []string) string {
	missing := make([]string, 0, len(domains))
	for _, d := range dedupeNonEmptyStrings(domains) {
		if !strings.Contains(content, d) {
			missing = append(missing, fmt.Sprintf("Host(`%s`)", d))
		}
	}
	if len(missing) == 0 {
		return content
	}
	loc := traefikRuleLineRe.FindStringSubmatchIndex(content)
	if loc == nil {
		return content
	}
	prefix := content[loc[2]:loc[3]]
	openQuote := content[loc[4]:loc[5]]
	expr := strings.TrimSpace(content[loc[6]:loc[7]])
	closeQuote := content[loc[8]:loc[9]]

	if openQuote == "" {
		openQuote = `"`
		closeQuote = `"`
	}
	if strings.Contains(expr, "&&") {
		expr = fmt.Sprintf("(%s)", expr)
	}
	updatedLine := fmt.Sprintf("%s%s%s || %s%s", prefix, openQuote, expr, strings.Join(missing, " || "), closeQuote)
	return content[:loc[0]] + updatedLine + content[loc[1]:]
}

func updateTraefikRouteFileURL(path, targetURL string, requiredDomains ...string) (bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	content := string(data)
	if !traefikUpstreamURLRe.MatchString(content) {
		return false, nil
	}
	updated := traefikUpstreamURLRe.ReplaceAllString(content, fmt.Sprintf("url: %s", targetURL))
	if len(requiredDomains) > 0 {
		updated = ensureDomainsInTraefikRule(updated, requiredDomains)
	}
	tmpPath := path + ".tmp"
	if err := os.WriteFile(tmpPath, []byte(updated), 0644); err != nil {
		return false, err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return false, err
	}
	return true, nil
}

func (t *TraefikRouteFlipper) detectDefaultEntryPoint() string {
	entries, err := os.ReadDir(t.dynamicDir)
	if err != nil {
		return "websecure"
	}
	sawWeb := false
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(t.dynamicDir, name))
		if err != nil {
			continue
		}
		text := string(data)
		if strings.Contains(text, "websecure") {
			return "websecure"
		}
		if strings.Contains(text, "- web") || strings.Contains(text, `- "web"`) {
			sawWeb = true
		}
	}
	if sawWeb {
		return "web"
	}
	return "websecure"
}

// FlipRoute atomically points Traefik domain traffic to the target host port on loopback
func (t *TraefikRouteFlipper) FlipRoute(service, domain string, targetPort int) error {
	return t.FlipRouteWithDomains(service, []string{domain}, targetPort)
}

// FlipRouteWithDomains atomically points one or more Traefik domains to the target host port on loopback
func (t *TraefikRouteFlipper) FlipRouteWithDomains(service string, domains []string, targetPort int) error {
	return t.flipRouteURLWithDomains(service, domains, fmt.Sprintf("http://127.0.0.1:%d", targetPort))
}

func (t *TraefikRouteFlipper) flipRouteURL(service, domain, upstreamURL string) error {
	return t.flipRouteURLWithDomains(service, []string{domain}, upstreamURL)
}

func (t *TraefikRouteFlipper) flipRouteURLWithDomains(service string, domains []string, upstreamURL string) error {
	rule := FormatHostRule(domains...)
	if rule == "" {
		return fmt.Errorf("cannot flip Traefik route for %s: domain is empty", service)
	}
	if err := os.MkdirAll(t.dynamicDir, 0755); err != nil {
		return fmt.Errorf("failed to create traefik dynamic config directory: %w", err)
	}

	entryPoint := t.detectDefaultEntryPoint()

	content := fmt.Sprintf(`http:
  routers:
    %s-router:
      rule: %q
      service: "%s-svc"
      entryPoints:
        - %q
  services:
    %s-svc:
      loadBalancer:
        servers:
          - url: %q
`, service, rule, service, entryPoint, service, upstreamURL)

	finalPath := filepath.Join(t.dynamicDir, fmt.Sprintf("%s.yaml", service))
	tmpPath := filepath.Join(t.dynamicDir, fmt.Sprintf("%s.yaml.tmp", service))

	// Write to temporary file first
	if err := os.WriteFile(tmpPath, []byte(content), 0644); err != nil {
		return fmt.Errorf("failed to write temporary traefik route file: %w", err)
	}

	// Atomic rename ensures Traefik inotify picks up complete valid YAML instantly
	if err := os.Rename(tmpPath, finalPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("failed to atomically rename traefik route: %w", err)
	}

	return nil
}

// SetCanaryRoute sets up Traefik weighted round-robin splitting between active and candidate ports
func (t *TraefikRouteFlipper) SetCanaryRoute(service, domain string, activePort, candidatePort int, candidateWeight int) error {
	return t.SetCanaryRouteWithDomains(service, []string{domain}, activePort, candidatePort, candidateWeight)
}

// SetCanaryRouteWithDomains sets up Traefik weighted round-robin splitting across one or more domains
func (t *TraefikRouteFlipper) SetCanaryRouteWithDomains(service string, domains []string, activePort, candidatePort int, candidateWeight int) error {
	if candidateWeight <= 0 {
		return t.FlipRouteWithDomains(service, domains, activePort)
	}
	if candidateWeight >= 100 {
		return t.FlipRouteWithDomains(service, domains, candidatePort)
	}

	rule := FormatHostRule(domains...)
	if rule == "" {
		return fmt.Errorf("cannot set canary route for %s: domain is empty", service)
	}

	activeWeight := 100 - candidateWeight

	if err := os.MkdirAll(t.dynamicDir, 0755); err != nil {
		return fmt.Errorf("failed to create traefik dynamic config directory: %w", err)
	}

	entryPoint := t.detectDefaultEntryPoint()

	content := fmt.Sprintf(`http:
  routers:
    %s-router:
      rule: %q
      service: "%s-wrr"
      entryPoints:
        - %q
  services:
    %s-wrr:
      weighted:
        services:
          - name: "%s-active"
            weight: %d
          - name: "%s-candidate"
            weight: %d
    %s-active:
      loadBalancer:
        servers:
          - url: "http://127.0.0.1:%d"
    %s-candidate:
      loadBalancer:
        servers:
          - url: "http://127.0.0.1:%d"
`, service, rule, service, entryPoint, service, service, activeWeight, service, candidateWeight, service, activePort, service, candidatePort)

	finalPath := filepath.Join(t.dynamicDir, fmt.Sprintf("%s.yaml", service))
	tmpPath := filepath.Join(t.dynamicDir, fmt.Sprintf("%s.yaml.tmp", service))

	if err := os.WriteFile(tmpPath, []byte(content), 0644); err != nil {
		return fmt.Errorf("failed to write temporary traefik canary route file: %w", err)
	}

	if err := os.Rename(tmpPath, finalPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("failed to atomically rename traefik canary route: %w", err)
	}

	return nil
}

// SyncMultiNodeRoute writes a multi-replica Traefik load-balancer route spanning local and remote WireGuard mesh upstreams.
func (t *TraefikRouteFlipper) SyncMultiNodeRoute(stack, service string, domains []string, upstreamURLs []string, healthPath string) error {
	cleanDomains := dedupeNonEmptyStrings(domains)
	cleanUpstreams := dedupeNonEmptyStrings(upstreamURLs)
	rule := FormatHostRule(cleanDomains...)
	if rule == "" || len(cleanUpstreams) == 0 {
		return fmt.Errorf("cannot sync multi-node Traefik route for %s-%s: domains or upstreams empty", stack, service)
	}
	if err := os.MkdirAll(t.dynamicDir, 0755); err != nil {
		return fmt.Errorf("failed to create traefik dynamic config directory: %w", err)
	}

	routeKey := service
	if stack != "" {
		routeKey = fmt.Sprintf("%s-%s", stack, service)
	}
	entryPoint := t.detectDefaultEntryPoint()
	probePath := cmp.Or(strings.TrimSpace(healthPath), "/health")
	if !strings.HasPrefix(probePath, "/") {
		probePath = "/" + probePath
	}

	var b strings.Builder
	fmt.Fprintf(&b, `http:
  routers:
    %s-router:
      rule: %q
      service: "%s-svc"
      entryPoints:
        - %q
  services:
    %s-svc:
      loadBalancer:
`, routeKey, rule, routeKey, entryPoint, routeKey)

	if len(cleanUpstreams) > 1 {
		fmt.Fprintf(&b, `        healthCheck:
          path: %q
          interval: "10s"
          timeout: "3s"
`, probePath)
	}

	b.WriteString("        servers:\n")
	for _, u := range cleanUpstreams {
		fmt.Fprintf(&b, "          - url: %q\n", u)
	}

	finalPath := filepath.Join(t.dynamicDir, fmt.Sprintf("%s.yaml", routeKey))
	tmpPath := filepath.Join(t.dynamicDir, fmt.Sprintf("%s.yaml.tmp", routeKey))
	if err := os.WriteFile(tmpPath, []byte(b.String()), 0644); err != nil {
		return fmt.Errorf("failed to write temporary multi-node traefik route file: %w", err)
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("failed to atomically rename multi-node traefik route: %w", err)
	}

	// Remove any legacy duplicate single-name route file if stack-prefixed route was written
	if routeKey != service {
		_ = os.Remove(filepath.Join(t.dynamicDir, fmt.Sprintf("%s.yaml", service)))
		_ = os.Remove(filepath.Join(t.dynamicDir, fmt.Sprintf("%s.yml", service)))
	}
	return nil
}

// RemoveRoute removes the dynamic Traefik route file for an ephemeral preview or retired service
func (t *TraefikRouteFlipper) RemoveRoute(service string) error {
	for _, ext := range []string{"yaml", "yml"} {
		path := filepath.Join(t.dynamicDir, fmt.Sprintf("%s.%s", service, ext))
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("failed to remove traefik route file: %w", err)
		}
	}
	return nil
}

func sanitizeFunnelKey(tunnelID string) string {
	raw := strings.ToLower(strings.TrimSpace(tunnelID))
	var b strings.Builder
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	clean := strings.Trim(b.String(), "-")
	if clean == "" {
		return "default"
	}
	return clean
}

// WriteFunnelRoute atomically creates or updates an ephemeral developer localhost tunnel route (`funnel-<id>.yaml`).
func (t *TraefikRouteFlipper) WriteFunnelRoute(tunnelID, domain, upstreamURL string) error {
	cleanDomain := strings.TrimSpace(domain)
	if cleanDomain == "" || strings.TrimSpace(upstreamURL) == "" {
		return fmt.Errorf("funnel route requires non-empty domain and upstreamURL")
	}
	key := "funnel-" + sanitizeFunnelKey(tunnelID)
	return t.flipRouteURLWithDomains(key, []string{cleanDomain}, strings.TrimSpace(upstreamURL))
}

// RemoveFunnelRoute removes an ephemeral developer localhost tunnel route (`funnel-<id>.yaml`).
func (t *TraefikRouteFlipper) RemoveFunnelRoute(tunnelID string) error {
	key := "funnel-" + sanitizeFunnelKey(tunnelID)
	return t.RemoveRoute(key)
}
