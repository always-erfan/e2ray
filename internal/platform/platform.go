// Package platform contains OS-specific networking inspection and small
// connectivity helpers used for verification and diagnostics.
package platform

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/always-erfan/e2ray/internal/model"
)

// FreePort returns an available loopback TCP port.
func FreePort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

// InterfaceExists reports whether a network interface with the exact name is
// currently present on the host.
func InterfaceExists(name string) bool {
	if name == "" {
		return false
	}
	_, err := net.InterfaceByName(name)
	return err == nil
}

// TUNInterfaces returns the names of interfaces that look like TUN devices.
func TUNInterfaces() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []string
	for _, iface := range ifaces {
		n := strings.ToLower(iface.Name)
		if strings.HasPrefix(n, "tun") || strings.HasPrefix(n, "utun") || strings.HasPrefix(n, "wg") || strings.HasPrefix(n, "e2ray") {
			out = append(out, iface.Name)
		}
	}
	return out
}

// ResolveServerIPs resolves a server hostname to A/AAAA records. IP literals
// are returned unchanged.
func ResolveServerIPs(ctx context.Context, server string, port int) ([]string, error) {
	server = strings.TrimSpace(server)
	if server == "" {
		return nil, fmt.Errorf("empty server")
	}
	if ip := net.ParseIP(server); ip != nil {
		return []string{ip.String()}, nil
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, server)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", server, err)
	}
	var out []string
	seen := map[string]bool{}
	for _, a := range addrs {
		s := a.IP.String()
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no addresses found for %s", server)
	}
	return out, nil
}

// PublicIPResponse is a small JSON payload used for public IP verification.
type PublicIPResponse struct {
	IP string `json:"ip"`
}

// FetchPublicIP queries a public IP echo service. The request uses normal
// system routing, so when a TUN default route is active it measures the
// tunnel exit address.
func FetchPublicIP(ctx context.Context, url string, timeout time.Duration) (string, int64, error) {
	if url == "" {
		url = "https://api.ipify.org?format=json"
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	client := &http.Client{Timeout: timeout}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("User-Agent", "e2ray-verifier/1.0")
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	latency := time.Since(start).Milliseconds()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return "", latency, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", latency, fmt.Errorf("public IP service returned HTTP %d", resp.StatusCode)
	}
	text := strings.TrimSpace(string(body))
	var parsed PublicIPResponse
	if json.Unmarshal([]byte(text), &parsed) == nil && parsed.IP != "" {
		return strings.TrimSpace(parsed.IP), latency, nil
	}
	if ip := net.ParseIP(text); ip != nil {
		return ip.String(), latency, nil
	}
	// Some services wrap the address in a tiny HTML page; extract the first
	// textual IP as a safe fallback.
	for _, f := range strings.FieldsFunc(text, func(r rune) bool {
		return !(r == '.' || r == ':' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F'))
	}) {
		if ip := net.ParseIP(f); ip != nil {
			return ip.String(), latency, nil
		}
	}
	return "", latency, fmt.Errorf("could not parse public IP from response")
}

// Snapshot collects a compact summary of the current host network.
func Snapshot() model.NetworkSummary {
	summary := model.NetworkSummary{}
	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			summary.Interfaces = append(summary.Interfaces, iface.Name)
			if addrs, aerr := iface.Addrs(); aerr == nil {
				for _, a := range addrs {
					if strings.Contains(a.String(), ":") {
						summary.IPv6Enabled = true
					}
				}
			}
		}
	}
	summary.DefaultInterface, summary.DefaultGateway = defaultRoute()
	summary.DNS = systemDNS()
	return summary
}

// ParsePort parses a numeric port string in the range 1-65535.
func ParsePort(s string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	return n, nil
}
