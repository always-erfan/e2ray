package platform

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestParsePort(t *testing.T) {
	for _, in := range []string{"1", " 443 ", "65535"} {
		if _, err := ParsePort(in); err != nil {
			t.Errorf("ParsePort(%q) error = %v", in, err)
		}
	}
	for _, in := range []string{"", "0", "-1", "65536", "abc", "80/tcp"} {
		if _, err := ParsePort(in); err == nil {
			t.Errorf("ParsePort(%q) accepted", in)
		}
	}
}

func TestFreePortAndInterfaceChecks(t *testing.T) {
	port, err := FreePort()
	if err != nil || port < 1 || port > 65535 {
		t.Fatalf("FreePort = %d, %v", port, err)
	}
	if InterfaceExists("") {
		t.Error("empty interface name reported as present")
	}
	if InterfaceExists("definitely-not-an-interface-e2ray-test") {
		t.Error("nonexistent interface reported as present")
	}
	// Reading TUN interface names is read-only and must never panic.
	_ = TUNInterfaces()
}

func TestResolveServerIPs(t *testing.T) {
	ips, err := ResolveServerIPs(context.Background(), " 192.0.2.10 ", 443)
	if err != nil || len(ips) != 1 || ips[0] != "192.0.2.10" {
		t.Fatalf("IPv4 literal = %v, %v", ips, err)
	}
	ips, err = ResolveServerIPs(context.Background(), "2001:db8::10", 443)
	if err != nil || len(ips) != 1 || ips[0] != "2001:db8::10" {
		t.Fatalf("IPv6 literal = %v, %v", ips, err)
	}
	if _, err := ResolveServerIPs(context.Background(), "", 443); err == nil {
		t.Error("empty server resolved")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ResolveServerIPs(ctx, "example.invalid", 443); err == nil {
		t.Error("cancelled resolution succeeded")
	}
	// localhost is defined by the hosts file on supported platforms.
	if ips, err := ResolveServerIPs(context.Background(), "localhost", 443); err == nil && len(ips) == 0 {
		t.Error("localhost resolved to no addresses")
	}
}

func TestFetchPublicIP(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ip":"203.0.113.4"}`))
		case "/plain":
			_, _ = w.Write([]byte(" 198.51.100.7\n"))
		case "/ipv6":
			_, _ = w.Write([]byte("2001:db8::1"))
		case "/html":
			_, _ = w.Write([]byte("<html><body>Your IP: 203.0.113.99</body></html>"))
		case "/bad":
			_, _ = w.Write([]byte("no address here"))
		default:
			http.Error(w, "nope", http.StatusBadGateway)
		}
	}))
	defer server.Close()

	cases := map[string]string{
		"/json": "203.0.113.4", "/plain": "198.51.100.7", "/ipv6": "2001:db8::1", "/html": "203.0.113.99",
	}
	for path, want := range cases {
		ip, latency, err := FetchPublicIP(context.Background(), server.URL+path, 2*time.Second)
		if err != nil || ip != want || latency < 0 {
			t.Errorf("FetchPublicIP(%s) = %q, %d, %v; want %q", path, ip, latency, err, want)
		}
	}
	if _, _, err := FetchPublicIP(context.Background(), server.URL+"/bad", time.Second); err == nil {
		t.Error("malformed response accepted")
	}
	if _, _, err := FetchPublicIP(context.Background(), server.URL+"/status", time.Second); err == nil {
		t.Error("HTTP error accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := FetchPublicIP(ctx, server.URL+"/json", time.Second); err == nil {
		t.Error("cancelled request succeeded")
	}
}

func TestSnapshotStructure(t *testing.T) {
	sum := Snapshot()
	if sum.Interfaces == nil {
		// No interfaces can happen only in restricted sandboxes; the slice
		// may be nil, so only sanity-check fields that are safe to assert.
		return
	}
	for _, name := range sum.Interfaces {
		if name == "" || strings.ContainsAny(name, " \n") {
			t.Fatalf("invalid interface name in snapshot: %q", name)
		}
	}
	for _, dns := range sum.DNS {
		if dns == "" {
			t.Fatalf("empty DNS entry in snapshot: %+v", sum)
		}
	}
}
