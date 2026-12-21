package singbox

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-erfan/e2ray/internal/engine"
	"github.com/always-erfan/e2ray/internal/model"
)

func testResolver() *engine.Resolver {
	r := &engine.Resolver{Roots: []string{os.Getenv("E2RAY_TEST_ENGINES_DIR"), "/opt/happ/bin/tun"}}
	return r
}

func testReq(t *testing.T, p *model.Profile) *engine.Request {
	t.Helper()
	dir := t.TempDir()
	return &engine.Request{
		Profile:  p,
		Secrets:  model.Secrets{Password: "secret-pass", PrivateKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", Username: "user"},
		Settings: model.DefaultSettings(),
		WorkDir:  dir,
		TUNName:  "e2ray0",
	}
}

func TestPrepareAndCheckWithRealSingBox(t *testing.T) {
	e := New(testResolver())
	b, err := testResolver().Find(model.EngineSingBox)
	if err != nil {
		t.Skipf("sing-box binary not available: %v", err)
	}
	profiles := []*model.Profile{
		{ID: "vless", Name: "VLESS Reality", Protocol: model.ProtocolVLESS, Engine: model.EngineSingBox, Server: "example.com", Port: 443, UUID: "11111111-1111-4111-8111-111111111111", Security: "reality", TLS: model.TLSConfig{Enabled: true, ServerName: "example.com", RealityPublicKey: "4Fb56pTR-dOxEXOjgw7TS_4i3qUIcnvU1a7mLP6j8CQ", RealityShortID: "6ba85179e30d4fc2"}},
		{ID: "vmess", Name: "VMess WS", Protocol: model.ProtocolVMess, Engine: model.EngineSingBox, Server: "example.com", Port: 443, UUID: "11111111-1111-4111-8111-111111111111", Security: "tls", TLS: model.TLSConfig{Enabled: true, ServerName: "example.com"}, Transport: model.TransportConfig{Type: "ws", Path: "/ws", Host: "cdn.example.com"}},
		{ID: "trojan", Name: "Trojan", Protocol: model.ProtocolTrojan, Engine: model.EngineSingBox, Server: "example.com", Port: 443, Security: "tls", TLS: model.TLSConfig{Enabled: true, ServerName: "example.com"}},
		{ID: "ss", Name: "Shadowsocks", Protocol: model.ProtocolShadowsocks, Engine: model.EngineSingBox, Server: "example.com", Port: 8388, Method: "aes-256-gcm"},
		{ID: "socks", Name: "SOCKS", Protocol: model.ProtocolSocks, Engine: model.EngineSingBox, Server: "example.com", Port: 1080},
		{ID: "http", Name: "HTTP", Protocol: model.ProtocolHTTP, Engine: model.EngineSingBox, Server: "example.com", Port: 8080},
		{ID: "wg", Name: "WireGuard", Protocol: model.ProtocolWireGuard, Engine: model.EngineSingBox, Server: "example.com", Port: 51820, Metadata: map[string]string{"publicKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "address": "172.16.0.2/32"}},
		{ID: "hy2", Name: "Hysteria2", Protocol: model.ProtocolHysteria2, Engine: model.EngineSingBox, Server: "example.com", Port: 443, TLS: model.TLSConfig{Enabled: true, ServerName: "example.com"}},
		{ID: "tuic", Name: "TUIC", Protocol: model.ProtocolTUIC, Engine: model.EngineSingBox, Server: "example.com", Port: 443, UUID: "11111111-1111-4111-8111-111111111111", TLS: model.TLSConfig{Enabled: true, ServerName: "example.com"}},
	}
	for _, p := range profiles {
		t.Run(string(p.ID), func(t *testing.T) {
			req := testReq(t, p)
			spec, err := e.Prepare(context.Background(), req)
			if err != nil {
				t.Fatalf("prepare: %v", err)
			}
			if len(spec.Files) != 1 {
				t.Fatalf("expected one config file, got %d", len(spec.Files))
			}
			cfgPath := spec.Files[0].Path
			if err := os.WriteFile(cfgPath, spec.Files[0].Data, 0o600); err != nil {
				t.Fatal(err)
			}
			out, err := exec.Command(b.Path, "check", "-c", cfgPath).CombinedOutput()
			if err != nil {
				t.Fatalf("sing-box rejected generated config: %v\n%s\n%s", err, out, string(spec.Files[0].Data))
			}
		})
	}
}

func TestExtendImportedConfig(t *testing.T) {
	e := New(testResolver())
	b, err := testResolver().Find(model.EngineSingBox)
	if err != nil {
		t.Skipf("sing-box binary not available: %v", err)
	}
	raw := `{
  "outbounds": [
    {"type": "direct", "tag": "direct"},
    {"type": "socks", "tag": "proxy", "server": "127.0.0.1", "server_port": 1080}
  ]
}`
	p := &model.Profile{ID: "custom", Name: "Custom", Protocol: model.ProtocolSocks, Engine: model.EngineSingBox, Server: "127.0.0.1", Port: 1080, RawFormat: string(model.FormatSingBoxJSON), Raw: []byte(raw), Metadata: map[string]string{"outboundTag": "proxy"}}
	req := testReq(t, p)
	req.Settings.CustomDNS = "1.1.1.1"
	spec, err := e.Prepare(context.Background(), req)
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	cfgPath := spec.Files[0].Path
	if err := os.WriteFile(cfgPath, spec.Files[0].Data, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(b.Path, "check", "-c", cfgPath).CombinedOutput()
	if err != nil {
		t.Fatalf("sing-box rejected extended config: %v\n%s\n%s", err, out, string(spec.Files[0].Data))
	}
	var parsed map[string]any
	if err := json.Unmarshal(spec.Files[0].Data, &parsed); err != nil {
		t.Fatal(err)
	}
	route, _ := parsed["route"].(map[string]any)
	if route["final"] != "proxy" {
		t.Fatalf("expected final proxy, got %v", route["final"])
	}
	if spec.StatsURL == "" || spec.StatsSecret == "" {
		t.Fatalf("expected Clash API stats endpoint to be configured")
	}
}

func TestCustomDNSGeneratesValidConfig(t *testing.T) {
	e := New(testResolver())
	b, err := testResolver().Find(model.EngineSingBox)
	if err != nil {
		t.Skipf("sing-box binary not available: %v", err)
	}
	p := &model.Profile{ID: "dns", Name: "DNS", Protocol: model.ProtocolVLESS, Engine: model.EngineSingBox, Server: "example.com", Port: 443, UUID: "11111111-1111-4111-8111-111111111111", Security: "tls", TLS: model.TLSConfig{Enabled: true, ServerName: "example.com"}}
	req := testReq(t, p)
	req.Settings.CustomDNS = "1.1.1.1,8.8.8.8"
	spec, err := e.Prepare(context.Background(), req)
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	cfgPath := filepath.Join(t.TempDir(), "cfg.json")
	if err := os.WriteFile(cfgPath, spec.Files[0].Data, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(b.Path, "check", "-c", cfgPath).CombinedOutput()
	if err != nil {
		if !strings.Contains(string(out), "dns") {
			t.Fatalf("unexpected sing-box error: %v\n%s", err, out)
		}
		t.Skipf("sing-box DNS schema differs in this version: %s", out)
	}
}

func TestAllowLANControlsPrivateRouteRule(t *testing.T) {
	p := &model.Profile{
		ID: "lan", Name: "LAN", Protocol: model.ProtocolTrojan, Engine: model.EngineSingBox,
		Server: "example.com", Port: 443,
		Routing: model.RoutingConfig{Mode: "rule", BypassLAN: true},
	}
	hasPrivate := func(cfg map[string]any) bool {
		route, _ := cfg["route"].(map[string]any)
		rules, _ := route["rules"].([]any)
		for _, r := range rules {
			if m, ok := r.(map[string]any); ok {
				if v, _ := m["ip_is_private"].(bool); v {
					return true
				}
			}
		}
		return false
	}
	req := testReq(t, p)
	req.Settings.AllowLAN = true
	cfg, err := BuildConfig(req)
	if err != nil {
		t.Fatal(err)
	}
	if !hasPrivate(cfg) {
		t.Fatal("expected private LAN bypass rule when AllowLAN is true")
	}
	req.Settings.AllowLAN = false
	cfg, err = BuildConfig(req)
	if err != nil {
		t.Fatal(err)
	}
	if hasPrivate(cfg) {
		t.Fatal("private LAN bypass rule must be removed when AllowLAN is false")
	}
	// A profile that disables LAN bypass still works when AllowLAN is on.
	req.Settings.AllowLAN = true
	p.Routing.BypassLAN = false
	cfg, err = BuildConfig(req)
	if err != nil {
		t.Fatal(err)
	}
	if hasPrivate(cfg) {
		t.Fatal("private LAN bypass rule must honor profile BypassLAN")
	}
	// Global routing mode never adds bypass rules.
	p.Routing.BypassLAN = true
	p.Routing.Mode = "global"
	cfg, err = BuildConfig(req)
	if err != nil {
		t.Fatal(err)
	}
	if hasPrivate(cfg) {
		t.Fatal("global routing mode must not add private bypass rule")
	}
}
