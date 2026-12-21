package xray

import (
	"context"
	"os"
	"os/exec"
	"testing"

	"github.com/always-erfan/e2ray/internal/engine"
	"github.com/always-erfan/e2ray/internal/model"
)

func testResolver() *engine.Resolver {
	return &engine.Resolver{Roots: []string{os.Getenv("E2RAY_TEST_ENGINES_DIR"), "/opt/happ/bin/tun", "/opt/happ/bin/core"}}
}

func TestPrepareAndCheckWithRealXrayAndSingBox(t *testing.T) {
	r := testResolver()
	xb, err := r.Find(model.EngineXray)
	if err != nil {
		t.Skipf("xray binary not available: %v", err)
	}
	sb, err := r.Find(model.EngineSingBox)
	if err != nil {
		t.Skipf("sing-box binary not available: %v", err)
	}
	e := New(r)
	profiles := []*model.Profile{
		{ID: "vless-xhttp", Name: "VLESS XHTTP", Protocol: model.ProtocolVLESS, Engine: model.EngineXray, Server: "example.com", Port: 443, UUID: "11111111-1111-4111-8111-111111111111", Security: "tls", TLS: model.TLSConfig{Enabled: true, ServerName: "example.com"}, Transport: model.TransportConfig{Type: "xhttp", Path: "/xhttp", Host: "example.com"}},
		{ID: "vless-reality", Name: "VLESS Reality", Protocol: model.ProtocolVLESS, Engine: model.EngineXray, Server: "example.com", Port: 443, UUID: "11111111-1111-4111-8111-111111111111", Security: "reality", TLS: model.TLSConfig{Enabled: true, ServerName: "example.com", RealityPublicKey: "4Fb56pTR-dOxEXOjgw7TS_4i3qUIcnvU1a7mLP6j8CQ", RealityShortID: "6ba85179e30d4fc2"}},
		{ID: "vmess-ws", Name: "VMess WS", Protocol: model.ProtocolVMess, Engine: model.EngineXray, Server: "example.com", Port: 443, UUID: "11111111-1111-4111-8111-111111111111", Security: "tls", TLS: model.TLSConfig{Enabled: true, ServerName: "example.com"}, Transport: model.TransportConfig{Type: "ws", Path: "/ws", Host: "example.com"}},
		{ID: "trojan", Name: "Trojan", Protocol: model.ProtocolTrojan, Engine: model.EngineXray, Server: "example.com", Port: 443, Security: "tls", TLS: model.TLSConfig{Enabled: true, ServerName: "example.com"}},
		{ID: "ss", Name: "Shadowsocks", Protocol: model.ProtocolShadowsocks, Engine: model.EngineXray, Server: "example.com", Port: 8388, Method: "aes-256-gcm"},
	}
	for _, p := range profiles {
		t.Run(string(p.ID), func(t *testing.T) {
			req := &engine.Request{Profile: p, Secrets: model.Secrets{Password: "secret-pass"}, Settings: model.DefaultSettings(), WorkDir: t.TempDir(), TUNName: "e2ray0"}
			spec, err := e.Prepare(context.Background(), req)
			if err != nil {
				t.Fatalf("prepare: %v", err)
			}
			if len(spec.Files) != 2 {
				t.Fatalf("expected 2 config files, got %d", len(spec.Files))
			}
			for _, f := range spec.Files {
				if err := os.WriteFile(f.Path, f.Data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			xrayPath := spec.Files[0].Path
			out, err := exec.Command(xb.Path, "run", "-test", "-c", xrayPath).CombinedOutput()
			if err != nil {
				t.Fatalf("xray rejected generated config: %v\n%s\n%s", err, out, string(spec.Files[0].Data))
			}
			out, err = exec.Command(sb.Path, "check", "-c", spec.Files[1].Path).CombinedOutput()
			if err != nil {
				t.Fatalf("sing-box rejected TUN frontend: %v\n%s\n%s", err, out, string(spec.Files[1].Data))
			}
			if req.Settings.KillSwitch {
				t.Log("kill switch tested elsewhere")
			}
		})
	}
}

func TestTUNFrontendHonorsAllowLAN(t *testing.T) {
	p := &model.Profile{ID: "lan", Protocol: model.ProtocolVLESS, Server: "example.com", Port: 443, Routing: model.RoutingConfig{Mode: "rule", BypassLAN: true}}
	req := &engine.Request{Profile: p, Settings: model.DefaultSettings()}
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
	if !hasPrivate(buildTUNFrontend(1080, req)) {
		t.Fatal("expected private LAN bypass rule when AllowLAN is enabled")
	}
	req.Settings.AllowLAN = false
	if hasPrivate(buildTUNFrontend(1080, req)) {
		t.Fatal("private LAN bypass rule must be removed when AllowLAN is disabled")
	}
	req.Settings.AllowLAN = true
	p.Routing.Mode = "global"
	if hasPrivate(buildTUNFrontend(1080, req)) {
		t.Fatal("global routing mode must not add private bypass rule")
	}
}
