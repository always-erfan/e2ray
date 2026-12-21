package openvpn

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/always-erfan/e2ray/internal/engine"
	"github.com/always-erfan/e2ray/internal/model"
)

func testResolver() *engine.Resolver {
	return &engine.Resolver{Roots: []string{os.Getenv("E2RAY_TEST_ENGINES_DIR")}}
}

func TestSanitizeRemovesDangerousDirectives(t *testing.T) {
	in := `client
dev tun
proto udp
remote vpn.example.com 1194
script-security 3
up /bin/sh -c "touch /tmp/e2ray-pwned"
down /bin/sh -c "rm -rf /tmp/x"
plugin /tmp/evil.so
management 127.0.0.1 7505
management-client
log /tmp/openvpn.log
writepid /tmp/openvpn.pid
auth-user-pass /home/user/secret.txt
setenv FOO bar
<ca>
-----BEGIN CERTIFICATE-----
abc
-----END CERTIFICATE-----
</ca>
`
	out, err := sanitizeConfig(in)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"up ", "down ", "plugin", "management", "log ", "writepid", "setenv", "script-security", "auth-user-pass"} {
		for _, line := range strings.Split(out, "\n") {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), bad) {
				t.Fatalf("directive %q survived sanitization in:\n%s", bad, out)
			}
		}
	}
	if !strings.Contains(out, "remote vpn.example.com 1194") || !strings.Contains(out, "<ca>") {
		t.Fatalf("safe configuration content was removed:\n%s", out)
	}
}

func TestPrepareConfigAcceptedByOpenVPN(t *testing.T) {
	r := testResolver()
	b, err := r.Find(model.EngineOpenVPN)
	if err != nil {
		t.Skipf("openvpn binary not available: %v", err)
	}
	e := New(r)
	raw := `client
dev tun
proto udp
remote vpn.example.com 1194
resolv-retry infinite
nobind
persist-tun
remote-cert-tls server
cipher AES-256-GCM
auth-nocache
verb 3
script-security 3
up /bin/sh -c "touch /tmp/e2ray-pwned"
plugin /tmp/evil.so
<ca>
-----BEGIN CERTIFICATE-----
MIIB
-----END CERTIFICATE-----
</ca>
`
	p := &model.Profile{ID: "ovpn-test", Name: "Test VPN", Protocol: model.ProtocolOpenVPN, Engine: model.EngineOpenVPN, Server: "vpn.example.com", Port: 1194, Raw: []byte(raw)}
	work := t.TempDir()
	req := &engine.Request{Profile: p, Secrets: model.Secrets{Username: "alice", Password: "s3cret"}, Settings: model.DefaultSettings(), WorkDir: work, TUNName: "e2ray0"}
	spec, err := e.Prepare(context.Background(), req)
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	var cfgPath, authPath string
	for _, f := range spec.Files {
		if err := os.WriteFile(f.Path, f.Data, f.Mode); err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(f.Path, ".conf") {
			cfgPath = f.Path
		}
		if strings.HasSuffix(f.Path, ".auth") {
			authPath = f.Path
		}
	}
	if cfgPath == "" || authPath == "" {
		t.Fatalf("expected config and auth files, got %+v", spec.Files)
	}
	if st, err := os.Stat(authPath); err != nil {
		t.Fatal(err)
	} else if st.Mode().Perm() != 0o600 {
		t.Fatalf("auth file mode = %o, want 600", st.Mode().Perm())
	}
	cfgBytes, _ := os.ReadFile(cfgPath)
	cfg := string(cfgBytes)
	for _, want := range []string{"dev e2ray0", "dev-type tun", "redirect-gateway def1", "persist-tun", "route-nopull"} {
		if !strings.Contains(cfg, want) {
			t.Fatalf("expected config to contain %q:\n%s", want, cfg)
		}
	}
	if strings.Contains(cfg, "up /bin/sh") || strings.Contains(cfg, "plugin") {
		t.Fatalf("unsafe directive leaked into config:\n%s", cfg)
	}
	if strings.Contains(cfg, "s3cret") {
		t.Fatalf("password leaked into OpenVPN config file")
	}
	if len(spec.Processes) != 1 || !hasArg(spec.Processes[0].Args, "--auth-user-pass", authPath) {
		t.Fatalf("expected --auth-user-pass argument, got %+v", spec.Processes[0].Args)
	}
	// Ask OpenVPN to parse the generated config and run its crypto self-test.
	args := append(append([]string(nil), spec.Processes[0].Args...), "--test-crypto")
	cmd := exec.Command(b.Path, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("openvpn rejected config: %v\n%s\n%s", err, out, cfg)
	}
	if strings.Contains(string(out), "DEPRECATED OPTION") {
		t.Fatalf("openvpn reported deprecated options: %s", out)
	}
}

func TestInlineExternalCertificates(t *testing.T) {
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(caPath, []byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := "client\ndev tun\nremote example.com 1194\nca " + caPath + "\n"
	p := &model.Profile{ID: "inline", SourceRef: filepath.Join(dir, "client.ovpn"), Metadata: map[string]string{"caPath": caPath}}
	if err := inlineExternalFiles(&cfg, p); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(cfg, "ca "+caPath) {
		t.Fatalf("external ca directive was not removed:\n%s", cfg)
	}
	if !strings.Contains(cfg, "<ca>\n-----BEGIN CERTIFICATE-----") {
		t.Fatalf("expected inline ca block:\n%s", cfg)
	}
}

func hasArg(args []string, flag, val string) bool {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == flag && args[i+1] == val {
			return true
		}
	}
	return false
}
