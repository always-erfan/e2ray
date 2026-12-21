package openconnect

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/always-erfan/e2ray/internal/engine"
	"github.com/always-erfan/e2ray/internal/model"
)

func TestPrepareBuildsConfigFile(t *testing.T) {
	r := &engine.Resolver{Roots: []string{os.Getenv("E2RAY_TEST_ENGINES_DIR")}}
	b, err := r.Find(model.EngineOpenConnect)
	if err != nil {
		t.Skipf("openconnect binary not available: %v", err)
	}
	e := New(r)
	p := &model.Profile{
		ID: "oc-test", Name: "Corp VPN", Protocol: model.ProtocolOpenConnect, Engine: model.EngineOpenConnect,
		Server: "vpn.example.com", Port: 443, Username: "alice",
		RawFormat: string(model.FormatOpenConnect),
		Metadata:  map[string]string{"protocol": "globalprotect", "authGroup": "staff", "noDTLS": "true"},
	}
	work := t.TempDir()
	req := &engine.Request{
		Profile: p, Settings: model.DefaultSettings(), WorkDir: work, TUNName: "e2ray0",
		Secrets: model.Secrets{Password: "hunter2", ClientCert: "-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----\n", ClientKey: "KEYDATA"},
	}
	spec, err := e.Prepare(context.Background(), req)
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	if len(spec.Processes) != 1 {
		t.Fatalf("expected one process, got %d", len(spec.Processes))
	}
	args := spec.Processes[0].Args
	joined := strings.Join(args, " ")
	if strings.Contains(joined, "hunter2") || strings.Contains(joined, "KEYDATA") {
		t.Fatalf("secret leaked into argv: %s", joined)
	}
	if !strings.Contains(joined, "--passwd-on-stdin") || !strings.Contains(joined, "--config") || !strings.Contains(joined, "--interface e2ray0") {
		t.Fatalf("unexpected argv: %s", args)
	}
	var cfg, cert, key string
	for _, f := range spec.Files {
		if err := os.WriteFile(f.Path, f.Data, f.Mode); err != nil {
			t.Fatal(err)
		}
		switch {
		case strings.HasSuffix(f.Path, ".conf"):
			cfg = f.Path
		case strings.HasSuffix(f.Path, ".crt") && !strings.Contains(f.Path, "-ca"):
			cert = f.Path
		case strings.HasSuffix(f.Path, ".key"):
			key = f.Path
		}
	}
	data, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{"protocol=gp", "user=\"alice\"", "authgroup=\"staff\"", "no-dtls", "certificate=" + cert, "sslkey=" + key} {
		if !strings.Contains(text, want) {
			t.Fatalf("config missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "hunter2") {
		t.Fatalf("password leaked into config file:\n%s", text)
	}

	// Run openconnect with the real config to confirm the option names parse.
	// It should fail to connect (nothing listens on the test server) rather
	// than reject configuration syntax.
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, b.Path, append(args, "https://127.0.0.1:1")...)
	cmd.Dir = work
	cmd.Stdin = strings.NewReader("hunter2\n")
	out, _ := cmd.CombinedOutput()
	output := string(out)
	for _, bad := range []string{"unrecognized option", "Invalid option", "Unknown option", "error reading"} {
		if strings.Contains(strings.ToLower(output), strings.ToLower(bad)) {
			t.Fatalf("openconnect rejected generated config: %v\n%s\n%s", bad, output, text)
		}
	}
	if !strings.Contains(output, "127.0.0.1") && !strings.Contains(output, "Failed to connect") && !strings.Contains(output, "Connection refused") && !strings.Contains(output, "SSL") {
		t.Logf("openconnect output (unexpected but not necessarily config failure):\n%s", output)
	}
}

func TestNormalizeProtocol(t *testing.T) {
	cases := map[string]string{
		"": "anyconnect", "cisco": "anyconnect", "ocserv": "anyconnect",
		"globalprotect": "gp", "pan": "gp", "gp": "gp", "pulse": "pulse", "puls": "pulse",
		"juniper": "nc", "networkconnect": "nc", "array": "array",
		"fortinet": "fortinet", "fortigate": "fortinet", "f5": "f5", "bigip": "f5",
	}
	for in, want := range cases {
		if got := normalizeProtocol(in); got != want {
			t.Errorf("normalizeProtocol(%q) = %q, want %q", in, got, want)
		}
	}
	_ = filepath.Join
}
