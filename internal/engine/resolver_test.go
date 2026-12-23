package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/always-erfan/e2ray/internal/model"
)

func writeFakeEngine(t *testing.T, dir, name, version string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name+exeSuffix())
	script := "#!/bin/sh\necho \"" + name + " version " + version + "\"\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func sha256File(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestResolverFindsVerifiesAndLists(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	root := t.TempDir()
	singbox := writeFakeEngine(t, root, "sing-box", "1.14.10")
	xray := writeFakeEngine(t, filepath.Join(root, "xray"), "xray", "26.7.28")
	platformKey := runtime.GOOS + "-" + runtime.GOARCH
	manifest := Manifest{
		Schema: 1,
		Engines: []ManifestEntry{
			{
				Name: "sing-box", Version: "1.14.10", License: "GPL-3.0-or-later", Homepage: "https://sing-box.sagernet.org/",
				Artifacts: map[string]ManifestArtifact{platformKey: {Path: "sing-box", SHA256: sha256File(t, singbox), Size: 1}},
			},
			{
				Name: "xray", Version: "26.7.28", License: "MPL-2.0", Homepage: "https://github.com/XTLS/Xray-core",
				Artifacts: map[string]ManifestArtifact{platformKey: {Path: "xray", SHA256: strings.Repeat("0", 64)}},
			},
		},
	}
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "manifest.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	r := &Resolver{DataDir: t.TempDir(), Roots: []string{root}, Manifest: LoadManifest([]string{root})}
	if r.Manifest == nil {
		t.Fatal("manifest was not loaded")
	}

	b, err := r.Find(model.EngineSingBox)
	if err != nil {
		t.Fatal(err)
	}
	if b.Path != singbox || b.Version != "1.14.10" || !b.Verified || !b.Bundled || b.License != "GPL-3.0-or-later" {
		t.Fatalf("sing-box binary = %+v", b)
	}
	xb, err := r.Find(model.EngineXray)
	if err != nil {
		t.Fatal(err)
	}
	if xb.Path != xray || xb.Version != "26.7.28" || xb.Verified || xb.License != "MPL-2.0" {
		t.Fatalf("xray binary = %+v", xb)
	}
	if ok, reason := r.Verify(xb); ok || reason != "SHA-256 mismatch" {
		t.Fatalf("Verify(tampered xray) = %v, %q", ok, reason)
	}
	if _, err := r.Find(model.EngineOpenVPN); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("missing openvpn error = %v, want ErrUnavailable", err)
	}

	list := r.List()
	if len(list) != 5 {
		t.Fatalf("List returned %d entries", len(list))
	}
	byName := map[model.EngineKind]model.EngineInfo{}
	for _, info := range list {
		byName[info.Name] = info
	}
	if ssh := byName[model.EngineSSH]; !ssh.Available || !ssh.Bundled || !ssh.Verified || ssh.Version != "built-in" {
		t.Fatalf("SSH built-in info = %+v", ssh)
	}
	if info := byName[model.EngineSingBox]; !info.Available || !info.Verified || !info.Bundled || info.Error != "" {
		t.Fatalf("sing-box info = %+v", info)
	}
	if info := byName[model.EngineXray]; !info.Available || info.Verified || info.Error != "" {
		t.Fatalf("xray info = %+v", info)
	}
	if info := byName[model.EngineOpenVPN]; info.Available || info.Error == "" {
		t.Fatalf("openvpn info = %+v", info)
	}
}

func TestResolverSearchOrderAndVerification(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	first := t.TempDir()
	second := t.TempDir()
	writeFakeEngine(t, filepath.Join(first, "xray"), "xray", "1.0.0")
	writeFakeEngine(t, second, "xray", "2.0.0")
	r := &Resolver{DataDir: t.TempDir(), Roots: []string{first, second}}
	b, err := r.Find(model.EngineXray)
	if err != nil {
		t.Fatal(err)
	}
	if b.Version != "1.0.0" || b.Verified {
		t.Fatalf("first root binary = %+v", b)
	}
	if ok, reason := (&Resolver{}).Verify(b); ok || reason != "no engine manifest available" {
		t.Fatalf("verify without manifest = %v, %q", ok, reason)
	}
	// A manifest with no artifact for this platform fails verification.
	r.Manifest = &Manifest{Schema: 1, Engines: []ManifestEntry{{Name: "xray", Version: "2.0.0", Artifacts: map[string]ManifestArtifact{"plan9-mips": {SHA256: "abc"}}}}}
	if ok, reason := r.Verify(b); ok || !strings.Contains(reason, "not pinned") {
		t.Fatalf("verify missing platform = %v, %q", ok, reason)
	}
	r.Manifest = &Manifest{Schema: 1, Engines: []ManifestEntry{{Name: "xray", Version: "2.0.0", Artifacts: map[string]ManifestArtifact{runtime.GOOS + "-" + runtime.GOARCH: {Path: "xray"}}}}}
	if ok, reason := r.Verify(b); ok || !strings.Contains(reason, "no SHA-256") {
		t.Fatalf("verify missing hash = %v, %q", ok, reason)
	}
}

func TestLoadManifestRejectsInvalid(t *testing.T) {
	root := t.TempDir()
	if LoadManifest([]string{root}) != nil {
		t.Fatal("missing manifest loaded")
	}
	if err := os.WriteFile(filepath.Join(root, "manifest.json"), []byte(`{"schema":0}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if LoadManifest([]string{root}) != nil {
		t.Fatal("schema 0 manifest loaded")
	}
	if err := os.WriteFile(filepath.Join(root, "manifest.json"), []byte(`{"schema":1,"engines":[{"name":"xray"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	m := LoadManifest([]string{root})
	if m == nil || len(m.Engines) != 1 || m.Engines[0].Name != "xray" {
		t.Fatalf("valid manifest = %+v", m)
	}
}

func TestProbeVersionNotFound(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	if b, err := (&Resolver{Roots: []string{t.TempDir()}, DataDir: t.TempDir()}).Find(model.EngineSingBox); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Find on empty resolver = %+v, %v", b, err)
	}
	if b, err := (&Resolver{}).Find(model.EngineSSH); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Find(SSH) = %+v, %v", b, err)
	}
	_ = context.Background()
}

func TestNewResolverRepoRootsRequireGoModule(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	t.Setenv("E2RAY_ENGINES_DIR", "")
	dir := t.TempDir()
	t.Chdir(dir)
	hasRoot := func(r *Resolver, want string) bool {
		for _, root := range r.Roots {
			if root == want {
				return true
			}
		}
		return false
	}
	devRoot := filepath.Join("engines", "bin", runtime.GOOS+"-"+runtime.GOARCH)
	r := NewResolver(t.TempDir())
	if hasRoot(r, devRoot) || hasRoot(r, filepath.Join("engines", "bin")) {
		t.Fatalf("repository roots added without go.mod: %v", r.Roots)
	}
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module devtest\n\ngo 1.26.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r = NewResolver(t.TempDir())
	if !hasRoot(r, devRoot) || !hasRoot(r, filepath.Join("engines", "bin")) {
		t.Fatalf("repository roots missing with go.mod: %v", r.Roots)
	}
	if err := os.MkdirAll("engines", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join("engines", "manifest.json"), []byte(`{"schema":1,"engines":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if m := LoadManifest(nil); m == nil || m.Schema != 1 {
		t.Fatalf("repository manifest not loaded with go.mod: %+v", m)
	}
	if err := os.Remove(filepath.Join(dir, "go.mod")); err != nil {
		t.Fatal(err)
	}
	if m := LoadManifest(nil); m != nil {
		t.Fatalf("repository manifest loaded without go.mod: %+v", m)
	}
}

func TestIsSystemPathBoundary(t *testing.T) {
	for _, p := range []string{"/usr/bin/xray", "/usr/local/bin/sing-box", "/bin/sh", "/usr/sbin/openvpn"} {
		if !isSystemPath(p) {
			t.Errorf("system path %q not detected", p)
		}
	}
	for _, p := range []string{"/usr/bin-other/xray", "/opt/e2ray/sing-box", "/usr/local/bin-evil/xray"} {
		if isSystemPath(p) {
			t.Errorf("non-system path %q flagged as system", p)
		}
	}
}
