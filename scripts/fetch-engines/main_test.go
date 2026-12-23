package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/always-erfan/e2ray/internal/engine"
)

func sha(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func zipArchive(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, data := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func tarGzArchive(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, data := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestFetchPlatformZipAndTar(t *testing.T) {
	zipData := zipArchive(t, map[string][]byte{
		"bin/engine.exe": []byte("zip-binary"),
		"LICENSE":        []byte("license-text"),
	})
	tarData := tarGzArchive(t, map[string][]byte{
		"pkg/engine": []byte("tar-binary"),
	})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/e.zip":
			_, _ = w.Write(zipData)
		case "/e.tar.gz":
			_, _ = w.Write(tarData)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	manifest := &engine.Manifest{Schema: 1, Engines: []engine.ManifestEntry{
		{Name: "engine", Version: "1.0.0", Artifacts: map[string]engine.ManifestArtifact{
			"windows-amd64": {
				Path: "engine.exe", Size: int64(len("zip-binary")), SHA256: sha([]byte("zip-binary")),
				URL: server.URL + "/e.zip", Archive: "e.zip", ArchiveSHA256: sha(zipData), ArchiveSize: int64(len(zipData)),
				Files: []engine.ManifestFile{
					{Entry: "bin/engine.exe", Path: "engine.exe", SHA256: sha([]byte("zip-binary")), Size: int64(len("zip-binary")), Mode: "0755"},
					{Entry: "LICENSE", Path: "LICENSE-engine", SHA256: sha([]byte("license-text")), Size: int64(len("license-text")), Mode: "0644"},
				},
			},
			"linux-amd64": {
				Path: "engine", Size: int64(len("tar-binary")), SHA256: sha([]byte("tar-binary")),
				URL: server.URL + "/e.tar.gz", Archive: "e.tar.gz", ArchiveSHA256: sha(tarData), ArchiveSize: int64(len(tarData)),
				Files: []engine.ManifestFile{
					{Entry: "pkg/engine", Path: "engine", SHA256: sha([]byte("tar-binary")), Size: int64(len("tar-binary")), Mode: "0755"},
				},
			},
		}},
	}}
	out := t.TempDir()
	if err := fetchPlatform(manifest, "windows-amd64", out, false); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(out, "windows-amd64", "engine.exe"))
	if err != nil || string(data) != "zip-binary" {
		t.Fatalf("zip binary = %q, %v", data, err)
	}
	st, err := os.Stat(filepath.Join(out, "windows-amd64", "engine.exe"))
	if err != nil || st.Mode().Perm()&0o111 == 0 {
		t.Fatalf("zip binary not executable: %v, %v", st, err)
	}
	if lic, err := os.ReadFile(filepath.Join(out, "windows-amd64", "LICENSE-engine")); err != nil || string(lic) != "license-text" {
		t.Fatalf("zip license = %q, %v", lic, err)
	}
	if err := fetchPlatform(manifest, "linux-amd64", out, false); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(filepath.Join(out, "linux-amd64", "engine")); err != nil || string(data) != "tar-binary" {
		t.Fatalf("tar binary = %q, %v", data, err)
	}
	// Second run uses the verified local files without downloading.
	if err := fetchPlatform(manifest, "windows-amd64", out, false); err != nil {
		t.Fatal(err)
	}
}

func TestFetchPlatformRejectsTampering(t *testing.T) {
	zipData := zipArchive(t, map[string][]byte{"bin/engine": []byte("binary")})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(zipData)
	}))
	defer server.Close()
	makeArtifact := func(archiveHash, fileHash string) engine.ManifestArtifact {
		return engine.ManifestArtifact{
			Path: "engine", SHA256: fileHash, URL: server.URL + "/e.zip", Archive: "e.zip",
			ArchiveSHA256: archiveHash, ArchiveSize: int64(len(zipData)),
			Files: []engine.ManifestFile{{Entry: "bin/engine", Path: "engine", SHA256: fileHash, Size: 6, Mode: "0755"}},
		}
	}
	cases := []struct {
		name    string
		archive string
		file    string
	}{
		{"bad archive hash", sha([]byte("other")), sha([]byte("binary"))},
		{"bad file hash", sha(zipData), sha([]byte("different"))},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := &engine.Manifest{Schema: 1, Engines: []engine.ManifestEntry{{
				Name: "engine", Version: "1.0.0", Artifacts: map[string]engine.ManifestArtifact{"linux-amd64": makeArtifact(tc.archive, tc.file)},
			}}}
			out := t.TempDir()
			if err := fetchPlatform(m, "linux-amd64", out, false); err == nil {
				t.Fatal("tampered artifact was accepted")
			}
			if _, err := os.Stat(filepath.Join(out, "linux-amd64", "engine")); err == nil {
				t.Fatal("tampered engine was installed")
			}
		})
	}
	// A missing pinned member must fail even if other members verify.
	m := &engine.Manifest{Schema: 1, Engines: []engine.ManifestEntry{{
		Name: "engine", Version: "1.0.0", Artifacts: map[string]engine.ManifestArtifact{
			"linux-amd64": {
				Path: "engine", SHA256: sha([]byte("binary")), URL: server.URL + "/e.zip", Archive: "e.zip",
				ArchiveSHA256: sha(zipData), ArchiveSize: int64(len(zipData)),
				Files: []engine.ManifestFile{{Entry: "missing", Path: "engine", SHA256: sha([]byte("binary")), Mode: "0755"}},
			},
		},
	}}}
	missingOut := t.TempDir()
	if err := fetchPlatform(m, "linux-amd64", missingOut, false); err == nil {
		t.Fatal("archive missing a pinned file was accepted")
	}
	if entries, err := os.ReadDir(filepath.Join(missingOut, "linux-amd64")); err != nil || len(entries) != 0 {
		t.Fatalf("partial install left behind after failure: %v, %v", entries, err)
	}
}

func TestRunReadsManifestAndSafePaths(t *testing.T) {
	manifest := &engine.Manifest{Schema: 1, Engines: []engine.ManifestEntry{}}
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "manifest.json")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := run(path, t.TempDir(), "linux", "amd64", false, false); err == nil {
		t.Fatal("empty platform succeeded")
	}
	if err := run(path, t.TempDir(), "linux", "amd64", true, false); err == nil {
		t.Fatal("completely empty manifest succeeded")
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(bad, []byte(`{"schema":2}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := run(bad, t.TempDir(), "", "", false, false); err == nil {
		t.Fatal("unsupported schema accepted")
	}
	base := t.TempDir()
	for _, rel := range []string{"../evil", "/../../evil", ""} {
		if got, err := safeDestination(base, rel); err == nil && (got == "" || len(got) < len(base)) {
			t.Errorf("unsafe destination %q accepted as %q", rel, got)
		}
	}
	if got, err := safeDestination(base, "sub/file"); err != nil || got != filepath.Join(base, "sub", "file") {
		t.Fatalf("safeDestination = %q, %v", got, err)
	}
	if got := cleanEntry("./a/./b"); got != "a/b" {
		t.Fatalf("cleanEntry = %q", got)
	}
}
