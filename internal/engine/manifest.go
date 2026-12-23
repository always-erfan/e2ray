package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/always-erfan/e2ray/internal/model"
)

// Manifest describes pinned engine versions and integrity hashes.
type Manifest struct {
	Schema  int             `json:"schema"`
	Engines []ManifestEntry `json:"engines"`
}

// ManifestEntry is one engine release.
type ManifestEntry struct {
	Name      string                      `json:"name"`
	Version   string                      `json:"version"`
	License   string                      `json:"license"`
	Homepage  string                      `json:"homepage"`
	Source    string                      `json:"source,omitempty"`
	Artifacts map[string]ManifestArtifact `json:"artifacts"`
}

// ManifestArtifact pins one platform binary and its verified companion files.
type ManifestArtifact struct {
	Path          string         `json:"path"`
	SHA256        string         `json:"sha256"`
	URL           string         `json:"url,omitempty"`
	Size          int64          `json:"size,omitempty"`
	Archive       string         `json:"archive,omitempty"`
	ArchiveSHA256 string         `json:"archiveSha256,omitempty"`
	ArchiveSize   int64          `json:"archiveSize,omitempty"`
	Files         []ManifestFile `json:"files,omitempty"`
}

// ManifestFile pins one file extracted from a release archive. Path is relative
// to the platform engines directory; Entry is the path inside the archive.
type ManifestFile struct {
	Entry  string `json:"entry"`
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size,omitempty"`
	Mode   string `json:"mode,omitempty"`
}

// Find returns the entry and artifact for an engine on a platform.
func (m *Manifest) Find(name, goos, goarch string) (ManifestEntry, ManifestArtifact, bool) {
	if m == nil {
		return ManifestEntry{}, ManifestArtifact{}, false
	}
	key := goos + "-" + goarch
	for _, e := range m.Engines {
		if e.Name != name {
			continue
		}
		if a, ok := e.Artifacts[key]; ok {
			return e, a, true
		}
	}
	return ManifestEntry{}, ManifestArtifact{}, false
}

// LoadManifest reads the first manifest found in the search roots.
func LoadManifest(roots []string) *Manifest {
	exe, _ := os.Executable()
	candidates := []string{
		filepath.Join(filepath.Dir(exe), "engines", "manifest.json"),
	}
	if hasRepoModule() {
		candidates = append(candidates, "engines/manifest.json")
	}
	for _, r := range roots {
		candidates = append(candidates, filepath.Join(r, "manifest.json"))
	}
	for _, p := range candidates {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var m Manifest
		if err := json.Unmarshal(data, &m); err == nil && m.Schema > 0 {
			return &m
		}
	}
	return nil
}

var versionRe = regexp.MustCompile(`(?i)v?(\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.-]+)?)`)

func probeVersion(ctx context.Context, b *Binary) (string, error) {
	var args []string
	switch b.Kind {
	case model.EngineSingBox:
		args = []string{"version"}
	case model.EngineXray:
		args = []string{"version"}
	case model.EngineOpenVPN:
		args = []string{"--version"}
	case model.EngineOpenConnect:
		args = []string{"--version"}
	default:
		return "", nil
	}
	cmd := exec.CommandContext(ctx, b.Path, args...)
	out, err := cmd.CombinedOutput()
	if err != nil && len(out) == 0 {
		return "", err
	}
	first := strings.SplitN(strings.TrimSpace(string(out)), "\n", 2)[0]
	if m := versionRe.FindStringSubmatch(first); len(m) > 1 {
		return m[1], nil
	}
	return strings.TrimSpace(first), nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Verify checks a binary against the pinned manifest.
func (r *Resolver) Verify(b *Binary) (bool, string) {
	if r.Manifest == nil {
		return false, "no engine manifest available"
	}
	entry, artifact, ok := r.Manifest.Find(string(b.Kind), runtime.GOOS, runtime.GOARCH)
	if !ok {
		return false, "engine is not pinned in the manifest"
	}
	if artifact.SHA256 == "" {
		return false, "manifest has no SHA-256 for this platform"
	}
	sum, err := fileSHA256(b.Path)
	if err != nil {
		return false, err.Error()
	}
	if !strings.EqualFold(sum, artifact.SHA256) {
		return false, "SHA-256 mismatch"
	}
	b.Verified = true
	b.Version = entry.Version
	return true, ""
}
