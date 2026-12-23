// Command fetch-engines downloads pinned engine releases, verifies their
// archive and per-file SHA-256 hashes, and installs them under engines/bin.
package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/always-erfan/e2ray/internal/engine"
)

func main() {
	manifestPath := flag.String("manifest", "engines/manifest.json", "path to the engine manifest")
	outDir := flag.String("out", "engines/bin", "directory for extracted platform files")
	targetOS := flag.String("os", runtime.GOOS, "target operating system")
	targetArch := flag.String("arch", runtime.GOARCH, "target architecture")
	all := flag.Bool("all", false, "fetch every platform in the manifest")
	force := flag.Bool("force", false, "re-download even when installed files match")
	flag.Parse()

	if err := run(*manifestPath, *outDir, *targetOS, *targetArch, *all, *force); err != nil {
		fmt.Fprintln(os.Stderr, "fetch-engines:", err)
		os.Exit(1)
	}
}

func run(manifestPath, outDir, targetOS, targetArch string, all, force bool) error {
	data, err := os.ReadFile(manifestPath)
	if err != nil {
		return fmt.Errorf("read manifest: %w", err)
	}
	var manifest engine.Manifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return fmt.Errorf("parse manifest: %w", err)
	}
	if manifest.Schema != 1 {
		return fmt.Errorf("unsupported manifest schema %d", manifest.Schema)
	}
	var keys []string
	if all {
		seen := map[string]bool{}
		for _, e := range manifest.Engines {
			for key := range e.Artifacts {
				if !seen[key] {
					seen[key] = true
					keys = append(keys, key)
				}
			}
		}
		sort.Strings(keys)
	} else {
		keys = []string{targetOS + "-" + targetArch}
	}
	if len(keys) == 0 {
		return errors.New("no artifacts selected")
	}
	for _, key := range keys {
		if err := fetchPlatform(&manifest, key, outDir, force); err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
	}
	return nil
}

func fetchPlatform(manifest *engine.Manifest, key, outDir string, force bool) error {
	destDir := filepath.Join(outDir, key)
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return err
	}
	client := &http.Client{Timeout: 10 * time.Minute}
	matched := 0
	for _, entry := range manifest.Engines {
		artifact, ok := entry.Artifacts[key]
		if !ok {
			continue
		}
		matched++
		if len(artifact.Files) == 0 {
			if artifact.SHA256 == "" {
				return fmt.Errorf("%s: artifact has no pinned files", entry.Name)
			}
			artifact.Files = []engine.ManifestFile{{
				Path: artifact.Path, SHA256: artifact.SHA256, Size: artifact.Size, Mode: "0755",
			}}
		}
		if !force && filesMatch(destDir, artifact.Files) {
			fmt.Printf("%s %s (%s/%s): already verified\n", entry.Name, entry.Version, key, entry.Version)
			continue
		}
		if err := downloadArtifact(client, entry.Name, artifact, destDir); err != nil {
			return err
		}
		if !filesMatch(destDir, artifact.Files) {
			return fmt.Errorf("%s: installed files failed verification", entry.Name)
		}
		fmt.Printf("%s %s (%s): verified %d files\n", entry.Name, entry.Version, key, len(artifact.Files))
	}
	if matched == 0 {
		return fmt.Errorf("no engines are pinned for %s", key)
	}
	return nil
}

func filesMatch(destDir string, files []engine.ManifestFile) bool {
	for _, f := range files {
		full, err := safeDestination(destDir, f.Path)
		if err != nil {
			return false
		}
		sum, size, err := fileDigest(full)
		if err != nil || (f.Size > 0 && size != f.Size) || !strings.EqualFold(sum, f.SHA256) {
			return false
		}
	}
	return true
}

func downloadArtifact(client *http.Client, name string, artifact engine.ManifestArtifact, destDir string) error {
	if artifact.URL == "" {
		return fmt.Errorf("%s: artifact has no download URL", name)
	}
	if artifact.ArchiveSHA256 == "" {
		return fmt.Errorf("%s: artifact has no archive SHA-256", name)
	}
	req, err := http.NewRequest(http.MethodGet, artifact.URL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "e2ray-engine-fetch")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download %s: %w", name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s: HTTP %s", name, resp.Status)
	}
	tmpDir, err := os.MkdirTemp("", "e2ray-engine-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)
	archiveName := artifact.Archive
	if archiveName == "" {
		archiveName = path.Base(artifact.URL)
	}
	archiveName = filepath.Base(archiveName)
	if archiveName == "." || archiveName == "/" || archiveName == "" {
		archiveName = "archive"
	}
	archivePath := filepath.Join(tmpDir, archiveName)
	f, err := os.Create(archivePath)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(f, h), resp.Body)
	closeErr := f.Close()
	if copyErr != nil {
		return fmt.Errorf("download %s: %w", name, copyErr)
	}
	if closeErr != nil {
		return closeErr
	}
	if artifact.ArchiveSize > 0 && n != artifact.ArchiveSize {
		return fmt.Errorf("download %s: archive size %d, want %d", name, n, artifact.ArchiveSize)
	}
	if !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), artifact.ArchiveSHA256) {
		return fmt.Errorf("download %s: archive SHA-256 mismatch", name)
	}
	// Extract into a staging directory inside destDir (same filesystem) so a
	// missing or tampered member never leaves a partial install behind.
	stagingDir, err := os.MkdirTemp(destDir, ".e2ray-staging-*")
	if err != nil {
		return fmt.Errorf("%s: create staging directory: %w", name, err)
	}
	defer os.RemoveAll(stagingDir)
	if err := extractVerified(archivePath, stagingDir, artifact.Files); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if err := commitStaged(stagingDir, destDir, artifact.Files); err != nil {
		return fmt.Errorf("%s: install verified files: %w", name, err)
	}
	return nil
}

// commitStaged moves fully verified files from the staging directory into the
// destination. Every archive member has already passed size and hash checks.
func commitStaged(stagingDir, destDir string, files []engine.ManifestFile) error {
	for _, f := range files {
		src, err := safeDestination(stagingDir, f.Path)
		if err != nil {
			return err
		}
		dst, err := safeDestination(destDir, f.Path)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		if err := os.Remove(dst); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := os.Rename(src, dst); err != nil {
			return err
		}
	}
	return nil
}

func extractVerified(archivePath, destDir string, files []engine.ManifestFile) error {
	wanted := make(map[string]engine.ManifestFile, len(files))
	seenPaths := make(map[string]bool, len(files))
	for _, f := range files {
		wanted[cleanEntry(f.Entry)] = f
		if seenPaths[f.Path] {
			return fmt.Errorf("manifest contains duplicate destination path %q", f.Path)
		}
		seenPaths[f.Path] = true
	}
	if len(wanted) != len(files) {
		return errors.New("manifest contains duplicate archive entries")
	}
	lower := strings.ToLower(archivePath)
	switch {
	case strings.HasSuffix(lower, ".zip"):
		return extractZip(archivePath, destDir, wanted)
	case strings.HasSuffix(lower, ".tar.gz"), strings.HasSuffix(lower, ".tgz"):
		return extractTarGz(archivePath, destDir, wanted)
	default:
		return fmt.Errorf("unsupported archive format for %s", archivePath)
	}
}

func extractZip(archivePath, destDir string, wanted map[string]engine.ManifestFile) error {
	zr, err := zip.OpenReader(archivePath)
	if err != nil {
		return err
	}
	defer zr.Close()
	remaining := len(wanted)
	for _, zf := range zr.File {
		f, ok := wanted[cleanEntry(zf.Name)]
		if !ok || zf.FileInfo().IsDir() {
			continue
		}
		rc, err := zf.Open()
		if err != nil {
			return err
		}
		err = installVerified(rc, destDir, f)
		_ = rc.Close()
		if err != nil {
			return err
		}
		remaining--
	}
	if remaining != 0 {
		return fmt.Errorf("archive is missing %d pinned files", remaining)
	}
	return nil
}

func extractTarGz(archivePath, destDir string, wanted map[string]engine.ManifestFile) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	remaining := len(wanted)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		w, ok := wanted[cleanEntry(hdr.Name)]
		if !ok || hdr.Typeflag != tar.TypeReg {
			continue
		}
		if err := installVerified(tr, destDir, w); err != nil {
			return err
		}
		remaining--
	}
	if remaining != 0 {
		return fmt.Errorf("archive is missing %d pinned files", remaining)
	}
	return nil
}

func installVerified(r io.Reader, destDir string, f engine.ManifestFile) error {
	dest, err := safeDestination(destDir, f.Path)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".e2ray-engine-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(tmp, h), r)
	closeErr := tmp.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if f.Size > 0 && n != f.Size {
		return fmt.Errorf("%s: extracted size %d, want %d", f.Path, n, f.Size)
	}
	if !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), f.SHA256) {
		return fmt.Errorf("%s: extracted SHA-256 mismatch", f.Path)
	}
	mode := os.FileMode(0o644)
	if f.Mode != "" {
		parsed, err := strconv.ParseUint(f.Mode, 8, 32)
		if err != nil {
			return fmt.Errorf("%s: invalid mode %q", f.Path, f.Mode)
		}
		mode = os.FileMode(parsed)
	}
	if err := os.Chmod(tmpName, mode); err != nil {
		return err
	}
	return os.Rename(tmpName, dest)
}

func safeDestination(destDir, rel string) (string, error) {
	clean := path.Clean("/" + rel)
	clean = strings.TrimPrefix(clean, "/")
	if clean == "" || clean == "." || strings.HasPrefix(clean, "../") || clean == ".." {
		return "", fmt.Errorf("unsafe destination path %q", rel)
	}
	full := filepath.Join(destDir, filepath.FromSlash(clean))
	base, err := filepath.Abs(destDir)
	if err != nil {
		return "", err
	}
	abs, err := filepath.Abs(full)
	if err != nil {
		return "", err
	}
	if abs != base && !strings.HasPrefix(abs, base+string(filepath.Separator)) {
		return "", fmt.Errorf("destination escapes output directory: %q", rel)
	}
	return full, nil
}

func cleanEntry(name string) string {
	return strings.TrimPrefix(path.Clean(strings.ReplaceAll(name, "\\", "/")), "./")
}

func fileDigest(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}
