package parse

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
)

func base64Std(data []byte) string {
	return base64.StdEncoding.EncodeToString(data)
}

// readSidecar reads a file referenced by an imported profile. The path is
// resolved relative to the profile file. Failures are non-fatal: the user can
// supply the credential interactively.
func readSidecar(ref, path string) (string, bool) {
	if path == "" || ref == "" {
		return "", false
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(filepath.Dir(ref), path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	return string(data), true
}

func metadataBool(m map[string]string, key string) bool {
	if m == nil {
		return false
	}
	return m[key] == "true" || m[key] == "1"
}

func appendUnique(list []string, value string) []string {
	value = strings.TrimSpace(value)
	if value == "" {
		return list
	}
	for _, v := range list {
		if v == value {
			return list
		}
	}
	return append(list, value)
}
