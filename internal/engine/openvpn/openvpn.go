// Package openvpn implements the OpenVPN adapter. Imported profiles are
// sanitized before execution: directives that can execute scripts or write
// arbitrary files are removed, and credentials are passed through 0600 files
// rather than command-line arguments.
package openvpn

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/always-erfan/e2ray/internal/engine"
	"github.com/always-erfan/e2ray/internal/model"
)

// Engine is the OpenVPN adapter.
type Engine struct {
	resolver *engine.Resolver
}

// New creates the adapter.
func New(r *engine.Resolver) *Engine { return &Engine{resolver: r} }

// Kind returns the identifier.
func (e *Engine) Kind() model.EngineKind { return model.EngineOpenVPN }

// Available reports whether an OpenVPN binary exists.
func (e *Engine) Available(ctx context.Context) (bool, error) {
	_, err := e.resolver.Find(model.EngineOpenVPN)
	return err == nil, err
}

// Version returns the OpenVPN version.
func (e *Engine) Version(ctx context.Context) (string, error) {
	b, err := e.resolver.Find(model.EngineOpenVPN)
	if err != nil {
		return "", err
	}
	return b.Version, nil
}

// Prepare builds a sanitized OpenVPN runtime configuration.
func (e *Engine) Prepare(ctx context.Context, req *engine.Request) (*engine.LaunchSpec, error) {
	b, err := e.resolver.Find(model.EngineOpenVPN)
	if err != nil {
		return nil, err
	}
	p := req.Profile
	cfg, err := sanitizeConfig(string(p.Raw))
	if err != nil {
		return nil, err
	}
	// Inline external files so the privileged process does not depend on the
	// user's home directory permissions.
	if err := inlineExternalFiles(&cfg, p); err != nil {
		return nil, err
	}
	// Ensure the tunnel does not run user-provided scripts.
	cfg = appendIfMissing(cfg, "script-security 1")
	cfg = appendIfMissing(cfg, "auth-nocache")
	cfg = appendIfMissing(cfg, "verb 3")
	cfg = appendIfMissing(cfg, "persist-tun")
	// Pin the device name so the manager and helper can verify the TUN
	// interface and install firewall/DNS rules against a known name.
	tunName := req.TUNName
	if tunName == "" {
		tunName = "e2ray0"
	}
	cfg = removeDirective(cfg, "dev")
	cfg = removeDirective(cfg, "dev-type")
	cfg += "dev " + tunName + "\n"
	cfg += "dev-type tun\n"
	// Never let an imported profile route all traffic in a way the helper
	// cannot clean up; still allow imported redirect-gateway directives but
	// drop routes that point outside the tunnel.
	cfg += "route-nopull\n"
	for _, line := range strings.Split(cfg, "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == "redirect-gateway" {
			cfg += "pull-filter ignore \"^redirect-gateway\"\n"
			break
		}
	}
	cfg += "pull-filter ignore \"^route \"\n"
	cfg += "pull-filter ignore \"^route-ipv6 \"\n"
	cfg += "redirect-gateway def1 bypass-dhcp\n"
	cfg += "dhcp-option DNS 1.1.1.1\n"
	cfg += "dhcp-option DNS 1.0.0.1\n"

	id := safeID(p.ID)
	cfgPath := filepath.Join(req.WorkDir, "openvpn-"+id+".conf")
	files := []engine.File{{Path: cfgPath, Data: []byte(cfg), Mode: 0o600}}
	args := []string{"--config", cfgPath}
	if req.Secrets.Username != "" || req.Secrets.Password != "" {
		authPath := filepath.Join(req.WorkDir, "openvpn-"+id+".auth")
		auth := req.Secrets.Username + "\n" + req.Secrets.Password + "\n"
		files = append(files, engine.File{Path: authPath, Data: []byte(auth), Mode: 0o600})
		args = append(args, "--auth-user-pass", authPath)
	}
	if req.Secrets.Passphrase != "" {
		passPath := filepath.Join(req.WorkDir, "openvpn-"+id+".pass")
		files = append(files, engine.File{Path: passPath, Data: []byte(req.Secrets.Passphrase + "\n"), Mode: 0o600})
		args = append(args, "--askpass", passPath)
	}
	return &engine.LaunchSpec{
		Engine:          model.EngineOpenVPN,
		HealthCheckURL:  "https://api.ipify.org?format=json",
		AuthInteractive: false,
		Notes: []string{
			fmt.Sprintf("OpenVPN %s", b.Version),
			"unsafe script and plugin directives were removed from the imported profile",
		},
		Files: files,
		Processes: []engine.ProcessSpec{{
			Name:           "openvpn",
			Binary:         b.Path,
			Args:           args,
			Dir:            req.WorkDir,
			NeedsPrivilege: true,
			Privileged:     true,
			TUN:            true,
		}},
	}, nil
}

var forbiddenDirectives = map[string]bool{
	"up": true, "down": true, "route-up": true, "route-pre-down": true, "ipchange": true,
	"client-connect": true, "client-disconnect": true, "plugin": true, "script-security": true,
	"management": true, "management-client": true, "management-hold": true, "management-query-passwords": true,
	"log": true, "log-append": true, "status": true, "writepid": true, "daemon": true,
	"cd": true, "chroot": true, "user": true, "group": true, "tmp-dir": true, "config": true,
	"setenv": true, "echo": true, "machine-readable-output": true, "auth-user-pass": true,
	"askpass": true, "auth-user-pass-verify": true, "auth-user-pass-optional": true,
	"pkcs11-providers": true, "cryptoapicert": true, "providers": true,
}

// sanitizeConfig removes directives that can execute arbitrary code or alter
// process-wide state. It preserves all connection, TLS, certificate, routing
// and inline blocks.
func sanitizeConfig(text string) (string, error) {
	var out []string
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "<") && strings.HasSuffix(line, ">") && !strings.HasPrefix(line, "</") {
			tag := strings.TrimSuffix(strings.TrimPrefix(line, "<"), ">")
			skip := strings.EqualFold(tag, "auth-user-pass")
			if !skip {
				out = append(out, line)
			}
			for i++; i < len(lines); i++ {
				if !skip {
					out = append(out, lines[i])
				}
				if strings.EqualFold(strings.TrimSpace(lines[i]), "</"+tag+">") {
					break
				}
			}
			continue
		}
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if forbiddenDirectives[strings.ToLower(fields[0])] {
			continue
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n") + "\n", nil
}

func inlineExternalFiles(cfg *string, p *model.Profile) error {
	replacements := []struct {
		pathKey string
		tag     string
		dirKey  string
	}{
		{"caPath", "ca", ""},
		{"certPath", "cert", ""},
		{"keyPath", "key", ""},
		{"tlsAuthPath", "tls-auth", "tlsAuthDirection"},
		{"tlsCryptPath", "tls-crypt", ""},
	}
	for _, r := range replacements {
		path := p.Metadata[r.pathKey]
		if path == "" {
			continue
		}
		if !filepath.IsAbs(path) && p.SourceRef != "" {
			path = filepath.Join(filepath.Dir(p.SourceRef), path)
		}
		data, err := readFileLimit(path, 2<<20)
		if err != nil {
			return fmt.Errorf("read OpenVPN %s file: %w", r.tag, err)
		}
		*cfg = removeDirective(*cfg, r.tag)
		block := "<" + r.tag + ">\n" + strings.TrimSpace(string(data)) + "\n</" + r.tag + ">"
		*cfg += block + "\n"
		if r.dirKey != "" && p.Metadata[r.dirKey] != "" {
			*cfg += "key-direction " + p.Metadata[r.dirKey] + "\n"
		}
	}
	return nil
}

func removeDirective(cfg, name string) string {
	var out []string
	for _, line := range strings.Split(cfg, "\n") {
		f := strings.Fields(line)
		if len(f) > 0 && strings.EqualFold(f[0], name) {
			continue
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

func readFileLimit(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, limit))
}

func appendIfMissing(cfg, line string) string {
	key := strings.Fields(line)[0]
	for _, l := range strings.Split(cfg, "\n") {
		f := strings.Fields(l)
		if len(f) > 0 && strings.EqualFold(f[0], key) {
			return cfg
		}
	}
	return cfg + line + "\n"
}

func safeID(id string) string {
	id = strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' {
			return r
		}
		return -1
	}, id)
	if id == "" {
		return "profile"
	}
	return id
}
