// Package openconnect implements the OpenConnect adapter. It supports the
// protocol variants shipped by OpenConnect and uses its two-phase-capable
// stdin interface for password, certificate and interactive challenges.
package openconnect

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/always-erfan/e2ray/internal/engine"
	"github.com/always-erfan/e2ray/internal/model"
)

// Engine is the OpenConnect adapter.
type Engine struct {
	resolver *engine.Resolver
}

// New creates the adapter.
func New(r *engine.Resolver) *Engine { return &Engine{resolver: r} }

// Kind returns the identifier.
func (e *Engine) Kind() model.EngineKind { return model.EngineOpenConnect }

// Available reports whether an OpenConnect binary exists.
func (e *Engine) Available(ctx context.Context) (bool, error) {
	_, err := e.resolver.Find(model.EngineOpenConnect)
	return err == nil, err
}

// Version returns the OpenConnect version.
func (e *Engine) Version(ctx context.Context) (string, error) {
	b, err := e.resolver.Find(model.EngineOpenConnect)
	if err != nil {
		return "", err
	}
	return b.Version, nil
}

// Prepare builds an OpenConnect launch specification.
func (e *Engine) Prepare(ctx context.Context, req *engine.Request) (*engine.LaunchSpec, error) {
	b, err := e.resolver.Find(model.EngineOpenConnect)
	if err != nil {
		return nil, err
	}
	p := req.Profile
	id := safeID(p.ID)
	files := []engine.File{}
	var cfgLines []string

	protocol := normalizeProtocol(p.Metadata["protocol"])
	cfgLines = append(cfgLines, "protocol="+protocol)
	if user := firstNonEmpty(req.Secrets.Username, p.Username); user != "" {
		cfgLines = append(cfgLines, "user="+quoteConfig(user))
	}
	if group := p.Metadata["authGroup"]; group != "" {
		cfgLines = append(cfgLines, "authgroup="+quoteConfig(group))
	}
	if servercert := p.Metadata["serverCertificate"]; servercert != "" {
		cfgLines = append(cfgLines, "servercert="+quoteConfig(servercert))
	}
	if p.Metadata["noSystemTrust"] == "true" {
		cfgLines = append(cfgLines, "no-system-trust")
	}

	// Certificates and keys are written to private runtime files.
	if cert := req.Secrets.ClientCert; cert != "" {
		path := filepath.Join(req.WorkDir, "openconnect-"+id+".crt")
		files = append(files, engine.File{Path: path, Data: []byte(ensureNewline(cert)), Mode: 0o600})
		cfgLines = append(cfgLines, "certificate="+path)
	} else if certPath := p.Metadata["clientCertificatePath"]; certPath != "" {
		if data, err := readProfileFile(p, certPath); err == nil {
			path := filepath.Join(req.WorkDir, "openconnect-"+id+".crt")
			files = append(files, engine.File{Path: path, Data: data, Mode: 0o600})
			cfgLines = append(cfgLines, "certificate="+path)
		} else {
			return nil, fmt.Errorf("read OpenConnect client certificate: %w", err)
		}
	}
	if key := req.Secrets.ClientKey; key != "" {
		path := filepath.Join(req.WorkDir, "openconnect-"+id+".key")
		files = append(files, engine.File{Path: path, Data: []byte(ensureNewline(key)), Mode: 0o600})
		cfgLines = append(cfgLines, "sslkey="+path)
	} else if keyPath := p.Metadata["clientKeyPath"]; keyPath != "" {
		if data, err := readProfileFile(p, keyPath); err == nil {
			path := filepath.Join(req.WorkDir, "openconnect-"+id+".key")
			files = append(files, engine.File{Path: path, Data: data, Mode: 0o600})
			cfgLines = append(cfgLines, "sslkey="+path)
		} else {
			return nil, fmt.Errorf("read OpenConnect client key: %w", err)
		}
	}
	if ca := req.Secrets.CACert; ca != "" {
		path := filepath.Join(req.WorkDir, "openconnect-"+id+"-ca.crt")
		files = append(files, engine.File{Path: path, Data: []byte(ensureNewline(ca)), Mode: 0o600})
		cfgLines = append(cfgLines, "cafile="+path)
	} else if caPath := p.Metadata["caPath"]; caPath != "" {
		if data, err := readProfileFile(p, caPath); err == nil {
			path := filepath.Join(req.WorkDir, "openconnect-"+id+"-ca.crt")
			files = append(files, engine.File{Path: path, Data: data, Mode: 0o600})
			cfgLines = append(cfgLines, "cafile="+path)
		} else {
			return nil, fmt.Errorf("read OpenConnect CA file: %w", err)
		}
	}
	if pass := req.Secrets.Passphrase; pass != "" {
		cfgLines = append(cfgLines, "key-password="+quoteConfig(pass))
	}
	if p.Metadata["disableIPv6"] == "true" {
		cfgLines = append(cfgLines, "disable-ipv6")
	}
	if p.Metadata["noDTLS"] == "true" {
		cfgLines = append(cfgLines, "no-dtls")
	}

	// The configuration file keeps credentials out of argv.
	cfgPath := filepath.Join(req.WorkDir, "openconnect-"+id+".conf")
	files = append(files, engine.File{Path: cfgPath, Data: []byte(strings.Join(cfgLines, "\n") + "\n"), Mode: 0o600})

	args := []string{"--config", cfgPath}
	if script := findVPCScript(); script != "" {
		args = append(args, "--script", script)
	}
	if runtime.GOOS == "linux" && req.TUNName != "" {
		args = append(args, "--interface", req.TUNName)
	}
	args = append(args, "--passwd-on-stdin", p.Server)

	return &engine.LaunchSpec{
		Engine:          model.EngineOpenConnect,
		TUNName:         req.TUNName,
		HealthCheckURL:  "https://api.ipify.org?format=json",
		AuthInteractive: true,
		Notes: []string{
			fmt.Sprintf("OpenConnect %s (%s)", b.Version, protocol),
			"interactive authentication is forwarded to the application",
		},
		Files: files,
		Processes: []engine.ProcessSpec{{
			Name:           "openconnect",
			Binary:         b.Path,
			Args:           args,
			Dir:            req.WorkDir,
			Interactive:    true,
			NeedsPrivilege: true,
			Privileged:     true,
			TUN:            true,
		}},
	}, nil
}

func normalizeProtocol(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	switch v {
	case "", "anyconnect", "cisco", "ocserv":
		return "anyconnect"
	case "globalprotect", "pan":
		return "gp"
	case "gp":
		return "gp"
	case "puls", "pulse":
		return "pulse"
	case "juniper", "networkconnect":
		return "nc"
	case "nc":
		return "nc"
	case "array":
		return "array"
	case "fortinet", "fortigate":
		return "fortinet"
	case "f5", "bigip":
		return "f5"
	default:
		return v
	}
}

func quoteConfig(v string) string {
	// OpenConnect config files accept quoted values.
	return `"` + strings.ReplaceAll(strings.ReplaceAll(v, `\`, `\\`), `"`, `\"`) + `"`
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func ensureNewline(s string) string {
	if strings.HasSuffix(s, "\n") {
		return s
	}
	return s + "\n"
}

func readProfileFile(p *model.Profile, path string) ([]byte, error) {
	if !filepath.IsAbs(path) && p.SourceRef != "" {
		path = filepath.Join(filepath.Dir(p.SourceRef), path)
	}
	return os.ReadFile(path)
}

func findVPCScript() string {
	candidates := []string{os.Getenv("E2RAY_VPNC_SCRIPT")}
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		candidates = append(candidates,
			filepath.Join(dir, "engines", "common", "vpnc-script"),
			filepath.Join(dir, "..", "share", "e2ray", "vpnc-script"),
		)
	}
	candidates = append(candidates, "/etc/vpnc/vpnc-script", "/usr/share/vpnc-scripts/vpnc-script", "/usr/libexec/vpnc-script")
	for _, c := range candidates {
		if c == "" {
			continue
		}
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c
		}
	}
	return ""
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
