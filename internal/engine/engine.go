// Package engine defines the engine lifecycle contract and binary discovery.
// Engine implementations build launch specifications; the supervisor and
// connection manager own process lifecycle and privilege handling.
package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/always-erfan/e2ray/internal/model"
)

// ErrUnavailable indicates that an engine binary is missing.
var ErrUnavailable = errors.New("engine binary is unavailable")

// Request contains everything an engine needs to build a launch specification.
type Request struct {
	Profile  *model.Profile
	Secrets  model.Secrets
	Settings model.Settings
	WorkDir  string
	// TUNName is the requested tunnel interface name.
	TUNName string
	// KillSwitch indicates that the privileged helper must install firewall
	// rules for the lifetime of the session.
	KillSwitch bool
	// DNS servers to configure on the tunnel interface.
	DNS []string
}

// File is a generated runtime file.
type File struct {
	Path string
	Data []byte
	Mode os.FileMode
}

// BuiltinSpec configures an in-process tunnel component (currently SSH).
type BuiltinSpec struct {
	Kind           string `json:"kind"`
	Server         string `json:"server"`
	Port           int    `json:"port"`
	Username       string `json:"username,omitempty"`
	Password       string `json:"password,omitempty"`
	PrivateKey     string `json:"privateKey,omitempty"`
	Passphrase     string `json:"passphrase,omitempty"`
	KnownHostsPath string `json:"knownHostsPath,omitempty"`
	SocksPort      int    `json:"socksPort,omitempty"`
	SocksUser      string `json:"socksUser,omitempty"`
	SocksPass      string `json:"socksPass,omitempty"`
	DialTimeoutSec int    `json:"dialTimeoutSec,omitempty"`
}

// ProcessSpec describes one external process or built-in component in a session.
type ProcessSpec struct {
	Name        string
	Binary      string
	Args        []string
	Env         []string
	Dir         string
	Interactive bool
	// NeedsPrivilege requests root/CAP_NET_ADMIN for this process.
	NeedsPrivilege bool
	// Privileged indicates that the whole session must use the helper.
	Privileged bool
	// TUN indicates that this process creates a TUN interface.
	TUN bool
	// Builtin, when set, runs an in-process component instead of a binary.
	Builtin *BuiltinSpec
}

// LaunchSpec is a fully prepared engine session.
type LaunchSpec struct {
	Engine       model.EngineKind
	Processes    []ProcessSpec
	Files        []File
	CleanupFiles []string
	// InterfaceHint is used for post-connect verification.
	InterfaceHint string
	// TUNName is the interface expected to appear after a successful start.
	TUNName string
	// StatsURL and StatsSecret point at the sing-box Clash API when enabled.
	StatsURL    string
	StatsSecret string
	// HealthCheckURL is fetched after connect to verify real traffic.
	HealthCheckURL string
	// Notes are shown to the user in the log.
	Notes []string
	// AuthInteractive indicates the engine may ask for additional input.
	AuthInteractive bool
}

// Engine is the common contract implemented by every engine adapter.
type Engine interface {
	Kind() model.EngineKind
	Version(ctx context.Context) (string, error)
	Available(ctx context.Context) (bool, error)
	Prepare(ctx context.Context, req *Request) (*LaunchSpec, error)
}

// Binary is a resolved engine executable.
type Binary struct {
	Kind     model.EngineKind
	Path     string
	Version  string
	Bundled  bool
	System   bool
	Verified bool
	SHA256   string
	License  string
	Homepage string
}

// Resolver discovers bundled and system engine binaries.
type Resolver struct {
	DataDir  string
	ExeDir   string
	Roots    []string
	Manifest *Manifest
}

// NewResolver creates a resolver with deterministic search order.
func NewResolver(dataDir string) *Resolver {
	exe, _ := os.Executable()
	exeDir := filepath.Dir(exe)
	r := &Resolver{DataDir: dataDir, ExeDir: exeDir}
	if env := os.Getenv("E2RAY_ENGINES_DIR"); env != "" {
		r.Roots = append(r.Roots, env)
	}
	r.Roots = append(r.Roots,
		filepath.Join(exeDir, "engines"),
		filepath.Join(exeDir, "..", "share", "e2ray", "engines"),
		filepath.Join(exeDir, "..", "lib", "e2ray", "engines"),
		filepath.Join(dataDir, "engines"),
	)
	// Repository-relative roots are a development convenience only. Gate them
	// on a go.mod so a packaged application launched from an untrusted working
	// directory never loads engines from that directory.
	if hasRepoModule() {
		r.Roots = append(r.Roots,
			filepath.Join("engines", "bin", runtime.GOOS+"-"+runtime.GOARCH),
			filepath.Join("engines", "bin"),
		)
	}
	r.Manifest = LoadManifest(r.Roots)
	return r
}

func hasRepoModule() bool {
	st, err := os.Stat("go.mod")
	return err == nil && !st.IsDir()
}

// Find locates an engine binary.
func (r *Resolver) Find(kind model.EngineKind) (*Binary, error) {
	name := binaryName(kind)
	if name == "" {
		return nil, fmt.Errorf("%w: %s is an internal engine", ErrUnavailable, kind)
	}
	var candidates []string
	for _, root := range r.Roots {
		candidates = append(candidates,
			filepath.Join(root, name),
			filepath.Join(root, string(kind), name),
			filepath.Join(root, string(kind), name+exeSuffix()),
			filepath.Join(root, name+exeSuffix()),
		)
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
			b := &Binary{Kind: kind, Path: c, Bundled: !isSystemPath(c)}
			r.enrich(b)
			return b, nil
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		b := &Binary{Kind: kind, Path: p, System: true}
		r.enrich(b)
		return b, nil
	}
	return nil, fmt.Errorf("%w: %s not found in bundled directories or PATH", ErrUnavailable, kind)
}

func (r *Resolver) enrich(b *Binary) {
	if r.Manifest != nil {
		if entry, artifact, ok := r.Manifest.Find(string(b.Kind), runtime.GOOS, runtime.GOARCH); ok {
			b.License = entry.License
			b.Homepage = entry.Homepage
			if artifact.SHA256 != "" {
				if sum, err := fileSHA256(b.Path); err == nil {
					b.SHA256 = sum
					b.Verified = strings.EqualFold(sum, artifact.SHA256)
				}
			}
		}
	}
	if b.License == "" {
		b.License = defaultLicense(b.Kind)
	}
	if b.Homepage == "" {
		b.Homepage = defaultHomepage(b.Kind)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	if v, err := probeVersion(ctx, b); err == nil {
		b.Version = v
	}
}

// List returns all known engine states.
func (r *Resolver) List() []model.EngineInfo {
	kinds := []model.EngineKind{model.EngineSingBox, model.EngineXray, model.EngineOpenVPN, model.EngineOpenConnect, model.EngineSSH}
	var out []model.EngineInfo
	for _, k := range kinds {
		info := model.EngineInfo{Name: k, License: defaultLicense(k), Homepage: defaultHomepage(k)}
		if k == model.EngineSSH {
			info.Available = true
			info.Bundled = true
			info.Verified = true
			info.Version = "built-in"
			info.Path = "built-in"
			info.Capabilities = []string{"ssh", "socks5"}
			out = append(out, info)
			continue
		}
		b, err := r.Find(k)
		if err != nil {
			info.Error = err.Error()
			out = append(out, info)
			continue
		}
		info.Available = true
		info.Path = b.Path
		info.Version = b.Version
		info.Bundled = b.Bundled
		info.System = b.System
		info.Verified = b.Verified
		info.License = b.License
		info.Homepage = b.Homepage
		info.Capabilities = capabilities(k)
		out = append(out, info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func capabilities(k model.EngineKind) []string {
	switch k {
	case model.EngineSingBox:
		return []string{"vless", "vmess", "trojan", "shadowsocks", "socks", "http", "wireguard", "hysteria2", "tuic", "tun"}
	case model.EngineXray:
		return []string{"vless", "vmess", "trojan", "shadowsocks", "socks", "http", "reality", "xtls"}
	case model.EngineOpenVPN:
		return []string{"openvpn", "tun"}
	case model.EngineOpenConnect:
		return []string{"anyconnect", "globalprotect", "pulse", "nc", "array", "fortinet", "tun"}
	}
	return nil
}

func binaryName(kind model.EngineKind) string {
	switch kind {
	case model.EngineSingBox:
		return "sing-box"
	case model.EngineXray:
		return "xray"
	case model.EngineOpenVPN:
		return "openvpn"
	case model.EngineOpenConnect:
		return "openconnect"
	}
	return ""
}

func exeSuffix() string {
	if runtime.GOOS == "windows" {
		return ".exe"
	}
	return ""
}

func isSystemPath(path string) bool {
	abs, _ := filepath.Abs(path)
	for _, prefix := range []string{"/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin"} {
		if abs == prefix || strings.HasPrefix(abs, prefix+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func defaultLicense(k model.EngineKind) string {
	switch k {
	case model.EngineSingBox:
		return "GPL-3.0-or-later"
	case model.EngineXray:
		return "MPL-2.0"
	case model.EngineOpenVPN:
		return "GPL-2.0"
	case model.EngineOpenConnect:
		return "LGPL-2.1"
	case model.EngineSSH:
		return "BSD-3-Clause (Go x/crypto)"
	}
	return ""
}

func defaultHomepage(k model.EngineKind) string {
	switch k {
	case model.EngineSingBox:
		return "https://sing-box.sagernet.org/"
	case model.EngineXray:
		return "https://github.com/XTLS/Xray-core"
	case model.EngineOpenVPN:
		return "https://openvpn.net/community/"
	case model.EngineOpenConnect:
		return "https://www.infradead.org/openconnect/"
	case model.EngineSSH:
		return "https://pkg.go.dev/golang.org/x/crypto/ssh"
	}
	return ""
}
