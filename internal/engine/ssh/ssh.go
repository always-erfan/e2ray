// Package ssh implements the built-in SSH tunnel engine. SSH dynamic
// forwarding is provided by a loopback SOCKS5 listener and system-wide
// routing is provided by the sing-box TUN frontend.
package ssh

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"path/filepath"
	"strings"

	"github.com/always-erfan/e2ray/internal/engine"
	"github.com/always-erfan/e2ray/internal/model"
)

// Engine is the SSH adapter.
type Engine struct {
	resolver *engine.Resolver
}

// New creates the adapter.
func New(r *engine.Resolver) *Engine { return &Engine{resolver: r} }

// Kind returns the identifier.
func (e *Engine) Kind() model.EngineKind { return model.EngineSSH }

// Available always succeeds for the built-in implementation.
func (e *Engine) Available(ctx context.Context) (bool, error) { return true, nil }

// Version returns the built-in version label.
func (e *Engine) Version(ctx context.Context) (string, error) { return "built-in", nil }

// Prepare builds the SSH component and the TUN frontend.
func (e *Engine) Prepare(ctx context.Context, req *engine.Request) (*engine.LaunchSpec, error) {
	sb, err := e.resolver.Find(model.EngineSingBox)
	if err != nil {
		return nil, fmt.Errorf("SSH tunnels require the bundled sing-box TUN frontend: %w", err)
	}
	socksPort, err := freePort()
	if err != nil {
		return nil, err
	}
	spec := &engine.LaunchSpec{
		Engine:          model.EngineSSH,
		InterfaceHint:   req.TUNName,
		TUNName:         req.TUNName,
		HealthCheckURL:  "https://api.ipify.org?format=json",
		AuthInteractive: false,
		Notes:           []string{"built-in SSH dynamic forwarding", "sing-box TUN frontend on loopback SOCKS"},
	}
	if req.Profile.RawFormat != "ssh" && !strings.HasPrefix(strings.ToLower(string(req.Profile.Raw)), "ssh://") {
		// SSH profiles without a standard format are still executed from
		// normalized fields.
	}
	builtin := &engine.BuiltinSpec{
		Kind:           "ssh",
		Server:         req.Profile.Server,
		Port:           req.Profile.Port,
		Username:       firstNonEmpty(req.Secrets.Username, req.Profile.Username),
		Password:       req.Secrets.Password,
		PrivateKey:     req.Secrets.PrivateKey,
		Passphrase:     req.Secrets.Passphrase,
		KnownHostsPath: filepath.Join(e.resolver.DataDir, "known_hosts"),
		SocksPort:      socksPort,
		SocksUser:      "e2ray",
		SocksPass:      randomToken(),
		DialTimeoutSec: 20,
	}
	spec.Processes = []engine.ProcessSpec{
		{
			Name:    "ssh",
			Builtin: builtin,
		},
	}
	tunCfg := buildTUNFrontend(builtin.SocksPort, builtin.SocksUser, builtin.SocksPass, req)
	tunData, err := json.MarshalIndent(tunCfg, "", "  ")
	if err != nil {
		return nil, err
	}
	tunPath := filepath.Join(req.WorkDir, "ssh-tun-"+safeID(req.Profile.ID)+".json")
	spec.Files = append(spec.Files, engine.File{Path: tunPath, Data: tunData, Mode: 0o600})
	spec.Processes = append(spec.Processes, engine.ProcessSpec{
		Name: "sing-box-tun", Binary: sb.Path, Args: []string{"run", "-c", tunPath}, Dir: req.WorkDir,
		NeedsPrivilege: true, Privileged: true, TUN: true,
	})
	return spec, nil
}

func buildTUNFrontend(socksPort int, socksUser, socksPass string, req *engine.Request) map[string]any {
	tunName := req.TUNName
	if tunName == "" {
		tunName = "e2ray0"
	}
	return map[string]any{
		"log": map[string]any{"level": "info", "timestamp": true},
		"inbounds": []any{map[string]any{
			"type": "tun", "tag": "tun-in", "interface_name": tunName,
			"address": []string{"172.19.0.1/30", "fdfe:dcba:9876::1/126"},
			"mtu":     9000, "auto_route": true, "strict_route": true, "stack": "system", "sniff": true,
		}},
		"outbounds": []any{
			map[string]any{"type": "socks", "tag": "proxy", "server": "127.0.0.1", "server_port": socksPort, "version": "5", "username": socksUser, "password": socksPass},
			map[string]any{"type": "direct", "tag": "direct"},
			map[string]any{"type": "block", "tag": "block"},
		},
		"route": map[string]any{
			"auto_detect_interface": true, "final": "proxy",
			"rules": []any{
				map[string]any{"action": "sniff"},
				map[string]any{"ip_is_private": true, "action": "direct"},
			},
		},
	}
}

func freePort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func randomToken() string {
	b := make([]byte, 24)
	if _, err := cryptorand.Read(b); err != nil {
		return "e2ray-socks-token"
	}
	return hex.EncodeToString(b)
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
