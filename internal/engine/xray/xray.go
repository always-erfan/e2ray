// Package xray implements the Xray-core adapter. Xray is used only for
// transports that sing-box does not support (for example XHTTP). System-wide
// traffic is provided by a sing-box TUN frontend forwarding to a loopback SOCKS
// listener owned by Xray.
package xray

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"path/filepath"
	"strings"

	"github.com/always-erfan/e2ray/internal/engine"
	"github.com/always-erfan/e2ray/internal/model"
)

// Engine is the Xray adapter.
type Engine struct {
	resolver *engine.Resolver
}

// New creates the adapter.
func New(r *engine.Resolver) *Engine { return &Engine{resolver: r} }

// Kind returns the identifier.
func (e *Engine) Kind() model.EngineKind { return model.EngineXray }

// Available reports whether both Xray and the TUN frontend are available.
func (e *Engine) Available(ctx context.Context) (bool, error) {
	if _, err := e.resolver.Find(model.EngineXray); err != nil {
		return false, err
	}
	if _, err := e.resolver.Find(model.EngineSingBox); err != nil {
		return false, fmt.Errorf("Xray needs the bundled sing-box TUN frontend: %w", err)
	}
	return true, nil
}

// Version returns the Xray version.
func (e *Engine) Version(ctx context.Context) (string, error) {
	b, err := e.resolver.Find(model.EngineXray)
	if err != nil {
		return "", err
	}
	return b.Version, nil
}

// Prepare builds the Xray process and the sing-box TUN frontend.
func (e *Engine) Prepare(ctx context.Context, req *engine.Request) (*engine.LaunchSpec, error) {
	xb, err := e.resolver.Find(model.EngineXray)
	if err != nil {
		return nil, err
	}
	sb, err := e.resolver.Find(model.EngineSingBox)
	if err != nil {
		return nil, fmt.Errorf("Xray requires the bundled sing-box TUN frontend: %w", err)
	}
	socksPort, err := freePort()
	if err != nil {
		return nil, err
	}
	var xrayCfg map[string]any
	if req.Profile.RawFormat == string(model.FormatXrayJSON) && len(req.Profile.Raw) > 0 {
		xrayCfg, err = extendXrayConfig(req.Profile, socksPort)
	} else {
		xrayCfg, err = buildXrayConfig(req, socksPort)
	}
	if err != nil {
		return nil, err
	}
	xrayData, err := json.MarshalIndent(xrayCfg, "", "  ")
	if err != nil {
		return nil, err
	}
	xrayPath := filepath.Join(req.WorkDir, "xray-"+safeID(req.Profile.ID)+".json")
	tunCfg := buildTUNFrontend(socksPort, req)
	tunData, err := json.MarshalIndent(tunCfg, "", "  ")
	if err != nil {
		return nil, err
	}
	tunPath := filepath.Join(req.WorkDir, "xray-tun-"+safeID(req.Profile.ID)+".json")
	return &engine.LaunchSpec{
		Engine:          model.EngineXray,
		InterfaceHint:   req.TUNName,
		TUNName:         req.TUNName,
		HealthCheckURL:  "https://api.ipify.org?format=json",
		AuthInteractive: false,
		Notes: []string{
			fmt.Sprintf("Xray %s", xb.Version),
			"sing-box TUN frontend on loopback SOCKS",
		},
		Files: []engine.File{
			{Path: xrayPath, Data: xrayData, Mode: 0o600},
			{Path: tunPath, Data: tunData, Mode: 0o600},
		},
		Processes: []engine.ProcessSpec{
			{Name: "xray", Binary: xb.Path, Args: []string{"run", "-c", xrayPath}, Dir: req.WorkDir},
			{Name: "sing-box-tun", Binary: sb.Path, Args: []string{"run", "-c", tunPath}, Dir: req.WorkDir, NeedsPrivilege: true, Privileged: true, TUN: true},
		},
	}, nil
}

func buildXrayConfig(req *engine.Request, socksPort int) (map[string]any, error) {
	p := req.Profile
	stream := map[string]any{
		"network":  defaultString(p.Transport.Type, "tcp"),
		"security": defaultString(p.Security, "none"),
	}
	if p.TLS.Enabled || p.Security == "tls" || p.Security == "reality" {
		if p.Security == "reality" {
			rs := map[string]any{
				"serverName":  p.TLS.ServerName,
				"fingerprint": defaultString(p.TLS.Fingerprint, "chrome"),
				"publicKey":   p.TLS.RealityPublicKey,
				"shortId":     p.TLS.RealityShortID,
				"spiderX":     p.TLS.RealitySpiderX,
			}
			stream["realitySettings"] = rs
		} else {
			ts := map[string]any{
				"serverName":    p.TLS.ServerName,
				"allowInsecure": p.TLS.Insecure,
			}
			if len(p.TLS.ALPN) > 0 {
				ts["alpn"] = p.TLS.ALPN
			}
			if p.TLS.Fingerprint != "" {
				ts["fingerprint"] = p.TLS.Fingerprint
			}
			stream["tlsSettings"] = ts
		}
	}
	switch strings.ToLower(p.Transport.Type) {
	case "ws":
		ws := map[string]any{"path": defaultString(p.Transport.Path, "/")}
		if p.Transport.Host != "" {
			ws["headers"] = map[string]string{"Host": p.Transport.Host}
		}
		stream["wsSettings"] = ws
	case "grpc":
		stream["grpcSettings"] = map[string]any{"serviceName": p.Transport.ServiceName}
	case "xhttp", "splithttp":
		stream["xhttpSettings"] = map[string]any{"path": defaultString(p.Transport.Path, "/"), "host": p.Transport.Host}
	}
	var outbound map[string]any
	switch p.Protocol {
	case model.ProtocolVLESS:
		user := map[string]any{"id": p.UUID, "encryption": "none"}
		if flow := p.Metadata["flow"]; flow != "" {
			user["flow"] = flow
		}
		outbound = map[string]any{
			"tag": "proxy", "protocol": "vless",
			"settings":       map[string]any{"vnext": []any{map[string]any{"address": p.Server, "port": p.Port, "users": []any{user}}}},
			"streamSettings": stream,
		}
	case model.ProtocolVMess:
		outbound = map[string]any{
			"tag": "proxy", "protocol": "vmess",
			"settings":       map[string]any{"vnext": []any{map[string]any{"address": p.Server, "port": p.Port, "users": []any{map[string]any{"id": p.UUID, "alterId": 0, "security": defaultString(p.Security, "auto")}}}}},
			"streamSettings": stream,
		}
	case model.ProtocolTrojan:
		outbound = map[string]any{
			"tag": "proxy", "protocol": "trojan",
			"settings":       map[string]any{"servers": []any{map[string]any{"address": p.Server, "port": p.Port, "password": req.Secrets.Password}}},
			"streamSettings": stream,
		}
	case model.ProtocolShadowsocks:
		outbound = map[string]any{
			"tag": "proxy", "protocol": "shadowsocks",
			"settings":       map[string]any{"servers": []any{map[string]any{"address": p.Server, "port": p.Port, "method": p.Method, "password": req.Secrets.Password}}},
			"streamSettings": stream,
		}
	default:
		return nil, fmt.Errorf("protocol %s is not supported by the Xray adapter", p.Protocol)
	}
	cfg := map[string]any{
		"log": map[string]any{"loglevel": "info"},
		"inbounds": []any{map[string]any{
			"tag": "e2ray-socks", "listen": "127.0.0.1", "port": socksPort, "protocol": "socks",
			"settings": map[string]any{"auth": "noauth", "udp": true},
		}},
		"outbounds": []any{outbound, map[string]any{"tag": "direct", "protocol": "freedom"}, map[string]any{"tag": "block", "protocol": "blackhole"}},
	}
	return cfg, nil
}

func extendXrayConfig(p *model.Profile, socksPort int) (map[string]any, error) {
	var cfg map[string]any
	if err := json.Unmarshal(p.Raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse Xray JSON: %w", err)
	}
	inbounds, _ := cfg["inbounds"].([]any)
	// Remove inbound listeners that could conflict; e2ray only needs a private
	// loopback SOCKS inbound.
	cfg["inbounds"] = []any{map[string]any{
		"tag": "e2ray-socks", "listen": "127.0.0.1", "port": socksPort, "protocol": "socks",
		"settings": map[string]any{"auth": "noauth", "udp": true},
	}}
	_ = inbounds
	outbounds, _ := cfg["outbounds"].([]any)
	tag := p.Metadata["outboundTag"]
	if tag == "" {
		for _, o := range outbounds {
			if m, ok := o.(map[string]any); ok {
				proto, _ := m["protocol"].(string)
				if proto != "freedom" && proto != "blackhole" && proto != "dns" {
					tag, _ = m["tag"].(string)
					break
				}
			}
		}
	}
	if tag != "" {
		cfg["routing"] = map[string]any{
			"domainStrategy": "AsIs",
			"rules":          []any{map[string]any{"type": "field", "network": "tcp,udp", "outboundTag": tag}},
		}
	}
	cfg["log"] = map[string]any{"loglevel": "info"}
	return cfg, nil
}

func buildTUNFrontend(socksPort int, req *engine.Request) map[string]any {
	tunName := req.TUNName
	if tunName == "" {
		tunName = "e2ray0"
	}
	rules := []any{map[string]any{"action": "sniff"}}
	// Local/private destinations bypass the tunnel only when LAN access is
	// allowed both globally and for this profile.
	if req.Profile == nil || (req.Settings.AllowLAN && req.Profile.Routing.BypassLAN && req.Profile.Routing.Mode != "global") {
		rules = append(rules, map[string]any{"ip_is_private": true, "action": "direct"})
	}
	return map[string]any{
		"log": map[string]any{"level": "info", "timestamp": true},
		"inbounds": []any{map[string]any{
			"type": "tun", "tag": "tun-in", "interface_name": tunName,
			"address": []string{"172.19.0.1/30", "fdfe:dcba:9876::1/126"},
			"mtu":     9000, "auto_route": true, "strict_route": true, "stack": "system", "sniff": true,
		}},
		"outbounds": []any{
			map[string]any{"type": "socks", "tag": "proxy", "server": "127.0.0.1", "server_port": socksPort, "version": "5"},
			map[string]any{"type": "direct", "tag": "direct"},
			map[string]any{"type": "block", "tag": "block"},
		},
		"route": map[string]any{
			"auto_detect_interface": true, "final": "proxy",
			"rules": rules,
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

func defaultString(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

var _ = defaultString
