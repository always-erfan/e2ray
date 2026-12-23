// Package singbox implements the primary engine adapter. It generates
// sing-box JSON configurations with a TUN inbound so traffic is routed
// system-wide, and it can extend imported sing-box documents.
package singbox

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/always-erfan/e2ray/internal/engine"
	"github.com/always-erfan/e2ray/internal/model"
)

// Engine is the sing-box adapter.
type Engine struct {
	resolver *engine.Resolver
}

// New creates a sing-box engine adapter.
func New(r *engine.Resolver) *Engine { return &Engine{resolver: r} }

// Kind returns the engine identifier.
func (e *Engine) Kind() model.EngineKind { return model.EngineSingBox }

// Available reports whether a usable binary exists.
func (e *Engine) Available(ctx context.Context) (bool, error) {
	_, err := e.resolver.Find(model.EngineSingBox)
	return err == nil, err
}

// Version returns the discovered version.
func (e *Engine) Version(ctx context.Context) (string, error) {
	b, err := e.resolver.Find(model.EngineSingBox)
	if err != nil {
		return "", err
	}
	return b.Version, nil
}

// Prepare builds a launch specification.
func (e *Engine) Prepare(ctx context.Context, req *engine.Request) (*engine.LaunchSpec, error) {
	b, err := e.resolver.Find(model.EngineSingBox)
	if err != nil {
		return nil, err
	}
	cfg, err := BuildConfig(req)
	if err != nil {
		return nil, err
	}
	statsPort, statsSecret := clashAPI(cfg)
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, err
	}
	cfgPath := filepath.Join(req.WorkDir, "sing-box-"+safeID(req.Profile.ID)+".json")
	spec := &engine.LaunchSpec{
		Engine:          model.EngineSingBox,
		InterfaceHint:   req.TUNName,
		TUNName:         req.TUNName,
		HealthCheckURL:  "https://api.ipify.org?format=json",
		AuthInteractive: false,
		Notes: []string{
			fmt.Sprintf("sing-box %s", b.Version),
			"TUN inbound with automatic route and DNS handling",
		},
		Files: []engine.File{{Path: cfgPath, Data: data, Mode: 0o600}},
		Processes: []engine.ProcessSpec{{
			Name:           "sing-box",
			Binary:         b.Path,
			Args:           []string{"run", "-c", cfgPath},
			Dir:            req.WorkDir,
			NeedsPrivilege: true,
			Privileged:     true,
			TUN:            true,
		}},
	}
	if statsPort > 0 {
		spec.StatsURL = "http://127.0.0.1:" + strconv.Itoa(statsPort)
		spec.StatsSecret = statsSecret
	}
	return spec, nil
}

// BuildConfig converts a normalized profile into a sing-box configuration.
func BuildConfig(req *engine.Request) (map[string]any, error) {
	p := req.Profile
	if p == nil {
		return nil, fmt.Errorf("nil profile")
	}
	if p.RawFormat == string(model.FormatSingBoxJSON) && len(p.Raw) > 0 {
		return extendSingBoxConfig(p, req)
	}
	outbound, err := BuildOutbound(p, req.Secrets)
	if err != nil {
		return nil, err
	}
	tunName := req.TUNName
	if tunName == "" {
		tunName = "e2ray0"
	}
	outbounds := []any{map[string]any{"type": "direct", "tag": "direct"}, map[string]any{"type": "block", "tag": "block"}}
	var endpoints []any
	if outbound["type"] == "wireguard" {
		endpoints = append(endpoints, outbound)
	} else {
		outbounds = append([]any{outbound}, outbounds...)
	}
	cfg := map[string]any{
		"log": map[string]any{"level": "info", "timestamp": true},
		"inbounds": []any{
			map[string]any{
				"type":                       "tun",
				"tag":                        "tun-in",
				"interface_name":             tunName,
				"address":                    []string{"172.19.0.1/30", "fdfe:dcba:9876::1/126"},
				"mtu":                        9000,
				"auto_route":                 true,
				"strict_route":               true,
				"stack":                      "system",
				"sniff":                      true,
				"sniff_override_destination": false,
			},
		},
		"outbounds": outbounds,
		"route": map[string]any{
			"auto_detect_interface": true,
			"final":                 "proxy",
			"rules": []any{
				map[string]any{"action": "sniff"},
				map[string]any{"ip_is_private": true, "action": "direct"},
			},
		},
		"experimental": map[string]any{
			"clash_api": map[string]any{
				"external_controller": "127.0.0.1:0",
				"secret":              randomSecret(),
			},
			"cache_file": map[string]any{"enabled": true},
		},
	}
	if len(endpoints) > 0 {
		cfg["endpoints"] = endpoints
	}
	if p.Routing.Mode == "global" || !req.Settings.AllowLAN || !p.Routing.BypassLAN {
		cfg["route"].(map[string]any)["rules"] = []any{map[string]any{"action": "sniff"}}
	}
	if len(req.Settings.CustomDNS) > 0 {
		cfg["dns"] = buildDNS(req.Settings.CustomDNS)
	}
	return cfg, nil
}

func buildDNS(custom string) map[string]any {
	servers := []any{}
	for _, s := range strings.Split(custom, ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		servers = append(servers, map[string]any{"tag": "dns-" + strconv.Itoa(len(servers)), "address": s, "detour": "proxy"})
	}
	if len(servers) == 0 {
		return nil
	}
	return map[string]any{"servers": servers, "final": "dns-0", "strategy": "prefer_ipv4"}
}

// BuildOutbound builds a sing-box outbound from a profile.
func BuildOutbound(p *model.Profile, secrets model.Secrets) (map[string]any, error) {
	out := map[string]any{"tag": "proxy"}
	switch p.Protocol {
	case model.ProtocolVLESS:
		out["type"] = "vless"
		out["server"] = p.Server
		out["server_port"] = p.Port
		out["uuid"] = p.UUID
		if flow := p.Metadata["flow"]; flow != "" {
			out["flow"] = flow
		}
		if enc := p.Metadata["packetEncoding"]; enc != "" {
			out["packet_encoding"] = enc
		}
		applyTLS(out, p)
		applyTransport(out, p)
	case model.ProtocolVMess:
		out["type"] = "vmess"
		out["server"] = p.Server
		out["server_port"] = p.Port
		out["uuid"] = p.UUID
		vmessSecurity := "auto"
		switch strings.ToLower(p.Security) {
		case "aes-128-gcm", "chacha20-poly1305", "none", "zero", "auto":
			vmessSecurity = strings.ToLower(p.Security)
		}
		out["security"] = vmessSecurity
		out["alter_id"] = 0
		applyTLS(out, p)
		applyTransport(out, p)
	case model.ProtocolTrojan:
		out["type"] = "trojan"
		out["server"] = p.Server
		out["server_port"] = p.Port
		out["password"] = secrets.Password
		applyTLS(out, p)
		applyTransport(out, p)
	case model.ProtocolShadowsocks:
		out["type"] = "shadowsocks"
		out["server"] = p.Server
		out["server_port"] = p.Port
		out["method"] = p.Method
		out["password"] = secrets.Password
		if plugin := p.Metadata["plugin"]; plugin != "" {
			out["plugin"] = plugin
			var opts []string
			for k, v := range p.Metadata {
				if strings.HasPrefix(k, "plugin.") {
					opts = append(opts, strings.TrimPrefix(k, "plugin.")+"="+v)
				}
			}
			if len(opts) > 0 {
				out["plugin_opts"] = strings.Join(opts, ";")
			}
		}
	case model.ProtocolSocks:
		out["type"] = "socks"
		out["server"] = p.Server
		out["server_port"] = p.Port
		out["version"] = "5"
		if p.Username != "" {
			out["username"] = p.Username
			out["password"] = secrets.Password
		}
	case model.ProtocolHTTP:
		out["type"] = "http"
		out["server"] = p.Server
		out["server_port"] = p.Port
		if p.Username != "" {
			out["username"] = p.Username
			out["password"] = secrets.Password
		}
		if p.TLS.Enabled {
			applyTLS(out, p)
		}
	case model.ProtocolWireGuard:
		// sing-box 1.12 requires WireGuard to be declared as an endpoint.
		wg := map[string]any{
			"type":    "wireguard",
			"tag":     "proxy",
			"address": []string{"172.16.0.2/32"},
		}
		if addr := p.Metadata["address"]; addr != "" {
			wg["address"] = splitList(addr)
		}
		wg["private_key"] = secrets.PrivateKey
		peer := map[string]any{
			"address":     p.Server,
			"port":        p.Port,
			"allowed_ips": []string{"0.0.0.0/0", "::/0"},
		}
		if pub := p.Metadata["publicKey"]; pub != "" {
			peer["public_key"] = pub
		}
		if psk := secrets.Extra["presharedKey"]; psk != "" {
			peer["pre_shared_key"] = psk
		}
		wg["peers"] = []any{peer}
		if mtu := p.Metadata["mtu"]; mtu != "" {
			if n, err := strconv.Atoi(mtu); err == nil {
				wg["mtu"] = n
			}
		}
		if reserved := p.Metadata["reserved"]; reserved != "" {
			wg["reserved"] = parseReserved(reserved)
		}
		return wg, nil
	case model.ProtocolHysteria2:
		out["type"] = "hysteria2"
		out["server"] = p.Server
		out["server_port"] = p.Port
		out["password"] = secrets.Password
		if obfs := p.Metadata["obfs"]; obfs != "" {
			out["obfs"] = map[string]any{"type": obfs, "password": p.Metadata["obfs-password"]}
		}
		applyTLS(out, p)
	case model.ProtocolTUIC:
		out["type"] = "tuic"
		out["server"] = p.Server
		out["server_port"] = p.Port
		out["uuid"] = p.UUID
		out["password"] = secrets.Password
		if cc := p.Metadata["congestion_control"]; cc != "" {
			out["congestion_control"] = cc
		}
		if mode := p.Metadata["udp_relay_mode"]; mode != "" {
			out["udp_relay_mode"] = mode
		}
		applyTLS(out, p)
	default:
		return nil, fmt.Errorf("protocol %s cannot be handled by sing-box", p.Protocol)
	}
	return out, nil
}

func applyTLS(out map[string]any, p *model.Profile) {
	if !p.TLS.Enabled && p.Security != "tls" && p.Security != "reality" && p.Security != "xtls" {
		return
	}
	tls := map[string]any{"enabled": true}
	if p.TLS.ServerName != "" {
		tls["server_name"] = p.TLS.ServerName
	} else if p.Transport.Host != "" {
		tls["server_name"] = p.Transport.Host
	}
	if p.TLS.Insecure {
		tls["insecure"] = true
	}
	if len(p.TLS.ALPN) > 0 {
		tls["alpn"] = p.TLS.ALPN
	}
	if p.TLS.Fingerprint != "" {
		tls["utls"] = map[string]any{"enabled": true, "fingerprint": p.TLS.Fingerprint}
	}
	if p.TLS.RealityPublicKey != "" || p.Security == "reality" {
		if _, ok := tls["utls"]; !ok {
			// REALITY requires uTLS; default to a browser fingerprint.
			tls["utls"] = map[string]any{"enabled": true, "fingerprint": "chrome"}
		}
		reality := map[string]any{"enabled": true, "public_key": p.TLS.RealityPublicKey}
		if p.TLS.RealityShortID != "" {
			reality["short_id"] = p.TLS.RealityShortID
		}
		tls["reality"] = reality
	}
	out["tls"] = tls
}

func applyTransport(out map[string]any, p *model.Profile) {
	t := strings.ToLower(p.Transport.Type)
	switch t {
	case "", "tcp", "raw":
		return
	case "ws", "websocket":
		ws := map[string]any{"type": "ws", "path": defaultString(p.Transport.Path, "/")}
		host := p.Transport.Host
		if host == "" && len(p.Transport.Headers) > 0 {
			host = p.Transport.Headers["Host"]
		}
		if host != "" {
			ws["headers"] = map[string]string{"Host": host}
		}
		if p.Transport.EarlyData > 0 {
			ws["max_early_data"] = p.Transport.EarlyData
			ws["early_data_header_name"] = "Sec-WebSocket-Protocol"
		}
		out["transport"] = ws
	case "grpc":
		out["transport"] = map[string]any{"type": "grpc", "service_name": p.Transport.ServiceName}
	case "http", "h2":
		httpT := map[string]any{"type": "http", "path": defaultString(p.Transport.Path, "/")}
		if p.Transport.Host != "" {
			httpT["host"] = []string{p.Transport.Host}
		}
		out["transport"] = httpT
	case "httpupgrade":
		httpT := map[string]any{"type": "httpupgrade", "path": defaultString(p.Transport.Path, "/")}
		if p.Transport.Host != "" {
			httpT["host"] = p.Transport.Host
		}
		out["transport"] = httpT
	case "quic":
		out["transport"] = map[string]any{"type": "quic"}
	}
}

func extendSingBoxConfig(p *model.Profile, req *engine.Request) (map[string]any, error) {
	var cfg map[string]any
	if err := json.Unmarshal(p.Raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse sing-box JSON: %w", err)
	}
	tunName := req.TUNName
	if tunName == "" {
		tunName = "e2ray0"
	}
	// Ensure a TUN inbound exists and is configured for system-wide routing.
	inbounds, _ := cfg["inbounds"].([]any)
	hasTun := false
	for _, in := range inbounds {
		if m, ok := in.(map[string]any); ok {
			if typ, _ := m["type"].(string); typ == "tun" {
				hasTun = true
				m["auto_route"] = true
				m["strict_route"] = true
				m["interface_name"] = tunName
				m["stack"] = "system"
			}
		}
	}
	if !hasTun {
		inbounds = append(inbounds, map[string]any{
			"type": "tun", "tag": "e2ray-tun", "interface_name": tunName,
			"address": []string{"172.19.0.1/30", "fdfe:dcba:9876::1/126"},
			"mtu":     9000, "auto_route": true, "strict_route": true, "stack": "system", "sniff": true,
		})
		cfg["inbounds"] = inbounds
	}
	outbounds, _ := cfg["outbounds"].([]any)
	endpoints, _ := cfg["endpoints"].([]any)
	if len(outbounds) == 0 && len(endpoints) == 0 {
		return nil, fmt.Errorf("sing-box configuration has no outbounds")
	}
	selected := p.Metadata["outboundTag"]
	if selected == "" {
		selected = firstProxyTag(outbounds)
	}
	if selected == "" {
		for _, ep := range endpoints {
			if m, ok := ep.(map[string]any); ok {
				if tag, _ := m["tag"].(string); tag != "" {
					selected = tag
					break
				}
			}
		}
	}
	route, _ := cfg["route"].(map[string]any)
	if route == nil {
		route = map[string]any{}
	}
	route["auto_detect_interface"] = true
	if selected != "" {
		route["final"] = selected
	}
	cfg["route"] = route
	cfg["log"] = map[string]any{"level": "info", "timestamp": true}
	cfg["experimental"] = map[string]any{
		"clash_api":  map[string]any{"external_controller": "127.0.0.1:0", "secret": randomSecret()},
		"cache_file": map[string]any{"enabled": true},
	}
	return cfg, nil
}

func firstProxyTag(outbounds []any) string {
	for _, o := range outbounds {
		m, ok := o.(map[string]any)
		if !ok {
			continue
		}
		typ, _ := m["type"].(string)
		switch typ {
		case "direct", "block", "dns", "selector", "urltest":
			continue
		}
		if tag, _ := m["tag"].(string); tag != "" {
			return tag
		}
	}
	return ""
}

func clashAPI(cfg map[string]any) (int, string) {
	exp, _ := cfg["experimental"].(map[string]any)
	api, _ := exp["clash_api"].(map[string]any)
	if api == nil {
		return 0, ""
	}
	addr, _ := api["external_controller"].(string)
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, ""
	}
	port, _ := strconv.Atoi(portStr)
	if port == 0 {
		// Ask the kernel for a free loopback port.
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err == nil {
			port = l.Addr().(*net.TCPAddr).Port
			l.Close()
			api["external_controller"] = "127.0.0.1:" + strconv.Itoa(port)
		}
	}
	secret, _ := api["secret"].(string)
	return port, secret
}

func randomSecret() string {
	b := make([]byte, 16)
	if _, err := cryptorand.Read(b); err != nil {
		return "e2ray"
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

func splitList(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func parseReserved(s string) []int {
	var out []int
	for _, v := range strings.Split(s, ",") {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			out = append(out, n)
		}
	}
	return out
}

func defaultString(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

var _ = time.Second
