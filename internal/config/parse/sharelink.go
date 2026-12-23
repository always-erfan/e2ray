// Package parse converts detected configuration payloads into normalized
// profiles. Parsers never perform network I/O.
package parse

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/always-erfan/e2ray/internal/model"
)

// ParseShareLinks parses one or more URI share links.
func ParseShareLinks(text string) ([]*model.Profile, []model.ImportError, error) {
	lines := strings.Split(text, "\n")
	var out []*model.Profile
	var errs []model.ImportError
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		p, err := ParseShareLink(line)
		if err != nil {
			errs = append(errs, model.ImportError{Index: i, Message: err.Error()})
			continue
		}
		out = append(out, p)
	}
	if len(out) == 0 && len(errs) > 0 {
		return nil, errs, fmt.Errorf("no share links could be parsed")
	}
	return out, errs, nil
}

// ParseShareLink parses a single URI.
func ParseShareLink(line string) (*model.Profile, error) {
	line = strings.TrimSpace(line)
	if strings.HasPrefix(strings.ToLower(line), "happ://") {
		return parseHappLink(line)
	}
	lower := strings.ToLower(line)
	scheme := lower
	if i := strings.Index(lower, "://"); i >= 0 {
		scheme = lower[:i]
	}
	switch scheme {
	case "vless":
		return parseVLESS(line)
	case "vmess":
		return parseVMess(line)
	case "trojan":
		return parseTrojan(line)
	case "ss":
		return parseShadowsocks(line)
	case "socks", "socks5":
		return parseSocks(line)
	case "http", "https":
		return parseHTTPProxy(line)
	case "wireguard", "wg":
		return parseWireGuardURI(line)
	case "hysteria2", "hy2":
		return parseHysteria2(line)
	case "tuic":
		return parseTUIC(line)
	case "ssh":
		return parseSSHURI(line)
	case "openvpn", "openconnect":
		return parseTunnelURI(line)
	default:
		return nil, fmt.Errorf("unsupported URI scheme %q", scheme)
	}
}

func baseProfile(name string, protocol model.Protocol) *model.Profile {
	if name == "" {
		name = string(protocol) + " profile"
	}
	return &model.Profile{
		ID:           uuid.NewString(),
		Name:         name,
		Source:       model.SourceManual,
		ImportFormat: model.FormatShareLink,
		Protocol:     protocol,
		RawFormat:    "uri",
		Routing:      model.RoutingConfig{Mode: "rule", BypassLAN: true},
		DNS:          model.DNSConfig{Mode: "tunnel", Strategy: "prefer_ipv4"},
	}
}

func parseVLESS(line string) (*model.Profile, error) {
	u, err := url.Parse(line)
	if err != nil {
		return nil, fmt.Errorf("invalid VLESS URI: %w", err)
	}
	if u.Hostname() == "" || u.User == nil {
		return nil, fmt.Errorf("VLESS URI requires a UUID and server")
	}
	id := u.User.Username()
	if _, err := uuid.Parse(id); err != nil {
		return nil, fmt.Errorf("invalid VLESS UUID: %w", err)
	}
	p := baseProfile(decodeFragment(u.Fragment), model.ProtocolVLESS)
	p.Server = u.Hostname()
	p.Port = portOr(u.Port(), 443)
	p.UUID = id
	p.Raw = []byte(line)
	q := u.Query()
	p.Transport.Type = defaultString(q.Get("type"), "tcp")
	p.Transport.Host = q.Get("host")
	p.Transport.Path = q.Get("path")
	p.Transport.ServiceName = q.Get("serviceName")
	p.Transport.HeaderType = q.Get("headerType")
	p.Transport.Method = q.Get("mode")
	p.Security = q.Get("security")
	if p.Security == "" {
		p.Security = "none"
	}
	applyTLSParams(&p.TLS, q)
	switch p.Security {
	case "tls", "reality", "xtls":
		p.TLS.Enabled = true
	}
	if q.Get("flow") != "" {
		p.Metadata = map[string]string{"flow": q.Get("flow")}
	}
	if q.Get("encryption") != "" {
		p.Metadata = ensureMeta(p.Metadata)
		p.Metadata["encryption"] = q.Get("encryption")
	}
	if q.Get("packetEncoding") != "" {
		p.Metadata = ensureMeta(p.Metadata)
		p.Metadata["packetEncoding"] = q.Get("packetEncoding")
	}
	assignEngine(p)
	return p, nil
}

func parseVMess(line string) (*model.Profile, error) {
	payload := strings.TrimPrefix(line, "vmess://")
	payload = strings.TrimPrefix(payload, "VMESS://")
	// Modern vmess URIs may use a userinfo form.
	if strings.Contains(payload, "@") && !strings.HasPrefix(payload, "ey") {
		u, err := url.Parse(line)
		if err == nil && u.Hostname() != "" {
			p := baseProfile(decodeFragment(u.Fragment), model.ProtocolVMess)
			p.Server = u.Hostname()
			p.Port = portOr(u.Port(), 443)
			if u.User != nil {
				p.UUID = u.User.Username()
			}
			p.Security = "auto"
			q := u.Query()
			p.Transport.Type = defaultString(q.Get("type"), "tcp")
			p.Transport.Host = q.Get("host")
			p.Transport.Path = q.Get("path")
			p.Transport.ServiceName = q.Get("serviceName")
			if q.Get("tls") == "tls" || q.Get("security") == "tls" {
				p.TLS.Enabled = true
				applyTLSParams(&p.TLS, q)
			}
			p.Raw = []byte(line)
			assignEngine(p)
			return p, nil
		}
	}
	decoded, err := decodeBase64(payload)
	if err != nil {
		return nil, fmt.Errorf("invalid VMess payload: %w", err)
	}
	var v struct {
		V    any    `json:"v"`
		PS   string `json:"ps"`
		Add  string `json:"add"`
		Port any    `json:"port"`
		ID   string `json:"id"`
		Aid  any    `json:"aid"`
		Scy  string `json:"scy"`
		Net  string `json:"net"`
		Type string `json:"type"`
		Host string `json:"host"`
		Path string `json:"path"`
		TLS  string `json:"tls"`
		SNI  string `json:"sni"`
		ALPN string `json:"alpn"`
		FP   string `json:"fp"`
	}
	if err := json.Unmarshal(decoded, &v); err != nil {
		return nil, fmt.Errorf("invalid VMess JSON: %w", err)
	}
	if v.Add == "" || v.ID == "" {
		return nil, fmt.Errorf("VMess configuration is missing server or UUID")
	}
	p := baseProfile(v.PS, model.ProtocolVMess)
	p.Server = v.Add
	p.Port = anyPort(v.Port, 443)
	p.UUID = v.ID
	p.Security = defaultString(v.Scy, "auto")
	p.Transport.Type = defaultString(v.Net, "tcp")
	p.Transport.Host = v.Host
	p.Transport.Path = v.Path
	p.Transport.HeaderType = v.Type
	if v.TLS == "tls" || v.TLS == "reality" {
		p.TLS.Enabled = true
		p.TLS.ServerName = v.SNI
		p.TLS.Fingerprint = v.FP
		if v.ALPN != "" {
			p.TLS.ALPN = splitCSV(v.ALPN)
		}
	}
	p.Raw = []byte(line)
	assignEngine(p)
	return p, nil
}

func parseTrojan(line string) (*model.Profile, error) {
	u, err := url.Parse(line)
	if err != nil {
		return nil, fmt.Errorf("invalid Trojan URI: %w", err)
	}
	if u.Hostname() == "" || u.User == nil {
		return nil, fmt.Errorf("Trojan URI requires a password and server")
	}
	p := baseProfile(decodeFragment(u.Fragment), model.ProtocolTrojan)
	p.Server = u.Hostname()
	p.Port = portOr(u.Port(), 443)
	password := u.User.Username()
	if pass, ok := u.User.Password(); ok {
		password = pass
	}
	p.Metadata = map[string]string{"password": password}
	p.TLS.Enabled = true
	q := u.Query()
	p.Transport.Type = defaultString(q.Get("type"), "tcp")
	p.Transport.Host = q.Get("host")
	p.Transport.Path = q.Get("path")
	p.Transport.ServiceName = q.Get("serviceName")
	p.Transport.HeaderType = q.Get("headerType")
	p.Security = defaultString(q.Get("security"), "tls")
	applyTLSParams(&p.TLS, q)
	if q.Get("allowInsecure") == "1" || q.Get("allowInsecure") == "true" {
		p.TLS.Insecure = true
	}
	p.Raw = []byte(line)
	assignEngine(p)
	return p, nil
}

func parseShadowsocks(line string) (*model.Profile, error) {
	u, err := url.Parse(line)
	if err != nil {
		return nil, fmt.Errorf("invalid Shadowsocks URI: %w", err)
	}
	p := baseProfile(decodeFragment(u.Fragment), model.ProtocolShadowsocks)
	var method, password string
	if u.Hostname() == "" {
		// Legacy ss://base64(method:password@host:port)
		payload := strings.TrimPrefix(line, "ss://")
		if i := strings.Index(payload, "#"); i >= 0 {
			payload = payload[:i]
		}
		decoded, derr := decodeBase64(payload)
		if derr != nil {
			return nil, fmt.Errorf("invalid Shadowsocks payload: %w", derr)
		}
		inner, derr := url.Parse("ss://" + string(decoded))
		if derr != nil || inner.Hostname() == "" {
			return nil, fmt.Errorf("invalid legacy Shadowsocks payload")
		}
		u = inner
	}
	if u.User != nil {
		user := u.User.Username()
		if pass, ok := u.User.Password(); ok {
			method, password = user, pass
		} else if decoded, derr := decodeBase64(user); derr == nil && strings.Contains(string(decoded), ":") {
			parts := strings.SplitN(string(decoded), ":", 2)
			method, password = parts[0], parts[1]
		} else if strings.Contains(user, ":") {
			parts := strings.SplitN(user, ":", 2)
			method, password = parts[0], parts[1]
		}
	}
	if method == "" {
		return nil, fmt.Errorf("Shadowsocks method is missing")
	}
	p.Server = u.Hostname()
	p.Port = portOr(u.Port(), 8388)
	p.Method = method
	p.Metadata = map[string]string{"password": password}
	q := u.Query()
	if plugin := q.Get("plugin"); plugin != "" {
		parts := strings.Split(plugin, ";")
		p.Metadata["plugin"] = parts[0]
		for _, opt := range parts[1:] {
			if kv := strings.SplitN(opt, "=", 2); len(kv) == 2 {
				p.Metadata["plugin."+kv[0]] = kv[1]
			}
		}
	}
	p.Raw = []byte(line)
	assignEngine(p)
	return p, nil
}

func parseSocks(line string) (*model.Profile, error) {
	u, err := url.Parse(line)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("invalid SOCKS URI")
	}
	p := baseProfile(decodeFragment(u.Fragment), model.ProtocolSocks)
	p.Server = u.Hostname()
	p.Port = portOr(u.Port(), 1080)
	if u.User != nil {
		p.Username = u.User.Username()
		if pass, ok := u.User.Password(); ok {
			p.Metadata = map[string]string{"password": pass}
		}
	}
	p.Raw = []byte(line)
	assignEngine(p)
	return p, nil
}

func parseHTTPProxy(line string) (*model.Profile, error) {
	u, err := url.Parse(line)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("invalid HTTP proxy URI")
	}
	p := baseProfile(decodeFragment(u.Fragment), model.ProtocolHTTP)
	p.Server = u.Hostname()
	p.Port = portOr(u.Port(), 8080)
	if u.User != nil {
		p.Username = u.User.Username()
		if pass, ok := u.User.Password(); ok {
			p.Metadata = map[string]string{"password": pass}
		}
	}
	if u.Scheme == "https" {
		p.TLS.Enabled = true
	}
	p.Raw = []byte(line)
	assignEngine(p)
	return p, nil
}

func parseWireGuardURI(line string) (*model.Profile, error) {
	u, err := url.Parse(line)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("invalid WireGuard URI")
	}
	p := baseProfile(decodeFragment(u.Fragment), model.ProtocolWireGuard)
	p.Server = u.Hostname()
	p.Port = portOr(u.Port(), 51820)
	q := u.Query()
	p.Metadata = map[string]string{}
	if u.User != nil {
		p.Metadata["privateKey"] = u.User.Username()
	}
	for raw, key := range map[string]string{
		"publickey": "publicKey", "presharedkey": "presharedKey", "address": "address",
		"mtu": "mtu", "reserved": "reserved", "allowedips": "allowedIPs", "keepalive": "keepalive",
	} {
		if v := q.Get(raw); v != "" {
			p.Metadata[key] = v
		}
	}
	p.Raw = []byte(line)
	assignEngine(p)
	return p, nil
}

func parseHysteria2(line string) (*model.Profile, error) {
	u, err := url.Parse(line)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("invalid Hysteria2 URI")
	}
	p := baseProfile(decodeFragment(u.Fragment), model.ProtocolHysteria2)
	p.Server = u.Hostname()
	p.Port = portOr(u.Port(), 443)
	if u.User != nil {
		p.Username = u.User.Username()
	}
	p.TLS.Enabled = true
	q := u.Query()
	applyTLSParams(&p.TLS, q)
	if q.Get("insecure") == "1" {
		p.TLS.Insecure = true
	}
	p.Metadata = map[string]string{}
	for _, k := range []string{"obfs", "obfs-password", "up", "down", "pinSHA256"} {
		if v := q.Get(k); v != "" {
			p.Metadata[k] = v
		}
	}
	p.Raw = []byte(line)
	assignEngine(p)
	return p, nil
}

func parseTUIC(line string) (*model.Profile, error) {
	u, err := url.Parse(line)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("invalid TUIC URI")
	}
	p := baseProfile(decodeFragment(u.Fragment), model.ProtocolTUIC)
	p.Server = u.Hostname()
	p.Port = portOr(u.Port(), 443)
	if u.User != nil {
		p.UUID = u.User.Username()
		if pass, ok := u.User.Password(); ok {
			p.Username = pass
		}
	}
	p.TLS.Enabled = true
	q := u.Query()
	applyTLSParams(&p.TLS, q)
	if q.Get("allow_insecure") == "1" || q.Get("insecure") == "1" {
		p.TLS.Insecure = true
	}
	p.Metadata = map[string]string{}
	for _, k := range []string{"congestion_control", "udp_relay_mode", "alpn", "sni", "disable_sni"} {
		if v := q.Get(k); v != "" {
			p.Metadata[k] = v
		}
	}
	p.Raw = []byte(line)
	assignEngine(p)
	return p, nil
}

func parseSSHURI(line string) (*model.Profile, error) {
	u, err := url.Parse(line)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("invalid SSH URI")
	}
	p := baseProfile(decodeFragment(u.Fragment), model.ProtocolSSH)
	p.Server = u.Hostname()
	p.Port = portOr(u.Port(), 22)
	if u.User != nil {
		p.Username = u.User.Username()
		if pass, ok := u.User.Password(); ok {
			p.Metadata = map[string]string{"password": pass}
		}
	}
	p.Engine = model.EngineSSH
	p.Raw = []byte(line)
	return p, nil
}

func parseTunnelURI(line string) (*model.Profile, error) {
	u, err := url.Parse(line)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("invalid tunnel URI")
	}
	proto := model.ProtocolOpenVPN
	if u.Scheme == "openconnect" {
		proto = model.ProtocolOpenConnect
	}
	p := baseProfile(decodeFragment(u.Fragment), proto)
	p.Server = u.Hostname()
	if proto == model.ProtocolOpenVPN {
		p.Port = portOr(u.Port(), 1194)
		p.Engine = model.EngineOpenVPN
	} else {
		p.Port = portOr(u.Port(), 443)
		p.Engine = model.EngineOpenConnect
	}
	if u.User != nil {
		p.Username = u.User.Username()
	}
	p.Raw = []byte(line)
	return p, nil
}

func parseHappLink(line string) (*model.Profile, error) {
	lower := strings.ToLower(line)
	if strings.Contains(lower, "happ://crypt") {
		return nil, fmt.Errorf("encrypted Happ links (happ://crypt*) require a key that is not available; import the original subscription URL or ask the provider for a standard share link")
	}
	payload := strings.TrimPrefix(line, "happ://add/")
	payload = strings.TrimPrefix(payload, "HAPP://ADD/")
	decoded, err := decodeBase64(payload)
	if err != nil {
		// Some Happ links are URL-encoded rather than base64.
		if unescaped, uerr := url.PathUnescape(payload); uerr == nil {
			decoded = []byte(unescaped)
		} else {
			return nil, fmt.Errorf("invalid Happ add link: %w", err)
		}
	}
	inner := strings.TrimSpace(string(decoded))
	if strings.Contains(inner, "://") {
		p, err := ParseShareLink(inner)
		if err != nil {
			return nil, err
		}
		p.ImportFormat = model.FormatHappAdd
		p.Metadata = ensureMeta(p.Metadata)
		p.Metadata["ecosystem"] = "happ"
		return p, nil
	}
	return nil, fmt.Errorf("Happ add link does not contain a supported share link")
}

func assignEngine(p *model.Profile) {
	p.Engine = model.EngineSingBox
	// Xray is required for transports sing-box does not implement.
	switch strings.ToLower(p.Transport.Type) {
	case "xhttp", "splithttp", "kcp", "mkcp":
		p.Engine = model.EngineXray
	}
	if p.Protocol == model.ProtocolWireGuard || p.Protocol == model.ProtocolHysteria2 || p.Protocol == model.ProtocolTUIC {
		p.Engine = model.EngineSingBox
	}
}

func applyTLSParams(t *model.TLSConfig, q url.Values) {
	if sni := q.Get("sni"); sni != "" {
		t.ServerName = sni
	} else if peer := q.Get("peer"); peer != "" {
		t.ServerName = peer
	}
	if alpn := q.Get("alpn"); alpn != "" {
		t.ALPN = splitCSV(alpn)
	}
	if fp := q.Get("fp"); fp != "" {
		t.Fingerprint = fp
		t.UTLSFingerprint = fp
	}
	if pbk := q.Get("pbk"); pbk != "" {
		t.RealityPublicKey = pbk
	}
	if sid := q.Get("sid"); sid != "" {
		t.RealityShortID = sid
	}
	if spx := q.Get("spx"); spx != "" {
		t.RealitySpiderX = spx
	}
	if q.Get("allowInsecure") == "1" || q.Get("insecure") == "1" || q.Get("allow_insecure") == "1" {
		t.Insecure = true
	}
	if q.Get("headerType") == "http" {
		// no-op; preserved by the caller
	}
}

func decodeFragment(f string) string {
	if f == "" {
		return ""
	}
	if s, err := url.QueryUnescape(f); err == nil {
		return s
	}
	return f
}

func decodeBase64(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "\n", "")
	s = strings.ReplaceAll(s, "\r", "")
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, fmt.Errorf("not valid base64")
}

func portOr(s string, fallback int) int {
	if s == "" {
		return fallback
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return fallback
	}
	return n
}

func anyPort(v any, fallback int) int {
	switch t := v.(type) {
	case int:
		return validPortOr(t, fallback)
	case int64:
		return validPortOr(int(t), fallback)
	case uint64:
		if t <= 65535 {
			return validPortOr(int(t), fallback)
		}
	case float64:
		return validPortOr(int(t), fallback)
	case float32:
		return validPortOr(int(t), fallback)
	case string:
		return portOr(t, fallback)
	case json.Number:
		n, _ := t.Int64()
		return validPortOr(int(n), fallback)
	}
	return fallback
}

func validPortOr(n, fallback int) int {
	if n < 1 || n > 65535 {
		return fallback
	}
	return n
}

func defaultString(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

func splitCSV(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func ensureMeta(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}
