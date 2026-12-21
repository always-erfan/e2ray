package parse

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/always-erfan/e2ray/internal/config/detect"
	"github.com/always-erfan/e2ray/internal/config/normalize"
	"github.com/always-erfan/e2ray/internal/model"
)

// Result is the internal output of the parsing pipeline. Secrets are kept out
// of Result.Profiles and must be persisted in the credential vault.
type Result struct {
	Profiles  []*model.Profile
	Secrets   map[string]model.Secrets
	Errors    []model.ImportError
	Warnings  []string
	Detection model.Detection
}

// Parse parses a payload using its detected format.
func Parse(data []byte, source model.ProfileSource, sourceRef, subscriptionID string) (*Result, error) {
	det := detect.Detect(data)
	return ParseWithDetection(data, det, source, sourceRef, subscriptionID)
}

// ParseWithDetection parses a payload with a precomputed detection.
func ParseWithDetection(data []byte, det model.Detection, source model.ProfileSource, sourceRef, subscriptionID string) (*Result, error) {
	res := &Result{Secrets: map[string]model.Secrets{}, Detection: det}
	raw := bytes.TrimSpace(bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF}))

	var profiles []*model.Profile
	var errs []model.ImportError
	var warnings []string

	switch det.Format {
	case model.FormatShareLink:
		profiles, errs, _ = ParseShareLinks(string(raw))
	case model.FormatSubscription:
		profiles, errs, warnings = parseSubscription(string(raw), sourceRef)
	case model.FormatSingBoxJSON, model.FormatXrayJSON:
		profiles, errs, warnings = parseV2RayJSON(raw, det.Format)
	case model.FormatClashYAML:
		profiles, errs, warnings = parseClashYAML(raw)
	case model.FormatOpenVPN:
		p, err := parseOpenVPN(string(raw), sourceRef)
		if err != nil {
			return nil, err
		}
		profiles = []*model.Profile{p}
	case model.FormatOpenConnect:
		p, err := parseOpenConnect(string(raw), sourceRef)
		if err != nil {
			return nil, err
		}
		profiles = []*model.Profile{p}
	case model.FormatWireGuard:
		p, err := parseWireGuard(string(raw), sourceRef)
		if err != nil {
			return nil, err
		}
		profiles = []*model.Profile{p}
	case model.FormatHappAdd:
		profiles, errs, warnings = parseHappPayload(string(raw))
	case model.FormatHappEncrypted:
		return nil, fmt.Errorf("encrypted Happ links cannot be imported without the provider key; use a standard share link or subscription URL")
	case model.FormatNPV, model.FormatNetMod:
		profiles, errs, warnings = parseStructuredTunnel(raw, det.Format, sourceRef)
	default:
		// Last resort: try a base64 subscription.
		if decoded, ok := detect.DecodeBase64(string(raw)); ok {
			if d := detect.Detect(decoded); d.Format != model.FormatUnknown {
				sub := *res
				sub.Detection = d
				inner, err := ParseWithDetection(decoded, d, source, sourceRef, subscriptionID)
				if err == nil {
					for _, p := range inner.Profiles {
						p.Source = source
						p.SourceRef = sourceRef
						p.SubscriptionID = subscriptionID
					}
					return inner, nil
				}
			}
		}
		return nil, fmt.Errorf("unsupported or unrecognized configuration format")
	}

	for _, p := range profiles {
		if p == nil {
			continue
		}
		if source != "" {
			p.Source = source
		}
		if sourceRef != "" {
			p.SourceRef = sourceRef
		}
		if subscriptionID != "" {
			p.SubscriptionID = subscriptionID
		}
		normalized, secrets, err := normalize.Normalize(p)
		if err != nil {
			errs = append(errs, model.ImportError{Name: p.Name, Message: err.Error()})
			continue
		}
		res.Profiles = append(res.Profiles, normalized)
		if !secrets.Empty() {
			res.Secrets[normalized.ID] = secrets
		}
	}
	res.Errors = append(res.Errors, errs...)
	res.Warnings = append(res.Warnings, warnings...)
	if len(res.Profiles) == 0 {
		msg := "no importable profiles found"
		if len(res.Errors) > 0 {
			msg += ": " + res.Errors[0].Message
		}
		return res, fmt.Errorf("%s", msg)
	}
	return res, nil
}

func parseSubscription(text, sourceRef string) ([]*model.Profile, []model.ImportError, []string) {
	var warnings []string
	if decoded, ok := detect.DecodeBase64(text); ok {
		decodedText := string(decoded)
		if detect.Detect(decoded).Format != model.FormatUnknown && !strings.Contains(decodedText, "://") {
			// Structured subscription (Clash/sing-box) encoded as base64.
			return parseStructuredSubscription(decoded, &warnings)
		}
		text = decodedText
	}
	trimmed := strings.TrimSpace(text)
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") || strings.HasPrefix(trimmed, "proxies:") {
		return parseStructuredSubscription([]byte(trimmed), &warnings)
	}
	profiles, errs, err := ParseShareLinks(text)
	if err != nil {
		return nil, errs, warnings
	}
	return profiles, errs, warnings
}

func parseStructuredSubscription(data []byte, warnings *[]string) ([]*model.Profile, []model.ImportError, []string) {
	det := detect.Detect(data)
	switch det.Format {
	case model.FormatClashYAML:
		return parseClashYAML(data)
	case model.FormatSingBoxJSON, model.FormatXrayJSON:
		return parseV2RayJSON(data, det.Format)
	case model.FormatSubscription, model.FormatShareLink:
		profiles, errs, _ := ParseShareLinks(string(data))
		return profiles, errs, nil
	}
	// A JSON array of VMess objects is common.
	var arr []map[string]any
	if err := json.Unmarshal(data, &arr); err == nil {
		var out []*model.Profile
		var errs []model.ImportError
		for i, obj := range arr {
			encoded, _ := json.Marshal(obj)
			p, err := parseVMess("vmess://" + base64Raw(encoded))
			if err != nil {
				errs = append(errs, model.ImportError{Index: i, Message: err.Error()})
				continue
			}
			out = append(out, p)
		}
		return out, errs, nil
	}
	*warnings = append(*warnings, "subscription format could not be classified")
	return nil, nil, *warnings
}

func base64Raw(data []byte) string {
	return base64Std(data)
}

func parseHappPayload(text string) ([]*model.Profile, []model.ImportError, []string) {
	p, err := parseHappLink(strings.TrimSpace(text))
	if err != nil {
		return nil, []model.ImportError{{Message: err.Error()}}, nil
	}
	return []*model.Profile{p}, nil, nil
}

// parseV2RayJSON imports sing-box or Xray JSON documents.
func parseV2RayJSON(data []byte, format model.ImportFormat) ([]*model.Profile, []model.ImportError, []string) {
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, []model.ImportError{{Message: "invalid JSON: " + err.Error()}}, nil
	}
	outbounds, _ := doc["outbounds"].([]any)
	var profiles []*model.Profile
	var errs []model.ImportError
	for i, rawOut := range outbounds {
		obj, ok := rawOut.(map[string]any)
		if !ok {
			continue
		}
		p, err := profileFromOutbound(obj, format)
		if err != nil {
			errs = append(errs, model.ImportError{Index: i, Message: err.Error()})
			continue
		}
		if p == nil {
			continue
		}
		p.Raw = append([]byte(nil), data...)
		p.RawFormat = string(format)
		p.ImportFormat = format
		if tag, _ := obj["tag"].(string); tag != "" {
			p.Metadata = ensureMeta(p.Metadata)
			p.Metadata["outboundTag"] = tag
		}
		profiles = append(profiles, p)
	}
	if len(profiles) == 0 && len(errs) == 0 {
		errs = append(errs, model.ImportError{Message: "configuration contains no proxy outbounds"})
	}
	return profiles, errs, nil
}

func profileFromOutbound(obj map[string]any, format model.ImportFormat) (*model.Profile, error) {
	if format == model.FormatXrayJSON {
		return profileFromXrayOutbound(obj)
	}
	typ, _ := obj["type"].(string)
	tag, _ := obj["tag"].(string)
	switch typ {
	case "", "direct", "block", "dns", "selector", "urltest", "tor", "ssh", "wireguard":
		if typ == "wireguard" || typ == "ssh" {
			// supported below
		} else {
			return nil, nil
		}
	}
	proto, ok := singBoxProtocol(typ)
	if !ok {
		return nil, fmt.Errorf("unsupported sing-box outbound type %q", typ)
	}
	p := baseProfile(tag, proto)
	p.ImportFormat = model.FormatSingBoxJSON
	p.Engine = model.EngineSingBox
	p.Server, _ = obj["server"].(string)
	p.Port = anyPort(obj["server_port"], 0)
	if p.Port == 0 {
		p.Port = anyPort(obj["server_port"], 443)
	}
	if u, _ := obj["uuid"].(string); u != "" {
		p.UUID = u
	}
	if pw, _ := obj["password"].(string); pw != "" {
		p.Metadata = ensureMeta(p.Metadata)
		p.Metadata["password"] = pw
	}
	if m, _ := obj["method"].(string); m != "" {
		p.Method = m
	}
	if t, _ := obj["transport"].(map[string]any); t != nil {
		applyTransportMap(&p.Transport, t)
	}
	if tls, _ := obj["tls"].(map[string]any); tls != nil {
		applyTLSMap(&p.TLS, tls)
	}
	if flow, _ := obj["flow"].(string); flow != "" {
		p.Metadata = ensureMeta(p.Metadata)
		p.Metadata["flow"] = flow
	}
	// WireGuard fields.
	if typ == "wireguard" {
		if peers, ok := obj["peers"].([]any); ok && len(peers) > 0 {
			if peer, ok := peers[0].(map[string]any); ok {
				if addr, _ := peer["address"].(string); addr != "" {
					p.Server = addr
				}
				if port, ok := peer["port"]; ok {
					p.Port = anyPort(port, 51820)
				}
				if pk, _ := peer["public_key"].(string); pk != "" {
					p.Metadata = ensureMeta(p.Metadata)
					p.Metadata["publicKey"] = pk
				}
			}
		}
		if priv, _ := obj["private_key"].(string); priv != "" {
			p.Metadata = ensureMeta(p.Metadata)
			p.Metadata["privateKey"] = priv
		}
		if addr, ok := obj["address"].([]any); ok {
			var addrs []string
			for _, a := range addr {
				if s, ok := a.(string); ok {
					addrs = append(addrs, s)
				}
			}
			p.Metadata = ensureMeta(p.Metadata)
			p.Metadata["address"] = strings.Join(addrs, ",")
		}
	}
	if typ == "ssh" {
		p.Engine = model.EngineSSH
		p.Protocol = model.ProtocolSSH
		if user, _ := obj["user"].(string); user != "" {
			p.Username = user
		}
		if pw, _ := obj["password"].(string); pw != "" {
			p.Metadata = ensureMeta(p.Metadata)
			p.Metadata["password"] = pw
		}
		if key, _ := obj["private_key"].(string); key != "" {
			p.Metadata = ensureMeta(p.Metadata)
			p.Metadata["privateKey"] = key
		}
	}
	return p, nil
}

func profileFromXrayOutbound(obj map[string]any) (*model.Profile, error) {
	protoName, _ := obj["protocol"].(string)
	tag, _ := obj["tag"].(string)
	switch protoName {
	case "", "freedom", "blackhole", "dns", "loopback":
		return nil, nil
	}
	proto, ok := xrayProtocol(protoName)
	if !ok {
		return nil, fmt.Errorf("unsupported Xray protocol %q", protoName)
	}
	p := baseProfile(tag, proto)
	p.ImportFormat = model.FormatXrayJSON
	p.Engine = model.EngineXray
	settings, _ := obj["settings"].(map[string]any)
	if settings != nil {
		if vnext, ok := settings["vnext"].([]any); ok && len(vnext) > 0 {
			if server, ok := vnext[0].(map[string]any); ok {
				p.Server, _ = server["address"].(string)
				p.Port = anyPort(server["port"], 443)
				if users, ok := server["users"].([]any); ok && len(users) > 0 {
					if user, ok := users[0].(map[string]any); ok {
						if id, _ := user["id"].(string); id != "" {
							p.UUID = id
						}
						if flow, _ := user["flow"].(string); flow != "" {
							p.Metadata = ensureMeta(p.Metadata)
							p.Metadata["flow"] = flow
						}
						if sec, _ := user["security"].(string); sec != "" {
							p.Security = sec
						}
					}
				}
			}
		}
		if servers, ok := settings["servers"].([]any); ok && len(servers) > 0 {
			if server, ok := servers[0].(map[string]any); ok {
				p.Server, _ = server["address"].(string)
				p.Port = anyPort(server["port"], 443)
				if pw, _ := server["password"].(string); pw != "" {
					p.Metadata = ensureMeta(p.Metadata)
					p.Metadata["password"] = pw
				}
				if m, _ := server["method"].(string); m != "" {
					p.Method = m
				}
			}
		}
	}
	if stream, ok := obj["streamSettings"].(map[string]any); ok {
		if network, _ := stream["network"].(string); network != "" {
			p.Transport.Type = network
		}
		if sec, _ := stream["security"].(string); sec != "" {
			p.Security = sec
			if sec != "none" {
				p.TLS.Enabled = true
			}
		}
		for _, key := range []string{"tlsSettings", "realitySettings"} {
			if tlsMap, ok := stream[key].(map[string]any); ok {
				applyTLSMap(&p.TLS, tlsMap)
			}
		}
		if ws, ok := stream["wsSettings"].(map[string]any); ok {
			p.Transport.Type = "ws"
			p.Transport.Path, _ = ws["path"].(string)
			if headers, ok := ws["headers"].(map[string]any); ok {
				p.Transport.Headers = map[string]string{}
				for k, v := range headers {
					if s, ok := v.(string); ok {
						p.Transport.Headers[k] = s
					}
				}
			}
		}
		if grpc, ok := stream["grpcSettings"].(map[string]any); ok {
			p.Transport.Type = "grpc"
			p.Transport.ServiceName, _ = grpc["serviceName"].(string)
		}
		if xhttp, ok := stream["xhttpSettings"].(map[string]any); ok {
			p.Transport.Type = "xhttp"
			p.Transport.Path, _ = xhttp["path"].(string)
		}
	}
	return p, nil
}

func singBoxProtocol(typ string) (model.Protocol, bool) {
	switch typ {
	case "vless":
		return model.ProtocolVLESS, true
	case "vmess":
		return model.ProtocolVMess, true
	case "trojan":
		return model.ProtocolTrojan, true
	case "shadowsocks":
		return model.ProtocolShadowsocks, true
	case "socks":
		return model.ProtocolSocks, true
	case "http":
		return model.ProtocolHTTP, true
	case "wireguard":
		return model.ProtocolWireGuard, true
	case "hysteria2":
		return model.ProtocolHysteria2, true
	case "tuic":
		return model.ProtocolTUIC, true
	case "ssh":
		return model.ProtocolSSH, true
	default:
		return model.ProtocolUnknown, false
	}
}

func xrayProtocol(name string) (model.Protocol, bool) {
	switch name {
	case "vless":
		return model.ProtocolVLESS, true
	case "vmess":
		return model.ProtocolVMess, true
	case "trojan":
		return model.ProtocolTrojan, true
	case "shadowsocks":
		return model.ProtocolShadowsocks, true
	case "socks":
		return model.ProtocolSocks, true
	case "http":
		return model.ProtocolHTTP, true
	case "wireguard":
		return model.ProtocolWireGuard, true
	default:
		return model.ProtocolUnknown, false
	}
}

func applyTransportMap(t *model.TransportConfig, m map[string]any) {
	if v, _ := m["type"].(string); v != "" {
		t.Type = v
	}
	if v, _ := m["path"].(string); v != "" {
		t.Path = v
	}
	if v, _ := m["host"].(string); v != "" {
		t.Host = v
	}
	if v, _ := m["service_name"].(string); v != "" {
		t.ServiceName = v
	}
	if v, _ := m["headers"].(map[string]any); v != nil {
		t.Headers = map[string]string{}
		for k, val := range v {
			if s, ok := val.(string); ok {
				t.Headers[k] = s
			}
		}
	}
	if v, _ := m["early_data_header_name"].(string); v != "" {
		t.Headers = ensureHeaders(t.Headers)
		t.Headers["early_data_header_name"] = v
	}
}

func applyTLSMap(t *model.TLSConfig, m map[string]any) {
	t.Enabled = true
	if v, _ := m["server_name"].(string); v != "" {
		t.ServerName = v
	}
	if v, _ := m["insecure"].(bool); v {
		t.Insecure = true
	}
	if v, _ := m["alpn"].([]any); v != nil {
		for _, a := range v {
			if s, ok := a.(string); ok {
				t.ALPN = append(t.ALPN, s)
			}
		}
	}
	if v, _ := m["utls"].(map[string]any); v != nil {
		if fp, _ := v["fingerprint"].(string); fp != "" {
			t.Fingerprint = fp
			t.UTLSFingerprint = fp
		}
	}
	if v, _ := m["reality"].(map[string]any); v != nil {
		if pk, _ := v["public_key"].(string); pk != "" {
			t.RealityPublicKey = pk
		}
		if sid, _ := v["short_id"].(string); sid != "" {
			t.RealityShortID = sid
		}
	}
}

func ensureHeaders(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}

// parseClashYAML imports Clash and Clash Meta proxy lists.
func parseClashYAML(data []byte) ([]*model.Profile, []model.ImportError, []string) {
	var doc struct {
		Proxies        []map[string]any `yaml:"proxies"`
		ProxyProviders map[string]any   `yaml:"proxy-providers"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, []model.ImportError{{Message: "invalid Clash YAML: " + err.Error()}}, nil
	}
	var warnings []string
	if len(doc.Proxies) == 0 {
		if len(doc.ProxyProviders) > 0 {
			return nil, nil, []string{"Clash proxy-providers are remote lists; add the provider URL as a subscription instead"}
		}
		return nil, []model.ImportError{{Message: "Clash configuration contains no proxies"}}, nil
	}
	var profiles []*model.Profile
	var errs []model.ImportError
	for i, proxy := range doc.Proxies {
		p, err := profileFromClashProxy(proxy)
		if err != nil {
			errs = append(errs, model.ImportError{Index: i, Name: stringValue(proxy["name"]), Message: err.Error()})
			continue
		}
		raw, _ := json.Marshal(proxy)
		p.Raw = raw
		p.RawFormat = "clash-proxy"
		p.ImportFormat = model.FormatClashYAML
		profiles = append(profiles, p)
	}
	return profiles, errs, warnings
}

func profileFromClashProxy(proxy map[string]any) (*model.Profile, error) {
	typ := strings.ToLower(stringValue(proxy["type"]))
	name := stringValue(proxy["name"])
	proto, ok := clashProtocol(typ)
	if !ok {
		return nil, fmt.Errorf("unsupported Clash proxy type %q", typ)
	}
	p := baseProfile(name, proto)
	p.Server = stringValue(proxy["server"])
	p.Port = anyPort(proxy["port"], 0)
	if p.Server == "" || p.Port == 0 {
		return nil, fmt.Errorf("Clash proxy %q is missing server or port", name)
	}
	p.Username = stringValue(proxy["username"])
	if pw := stringValue(proxy["password"]); pw != "" {
		p.Metadata = map[string]string{"password": pw}
	}
	if u := stringValue(proxy["uuid"]); u != "" {
		p.UUID = u
	}
	if c := stringValue(proxy["cipher"]); c != "" {
		p.Method = c
	}
	if net := stringValue(proxy["network"]); net != "" {
		p.Transport.Type = net
	}
	if tls, _ := proxy["tls"].(bool); tls {
		p.TLS.Enabled = true
	}
	if sni := stringValue(proxy["servername"]); sni != "" {
		p.TLS.ServerName = sni
	} else if sni := stringValue(proxy["sni"]); sni != "" {
		p.TLS.ServerName = sni
	}
	if skip, _ := proxy["skip-cert-verify"].(bool); skip {
		p.TLS.Insecure = true
	}
	if ws, ok := proxy["ws-opts"].(map[string]any); ok {
		p.Transport.Type = "ws"
		p.Transport.Path = stringValue(ws["path"])
		if headers, ok := ws["headers"].(map[string]any); ok {
			p.Transport.Headers = map[string]string{}
			for k, v := range headers {
				p.Transport.Headers[k] = stringValue(v)
			}
			p.Transport.Host = p.Transport.Headers["Host"]
		}
	}
	if grpc, ok := proxy["grpc-opts"].(map[string]any); ok {
		p.Transport.Type = "grpc"
		p.Transport.ServiceName = stringValue(grpc["grpc-service-name"])
	}
	if reality, ok := proxy["reality-opts"].(map[string]any); ok {
		p.Security = "reality"
		p.TLS.Enabled = true
		p.TLS.RealityPublicKey = stringValue(reality["public-key"])
		p.TLS.RealityShortID = stringValue(reality["short-id"])
	}
	if fp := stringValue(proxy["client-fingerprint"]); fp != "" {
		p.TLS.Fingerprint = fp
	}
	if flow := stringValue(proxy["flow"]); flow != "" {
		p.Metadata = ensureMeta(p.Metadata)
		p.Metadata["flow"] = flow
	}
	if obfs := stringValue(proxy["obfs"]); obfs != "" {
		p.Metadata = ensureMeta(p.Metadata)
		p.Metadata["obfs"] = obfs
	}
	if obfsPw := stringValue(proxy["obfs-password"]); obfsPw != "" {
		p.Metadata = ensureMeta(p.Metadata)
		p.Metadata["obfs-password"] = obfsPw
	}
	if alpn := proxy["alpn"]; alpn != nil {
		switch v := alpn.(type) {
		case []any:
			for _, a := range v {
				if s, ok := a.(string); ok {
					p.TLS.ALPN = append(p.TLS.ALPN, s)
				}
			}
		case string:
			p.TLS.ALPN = splitCSV(v)
		}
	}
	if typ == "wireguard" {
		if priv := stringValue(proxy["private-key"]); priv != "" {
			p.Metadata = ensureMeta(p.Metadata)
			p.Metadata["privateKey"] = priv
		}
		if pub := stringValue(proxy["public-key"]); pub != "" {
			p.Metadata = ensureMeta(p.Metadata)
			p.Metadata["publicKey"] = pub
		}
		if ip := stringValue(proxy["ip"]); ip != "" {
			p.Metadata = ensureMeta(p.Metadata)
			p.Metadata["address"] = ip
		}
	}
	return p, nil
}

func clashProtocol(typ string) (model.Protocol, bool) {
	switch typ {
	case "ss", "shadowsocks":
		return model.ProtocolShadowsocks, true
	case "vmess":
		return model.ProtocolVMess, true
	case "vless":
		return model.ProtocolVLESS, true
	case "trojan":
		return model.ProtocolTrojan, true
	case "socks5", "socks":
		return model.ProtocolSocks, true
	case "http":
		return model.ProtocolHTTP, true
	case "wireguard":
		return model.ProtocolWireGuard, true
	case "hysteria2", "hy2":
		return model.ProtocolHysteria2, true
	case "tuic":
		return model.ProtocolTUIC, true
	case "ssh":
		return model.ProtocolSSH, true
	default:
		return model.ProtocolUnknown, false
	}
}

func stringValue(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	case float64:
		return fmt.Sprintf("%g", t)
	case int:
		return fmt.Sprintf("%d", t)
	default:
		return ""
	}
}

func sourceName(ref string) string {
	base := filepath.Base(ref)
	if base == "." || base == "/" || base == "" {
		return ""
	}
	return strings.TrimSuffix(base, filepath.Ext(base))
}
