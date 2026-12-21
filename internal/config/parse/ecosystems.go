package parse

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/always-erfan/e2ray/internal/config/detect"
	"github.com/always-erfan/e2ray/internal/model"
)

// parseStructuredTunnel imports the publicly documented JSON shapes used by
// NPV Tunnel and NetMod. It maps only protocols that have a real engine
// implementation. Unsupported tunnel types are imported as metadata-only
// profiles and are clearly rejected at connect time.
func parseStructuredTunnel(data []byte, format model.ImportFormat, ref string) ([]*model.Profile, []model.ImportError, []string) {
	trimmed := strings.TrimSpace(string(data))
	if !strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[") {
		if decoded, ok := detect.DecodeBase64(trimmed); ok {
			trimmed = string(decoded)
		}
	}
	var arr []map[string]any
	if strings.HasPrefix(trimmed, "[") {
		if err := json.Unmarshal([]byte(trimmed), &arr); err != nil {
			return nil, []model.ImportError{{Message: "invalid profile list: " + err.Error()}}, nil
		}
	} else {
		var obj map[string]any
		if err := json.Unmarshal([]byte(trimmed), &obj); err != nil {
			return nil, []model.ImportError{{Message: "invalid profile JSON: " + err.Error()}}, nil
		}
		arr = []map[string]any{obj}
	}
	var out []*model.Profile
	var errs []model.ImportError
	var warnings []string
	for i, obj := range arr {
		profiles, warn, err := profilesFromTunnelObject(obj, format)
		if err != nil {
			errs = append(errs, model.ImportError{Index: i, Name: stringValue(obj["name"]), Message: err.Error()})
			continue
		}
		warnings = append(warnings, warn...)
		out = append(out, profiles...)
	}
	if len(out) == 0 && len(errs) == 0 {
		errs = append(errs, model.ImportError{Message: "no supported tunnel profiles found"})
	}
	return out, errs, warnings
}

func profilesFromTunnelObject(obj map[string]any, format model.ImportFormat) ([]*model.Profile, []string, error) {
	// Nested V2Ray/Xray/sing-box documents.
	for _, key := range []string{"v2ray", "xray", "singbox", "sing-box", "v2rayConfig", "config"} {
		if nested, ok := obj[key].(map[string]any); ok {
			if _, hasOutbounds := nested["outbounds"]; hasOutbounds {
				raw, _ := json.Marshal(nested)
				det := detect.Detect(raw)
				profiles, _, _ := parseV2RayJSON(raw, det.Format)
				if len(profiles) > 0 {
					for _, p := range profiles {
						p.ImportFormat = format
						p.Metadata = ensureMeta(p.Metadata)
						p.Metadata["ecosystem"] = string(format)
					}
					return profiles, nil, nil
				}
			}
		}
	}
	if nested, ok := obj["wireguard"].(map[string]any); ok {
		return profilesFromWireGuardObject(obj, nested, format)
	}
	if nested, ok := obj["ssh"].(map[string]any); ok {
		return profilesFromSSHObject(obj, nested, format)
	}
	kind := strings.ToLower(firstString(obj, "type", "protocol", "mode", "tunnel", "connectionType"))
	// Some documents wrap the actual type in "config".
	if cfg, ok := obj["config"].(map[string]any); ok {
		if kind == "" {
			kind = strings.ToLower(firstString(cfg, "type", "protocol", "mode"))
		}
	}
	name := firstString(obj, "name", "remark", "remarks", "title", "label")
	if name == "" {
		name = sourceName(firstString(obj, "id"))
	}
	server := firstString(obj, "server", "host", "address", "remote", "endpoint", "serverAddress", "hostname")
	port := anyPort(firstValue(obj, "port", "server_port", "serverPort", "remotePort"), 0)
	username := firstString(obj, "username", "user", "login")
	password := firstString(obj, "password", "pass", "secret")
	// Merge nested connection maps.
	for _, key := range []string{"connection", "server_info", "serverInfo", "endpoint", "ssh", "http", "socks", "proxy"} {
		if m, ok := obj[key].(map[string]any); ok {
			if server == "" {
				server = firstString(m, "server", "host", "address", "remote", "endpoint")
			}
			if port == 0 {
				port = anyPort(firstValue(m, "port", "server_port"), 0)
			}
			if username == "" {
				username = firstString(m, "username", "user")
			}
			if password == "" {
				password = firstString(m, "password", "pass")
			}
		}
	}
	switch {
	case strings.Contains(kind, "ssh"):
		if server == "" {
			return nil, nil, fmt.Errorf("SSH profile is missing a server")
		}
		p := baseProfile(name, model.ProtocolSSH)
		p.Engine = model.EngineSSH
		p.ImportFormat = format
		p.RawFormat = string(format)
		raw, _ := json.Marshal(obj)
		p.Raw = raw
		p.Server = server
		p.Port = port
		if p.Port == 0 {
			p.Port = 22
		}
		p.Username = username
		p.Metadata = map[string]string{"ecosystem": string(format)}
		if password != "" {
			p.Metadata["password"] = password
		}
		if key := firstString(obj, "privateKey", "private_key", "key"); key != "" {
			p.Metadata["privateKey"] = key
		}
		if proxy, ok := obj["proxy"].(map[string]any); ok {
			if t := firstString(proxy, "type"); t != "" {
				p.Metadata["sshProxy"] = t
			}
		}
		return []*model.Profile{p}, nil, nil

	case strings.Contains(kind, "wireguard") || strings.Contains(kind, "wg"):
		if nested, ok := obj["wireguard"].(map[string]any); ok {
			return profilesFromWireGuardObject(obj, nested, format)
		}
		p := baseProfile(name, model.ProtocolWireGuard)
		p.Engine = model.EngineSingBox
		p.ImportFormat = format
		raw, _ := json.Marshal(obj)
		p.Raw = raw
		p.RawFormat = string(format)
		p.Server = server
		p.Port = port
		if p.Port == 0 {
			p.Port = 51820
		}
		p.Metadata = map[string]string{"ecosystem": string(format)}
		if v := firstString(obj, "privateKey", "private_key"); v != "" {
			p.Metadata["privateKey"] = v
		}
		if v := firstString(obj, "publicKey", "public_key"); v != "" {
			p.Metadata["publicKey"] = v
		}
		if v := firstString(obj, "address", "ip"); v != "" {
			p.Metadata["address"] = v
		}
		if v := firstString(obj, "presharedKey", "preshared_key"); v != "" {
			p.Metadata["presharedKey"] = v
		}
		if p.Server == "" {
			return nil, nil, fmt.Errorf("WireGuard profile is missing an endpoint")
		}
		return []*model.Profile{p}, nil, nil

	case strings.Contains(kind, "socks"):
		return []*model.Profile{proxyProfile(name, server, port, model.ProtocolSocks, username, password, format, obj)}, nil, nil
	case strings.Contains(kind, "http"):
		return []*model.Profile{proxyProfile(name, server, port, model.ProtocolHTTP, username, password, format, obj)}, nil, nil
	case strings.Contains(kind, "vless"):
		return []*model.Profile{proxyProfile(name, server, port, model.ProtocolVLESS, username, password, format, obj)}, nil, nil
	case strings.Contains(kind, "vmess"):
		return []*model.Profile{proxyProfile(name, server, port, model.ProtocolVMess, username, password, format, obj)}, nil, nil
	case strings.Contains(kind, "trojan"):
		return []*model.Profile{proxyProfile(name, server, port, model.ProtocolTrojan, username, password, format, obj)}, nil, nil
	case strings.Contains(kind, "ss"), strings.Contains(kind, "shadowsocks"):
		return []*model.Profile{proxyProfile(name, server, port, model.ProtocolShadowsocks, username, password, format, obj)}, nil, nil
	case strings.Contains(kind, "ssl"), strings.Contains(kind, "tls"), strings.Contains(kind, "dnstt"), strings.Contains(kind, "dns"):
		// These tunnel types require a dedicated engine that is not shipped.
		// Preserve the profile and report an explicit limitation instead of
		// misclassifying it as a different protocol.
		p := baseProfile(name, model.ProtocolUnknown)
		p.Engine = ""
		p.ImportFormat = format
		p.RawFormat = string(format)
		raw, _ := json.Marshal(obj)
		p.Raw = raw
		p.Server = server
		p.Port = port
		p.Metadata = map[string]string{"ecosystem": string(format), "unsupportedTunnel": kind}
		return []*model.Profile{p}, []string{fmt.Sprintf("profile %q uses tunnel type %q, which has no bundled engine and cannot be connected", name, kind)}, nil
	default:
		if server == "" {
			return nil, nil, fmt.Errorf("profile type %q is not supported and no server was found", kind)
		}
		// Unknown but addressable tunnel: preserve, mark unsupported.
		p := baseProfile(name, model.ProtocolUnknown)
		p.ImportFormat = format
		raw, _ := json.Marshal(obj)
		p.Raw = raw
		p.Server = server
		p.Port = port
		p.Metadata = map[string]string{"ecosystem": string(format), "unsupportedTunnel": kind}
		return []*model.Profile{p}, []string{fmt.Sprintf("profile %q uses unsupported tunnel type %q", name, kind)}, nil
	}
}

func profilesFromWireGuardObject(obj, wg map[string]any, format model.ImportFormat) ([]*model.Profile, []string, error) {
	p := baseProfile(firstString(obj, "name", "remark"), model.ProtocolWireGuard)
	p.Engine = model.EngineSingBox
	p.ImportFormat = format
	raw, _ := json.Marshal(obj)
	p.Raw = raw
	p.RawFormat = string(format)
	p.Server = firstString(wg, "server", "host", "endpoint", "address")
	p.Port = anyPort(firstValue(wg, "port"), 51820)
	p.Metadata = map[string]string{"ecosystem": string(format)}
	if v := firstString(wg, "privateKey", "private_key"); v != "" {
		p.Metadata["privateKey"] = v
	}
	if v := firstString(wg, "publicKey", "public_key"); v != "" {
		p.Metadata["publicKey"] = v
	}
	if v := firstString(wg, "presharedKey", "preshared_key"); v != "" {
		p.Metadata["presharedKey"] = v
	}
	if v := firstString(wg, "address", "ip"); v != "" {
		p.Metadata["address"] = v
	}
	if p.Server == "" {
		return nil, nil, fmt.Errorf("WireGuard profile is missing an endpoint")
	}
	return []*model.Profile{p}, nil, nil
}

func profilesFromSSHObject(obj, ssh map[string]any, format model.ImportFormat) ([]*model.Profile, []string, error) {
	p := baseProfile(firstString(obj, "name", "remark"), model.ProtocolSSH)
	p.Engine = model.EngineSSH
	p.ImportFormat = format
	raw, _ := json.Marshal(obj)
	p.Raw = raw
	p.RawFormat = string(format)
	p.Server = firstString(ssh, "server", "host", "address", "endpoint")
	p.Port = anyPort(firstValue(ssh, "port"), 22)
	p.Username = firstString(ssh, "username", "user")
	p.Metadata = map[string]string{"ecosystem": string(format)}
	if v := firstString(ssh, "password"); v != "" {
		p.Metadata["password"] = v
	}
	if v := firstString(ssh, "privateKey", "private_key", "key"); v != "" {
		p.Metadata["privateKey"] = v
	}
	if p.Server == "" {
		return nil, nil, fmt.Errorf("SSH profile is missing a server")
	}
	return []*model.Profile{p}, nil, nil
}

func proxyProfile(name, server string, port int, proto model.Protocol, username, password string, format model.ImportFormat, obj map[string]any) *model.Profile {
	p := baseProfile(name, proto)
	p.Engine = model.EngineSingBox
	p.ImportFormat = format
	p.Server = server
	p.Port = port
	p.Username = username
	p.Metadata = map[string]string{"ecosystem": string(format)}
	if password != "" {
		p.Metadata["password"] = password
	}
	if v := firstString(obj, "uuid", "id"); v != "" {
		p.UUID = v
	}
	if v := firstString(obj, "method", "cipher"); v != "" {
		p.Method = v
	}
	if tls, ok := obj["tls"].(bool); ok && tls {
		p.TLS.Enabled = true
	}
	if sni := firstString(obj, "sni", "serverName", "servername"); sni != "" {
		p.TLS.ServerName = sni
	}
	if net := firstString(obj, "network", "transport"); net != "" {
		p.Transport.Type = net
	}
	raw, _ := json.Marshal(obj)
	p.Raw = raw
	p.RawFormat = string(format)
	return p
}

func firstString(obj map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := obj[k]; ok {
			if s := stringValue(v); s != "" {
				return s
			}
		}
	}
	return ""
}

func firstValue(obj map[string]any, keys ...string) any {
	for _, k := range keys {
		if v, ok := obj[k]; ok {
			return v
		}
	}
	return nil
}
