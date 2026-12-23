// Package detect inspects configuration payloads without trusting file names.
// Detection uses content signatures, URI schemes, JSON structure and YAML
// keys. It never executes or connects to imported content.
package detect

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/always-erfan/e2ray/internal/model"
)

var schemeRe = regexp.MustCompile(`(?im)^\s*([a-z][a-z0-9+.-]*)://`)
var knownSchemes = map[string]bool{
	"vless": true, "vmess": true, "trojan": true, "ss": true, "socks": true, "socks5": true,
	"http": true, "https": true, "wireguard": true, "wg": true, "hysteria2": true, "hy2": true,
	"tuic": true, "ssh": true, "openvpn": true, "openconnect": true, "happ": true,
}

// Detect determines the format of a payload.
func Detect(data []byte) model.Detection {
	raw := bytes.TrimSpace(bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF}))
	if len(raw) == 0 {
		return model.Detection{Format: model.FormatUnknown, Reason: "empty payload"}
	}
	text := string(raw)

	// Binary or obviously non-configuration payloads.
	if bytes.IndexByte(raw, 0) >= 0 {
		return model.Detection{Format: model.FormatUnknown, Reason: "payload contains binary data"}
	}

	// Happ links are handled before generic schemes.
	if strings.HasPrefix(strings.ToLower(text), "happ://") {
		lower := strings.ToLower(text)
		if strings.HasPrefix(lower, "happ://add/") {
			return model.Detection{Format: model.FormatHappAdd, Confidence: 0.99, Reason: "Happ add link", Ecosystem: "happ"}
		}
		if strings.Contains(lower, "happ://crypt") {
			return model.Detection{Format: model.FormatHappEncrypted, Confidence: 0.99, Reason: "encrypted Happ link (requires a key)", Ecosystem: "happ"}
		}
		return model.Detection{Format: model.FormatHappAdd, Confidence: 0.6, Reason: "Happ scheme", Ecosystem: "happ"}
	}

	// JSON payloads.
	if raw[0] == '{' || raw[0] == '[' {
		if d, ok := detectJSON(raw); ok {
			return d
		}
	}

	// YAML / Clash.
	if d, ok := detectYAML(raw); ok {
		return d
	}

	// OpenVPN and OpenConnect profiles.
	if looksLikeOpenVPN(text) {
		return model.Detection{Format: model.FormatOpenVPN, Confidence: 0.97, Reason: "OpenVPN directives", Ecosystem: "openvpn"}
	}
	if looksLikeOpenConnect(text) {
		return model.Detection{Format: model.FormatOpenConnect, Confidence: 0.9, Reason: "OpenConnect profile", Ecosystem: "openconnect"}
	}
	if looksLikeWireGuard(text) {
		return model.Detection{Format: model.FormatWireGuard, Confidence: 0.95, Reason: "WireGuard INI profile", Ecosystem: "wireguard"}
	}

	// A list of share links (possibly base64-encoded).
	if decoded, ok := decodeBase64Subscription(text); ok {
		if n := countSchemes(string(decoded)); n > 0 {
			multi := n > 1
			return model.Detection{Format: model.FormatSubscription, Confidence: 0.95, Multi: multi, Count: n, Reason: "base64-encoded share link list"}
		}
	}
	if n := countSchemes(text); n > 0 {
		multi := n > 1
		return model.Detection{Format: model.FormatShareLink, Confidence: 0.98, Multi: multi, Count: n, Reason: "share link"}
	}

	// A bare host or URL may be an OpenConnect server or HTTP proxy.
	if u, err := url.Parse(strings.TrimSpace(text)); err == nil && u.Host != "" {
		if strings.HasPrefix(u.Scheme, "http") {
			return model.Detection{Format: model.FormatShareLink, Confidence: 0.5, Reason: "HTTP proxy URL"}
		}
	}

	return model.Detection{Format: model.FormatUnknown, Reason: "no recognized configuration signature"}
}

func detectJSON(raw []byte) (model.Detection, bool) {
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err == nil {
		// Sing-box and Xray both use "outbounds" but different field names.
		if outbounds, ok := obj["outbounds"].([]any); ok {
			if isSingBoxConfig(obj, outbounds) {
				reason := "sing-box JSON"
				if _, hasInbounds := obj["inbounds"]; hasInbounds {
					reason = "sing-box JSON with inbounds/outbounds"
				}
				return model.Detection{Format: model.FormatSingBoxJSON, Confidence: 0.98, Reason: reason, Ecosystem: "sing-box"}, true
			}
			return model.Detection{Format: model.FormatXrayJSON, Confidence: 0.95, Reason: "V2Ray/Xray JSON", Ecosystem: "xray"}, true
		}
		if _, ok := obj["proxies"]; ok {
			return model.Detection{Format: model.FormatClashYAML, Confidence: 0.85, Reason: "Clash JSON", Ecosystem: "clash"}, true
		}
		// NetMod / NPV structured profiles.
		if v, ok := obj["type"].(string); ok {
			lt := strings.ToLower(v)
			if strings.Contains(lt, "netmod") || obj["netmod"] != nil {
				return model.Detection{Format: model.FormatNetMod, Confidence: 0.8, Reason: "NetMod profile", Ecosystem: "netmod"}, true
			}
			if strings.Contains(lt, "npv") || obj["npv"] != nil {
				return model.Detection{Format: model.FormatNPV, Confidence: 0.8, Reason: "NPV profile", Ecosystem: "npv"}, true
			}
		}
		if _, ok := obj["npv"]; ok {
			return model.Detection{Format: model.FormatNPV, Confidence: 0.85, Reason: "NPV profile", Ecosystem: "npv"}, true
		}
		if _, ok := obj["netmod"]; ok {
			return model.Detection{Format: model.FormatNetMod, Confidence: 0.85, Reason: "NetMod profile", Ecosystem: "netmod"}, true
		}
		// VMess share links decoded to a JSON object.
		if _, ok := obj["add"]; ok {
			if _, hasID := obj["id"]; hasID {
				return model.Detection{Format: model.FormatShareLink, Confidence: 0.95, Reason: "VMess JSON object"}, true
			}
		}
		// Subscription JSON array of proxy objects.
		if _, ok := obj["servers"]; ok {
			return model.Detection{Format: model.FormatNetMod, Confidence: 0.6, Reason: "structured tunnel profile"}, true
		}
	}
	var arr []map[string]any
	if err := json.Unmarshal(raw, &arr); err == nil && len(arr) > 0 {
		if _, ok := arr[0]["add"]; ok {
			return model.Detection{Format: model.FormatSubscription, Confidence: 0.9, Multi: true, Count: len(arr), Reason: "JSON VMess list"}, true
		}
		if _, ok := arr[0]["type"]; ok {
			return model.Detection{Format: model.FormatSubscription, Confidence: 0.8, Multi: true, Count: len(arr), Reason: "JSON profile list"}, true
		}
	}
	return model.Detection{}, false
}

func isSingBoxConfig(obj map[string]any, outbounds []any) bool {
	if inbounds, ok := obj["inbounds"].([]any); ok {
		for _, in := range inbounds {
			if m, ok := in.(map[string]any); ok {
				if _, hasType := m["type"]; hasType {
					return true
				}
				if _, hasProtocol := m["protocol"]; hasProtocol {
					return false
				}
			}
		}
	}
	for _, out := range outbounds {
		if m, ok := out.(map[string]any); ok {
			if _, hasType := m["type"]; hasType {
				return true
			}
			if _, hasProtocol := m["protocol"]; hasProtocol {
				return false
			}
		}
	}
	// Xray configs almost always carry "log", "routing" and "protocol" names.
	if _, ok := obj["dns"].(map[string]any); ok {
		return true
	}
	return false
}

func detectYAML(raw []byte) (model.Detection, bool) {
	var obj map[string]any
	if err := yaml.Unmarshal(raw, &obj); err != nil || len(obj) == 0 {
		return model.Detection{}, false
	}
	if _, ok := obj["proxies"]; ok {
		count := 0
		if arr, ok := obj["proxies"].([]any); ok {
			count = len(arr)
		}
		return model.Detection{Format: model.FormatClashYAML, Confidence: 0.97, Multi: count > 1, Count: count, Reason: "Clash/Meta YAML", Ecosystem: "clash"}, true
	}
	if _, ok := obj["outbounds"]; ok {
		return model.Detection{Format: model.FormatSingBoxJSON, Confidence: 0.9, Reason: "sing-box YAML"}, true
	}
	// Hiddify profile documents are usually Clash or sing-box; a proxy list
	// with mixed-port is a strong Clash indicator.
	if _, ok := obj["mixed-port"]; ok {
		return model.Detection{Format: model.FormatClashYAML, Confidence: 0.9, Reason: "Clash YAML", Ecosystem: "clash"}, true
	}
	if _, ok := obj["proxy-providers"]; ok {
		return model.Detection{Format: model.FormatClashYAML, Confidence: 0.85, Reason: "Clash providers", Ecosystem: "clash"}, true
	}
	return model.Detection{}, false
}

func looksLikeOpenVPN(text string) bool {
	lower := strings.ToLower(text)
	score := 0
	for _, token := range []string{"client", "remote ", "dev tun", "remote-cert-tls", "<ca>", "<cert>", "<key>", "auth-user-pass", "proto udp", "proto tcp"} {
		if strings.Contains(lower, token) {
			score++
		}
	}
	return score >= 2
}

func looksLikeOpenConnect(text string) bool {
	lower := strings.ToLower(text)
	if strings.Contains(lower, "<anyconnect") || strings.Contains(lower, "<openconnect") ||
		strings.Contains(lower, "<config>") && strings.Contains(lower, "<server>") {
		return true
	}
	if strings.HasPrefix(lower, "openconnect://") {
		return true
	}
	// Legacy OpenConnect/NetworkManager key=value profiles.
	hasServer := false
	hasHint := false
	for _, raw := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "[") || strings.Contains(line, "://") {
			continue
		}
		key, _, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "server", "host", "gateway", "serveraddress":
			hasServer = true
		case "protocol", "username", "user", "authgroup", "group", "usergroup", "certificate", "clientcertificate", "servercert":
			hasHint = true
		}
	}
	return hasServer && hasHint
}

func looksLikeWireGuard(text string) bool {
	lower := strings.ToLower(text)
	return strings.Contains(lower, "[interface]") && strings.Contains(lower, "[peer]")
}

func countSchemes(text string) int {
	n := 0
	for _, m := range schemeRe.FindAllStringSubmatch(text, -1) {
		if knownSchemes[strings.ToLower(m[1])] {
			n++
		}
	}
	return n
}

func decodeBase64Subscription(text string) ([]byte, bool) {
	compact := strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, text)
	if len(compact) < 16 {
		return nil, false
	}
	// Only attempt if the payload looks like base64.
	for _, r := range compact {
		if !(r >= 'A' && r <= 'Z') && !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') &&
			r != '+' && r != '/' && r != '=' && r != '-' && r != '_' {
			return nil, false
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if decoded, err := enc.DecodeString(compact); err == nil && len(decoded) > 8 {
			return decoded, true
		}
	}
	return nil, false
}

// DecodeBase64 attempts to decode a base64 blob using common alphabets.
func DecodeBase64(text string) ([]byte, bool) {
	return decodeBase64Subscription(text)
}
