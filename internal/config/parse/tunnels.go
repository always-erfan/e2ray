package parse

import (
	"encoding/xml"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/always-erfan/e2ray/internal/model"
)

// parseOpenVPN parses an OpenVPN client profile, including inline blocks and
// sidecar credential files. It preserves the original profile verbatim.
func parseOpenVPN(text, ref string) (*model.Profile, error) {
	p := baseProfile(sourceName(ref), model.ProtocolOpenVPN)
	p.Engine = model.EngineOpenVPN
	p.ImportFormat = model.FormatOpenVPN
	p.RawFormat = "ovpn"
	p.Raw = []byte(text)
	p.Metadata = map[string]string{
		"proto":      "udp",
		"dev":        "tun",
		"cipher":     "",
		"auth":       "",
		"remoteCert": "",
	}
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	var dns []string
	var routes []string
	var lastRemote string
	var authUserPassFile string
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		// Inline blocks: <ca> ... </ca>
		if strings.HasPrefix(line, "<") && strings.HasSuffix(line, ">") && !strings.HasPrefix(line, "</") {
			tag := strings.TrimSuffix(strings.TrimPrefix(line, "<"), ">")
			var body []string
			for i++; i < len(lines); i++ {
				trimmed := strings.TrimSpace(lines[i])
				if strings.EqualFold(trimmed, "</"+tag+">") {
					break
				}
				body = append(body, lines[i])
			}
			content := strings.Join(body, "\n")
			switch strings.ToLower(tag) {
			case "ca":
				p.Metadata["inlineCA"] = content
			case "cert":
				p.Metadata["inlineCert"] = content
			case "key":
				p.Metadata["inlineKey"] = content
				if strings.Contains(content, "ENCRYPTED") {
					p.Metadata["encryptedKey"] = "true"
				}
			case "tls-auth":
				p.Metadata["inlineTLSAuth"] = content
			case "tls-crypt":
				p.Metadata["inlineTLSCrypt"] = content
			case "auth-user-pass":
				parts := strings.SplitN(strings.TrimSpace(content), "\n", 2)
				if len(parts) > 0 {
					p.Username = strings.TrimSpace(parts[0])
				}
				if len(parts) > 1 {
					p.Metadata["password"] = strings.TrimSpace(parts[1])
				}
			default:
				p.Metadata["inline."+strings.ToLower(tag)] = content
			}
			continue
		}
		fields := splitDirective(line)
		if len(fields) == 0 {
			continue
		}
		directive := strings.ToLower(fields[0])
		args := fields[1:]
		switch directive {
		case "remote":
			if lastRemote == "" && len(args) > 0 {
				p.Server = args[0]
				if len(args) > 1 {
					if port, err := strconv.Atoi(args[1]); err == nil {
						p.Port = port
					}
				}
				lastRemote = args[0]
			}
		case "port":
			if len(args) > 0 {
				if port, err := strconv.Atoi(args[0]); err == nil {
					p.Port = port
				}
			}
		case "proto":
			if len(args) > 0 {
				proto := strings.ToLower(args[0])
				if strings.HasPrefix(proto, "tcp") {
					proto = "tcp"
				}
				if strings.HasPrefix(proto, "udp") {
					proto = "udp"
				}
				p.Metadata["proto"] = proto
			}
		case "dev":
			if len(args) > 0 {
				p.Metadata["dev"] = args[0]
			}
		case "cipher":
			if len(args) > 0 {
				p.Metadata["cipher"] = args[0]
			}
		case "data-ciphers":
			if len(args) > 0 {
				p.Metadata["dataCiphers"] = strings.Join(args, ":")
			}
		case "auth":
			if len(args) > 0 {
				p.Metadata["auth"] = args[0]
			}
		case "auth-user-pass":
			p.Metadata["authUserPass"] = "true"
			if len(args) > 0 {
				authUserPassFile = args[0]
			}
		case "askpass":
			p.Metadata["encryptedKey"] = "true"
		case "ca":
			if len(args) > 0 {
				p.Metadata["caPath"] = args[0]
			}
		case "cert":
			if len(args) > 0 {
				p.Metadata["certPath"] = args[0]
			}
		case "key":
			if len(args) > 0 {
				p.Metadata["keyPath"] = args[0]
			}
		case "tls-auth":
			if len(args) > 0 {
				p.Metadata["tlsAuthPath"] = args[0]
				if len(args) > 1 {
					p.Metadata["tlsAuthDirection"] = args[1]
				}
			}
		case "tls-crypt":
			if len(args) > 0 {
				p.Metadata["tlsCryptPath"] = args[0]
			}
		case "remote-cert-tls":
			if len(args) > 0 {
				p.Metadata["remoteCert"] = args[0]
			}
		case "verify-x509-name":
			if len(args) > 0 {
				p.Metadata["verifyX509Name"] = args[0]
			}
		case "dhcp-option":
			if len(args) >= 2 && strings.EqualFold(args[0], "DNS") {
				dns = appendUnique(dns, args[1])
			}
		case "route":
			if len(args) >= 2 {
				routes = append(routes, strings.Join(args, " "))
			}
		case "dev-type":
			if len(args) > 0 {
				p.Metadata["devType"] = args[0]
			}
		case "tun-mtu":
			if len(args) > 0 {
				p.Metadata["mtu"] = args[0]
			}
		case "fragment":
			if len(args) > 0 {
				p.Metadata["fragment"] = args[0]
			}
		case "mssfix":
			if len(args) > 0 {
				p.Metadata["mssfix"] = args[0]
			}
		case "verb":
			if len(args) > 0 {
				p.Metadata["verb"] = args[0]
			}
		case "auth-nocache":
			p.Metadata["authNoCache"] = "true"
		}
	}
	if p.Port == 0 {
		p.Port = 1194
	}
	if p.Server == "" {
		return nil, fmt.Errorf("OpenVPN profile does not contain a remote server")
	}
	if len(dns) > 0 {
		p.DNS.Mode = "custom"
		p.DNS.Servers = dns
	}
	if len(routes) > 0 {
		p.Metadata["routes"] = strings.Join(routes, ";")
	}
	if authUserPassFile != "" {
		if content, ok := readSidecar(ref, authUserPassFile); ok {
			parts := strings.SplitN(strings.ReplaceAll(content, "\r\n", "\n"), "\n", 2)
			if len(parts) > 0 {
				p.Username = strings.TrimSpace(parts[0])
			}
			if len(parts) > 1 {
				p.Metadata["password"] = strings.TrimSpace(parts[1])
			}
		}
	}
	return p, nil
}

func splitDirective(line string) []string {
	var out []string
	var current strings.Builder
	inQuote := false
	for _, r := range line {
		switch {
		case r == '"':
			inQuote = !inQuote
		case (r == ' ' || r == '\t') && !inQuote:
			if current.Len() > 0 {
				out = append(out, current.String())
				current.Reset()
			}
		default:
			current.WriteRune(r)
		}
	}
	if current.Len() > 0 {
		out = append(out, current.String())
	}
	return out
}

// parseWireGuard parses a WireGuard wg-quick style INI file.
func parseWireGuard(text, ref string) (*model.Profile, error) {
	p := baseProfile(sourceName(ref), model.ProtocolWireGuard)
	p.Engine = model.EngineSingBox
	p.ImportFormat = model.FormatWireGuard
	p.RawFormat = "wireguard-ini"
	p.Raw = []byte(text)
	p.Metadata = map[string]string{}
	section := ""
	var addresses, dns []string
	for _, rawLine := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.Trim(line, "[]"))
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		switch section {
		case "interface":
			switch strings.ToLower(key) {
			case "privatekey":
				p.Metadata["privateKey"] = value
			case "address":
				addresses = append(addresses, splitCSV(value)...)
			case "dns":
				dns = append(dns, splitCSV(value)...)
			case "mtu":
				p.Metadata["mtu"] = value
			case "listenport":
				p.Metadata["listenPort"] = value
			case "table":
				p.Metadata["table"] = value
			case "fwmark":
				p.Metadata["fwmark"] = value
			}
		case "peer":
			switch strings.ToLower(key) {
			case "publickey":
				p.Metadata["publicKey"] = value
			case "presharedkey":
				p.Metadata["presharedKey"] = value
			case "endpoint":
				host, port := splitEndpoint(value)
				p.Server = host
				p.Port = port
			case "allowedips":
				p.Metadata["allowedIPs"] = value
			case "persistentkeepalive":
				p.Metadata["persistentKeepalive"] = value
			}
		}
	}
	if len(addresses) > 0 {
		p.Metadata["address"] = strings.Join(addresses, ",")
	}
	if len(dns) > 0 {
		p.DNS.Mode = "custom"
		p.DNS.Servers = dns
	}
	if p.Server == "" {
		return nil, fmt.Errorf("WireGuard profile does not contain a peer endpoint")
	}
	if p.Port == 0 {
		p.Port = 51820
	}
	if p.Metadata["publicKey"] == "" {
		return nil, fmt.Errorf("WireGuard profile does not contain a peer public key")
	}
	return p, nil
}

func splitEndpoint(endpoint string) (string, int) {
	endpoint = strings.TrimSpace(endpoint)
	// IPv6 endpoint: [::1]:51820
	if strings.HasPrefix(endpoint, "[") {
		if i := strings.LastIndex(endpoint, "]:"); i >= 0 {
			port, _ := strconv.Atoi(endpoint[i+2:])
			return strings.Trim(endpoint[:i+1], "[]"), port
		}
		return strings.Trim(endpoint, "[]"), 0
	}
	if i := strings.LastIndex(endpoint, ":"); i >= 0 {
		port, _ := strconv.Atoi(endpoint[i+1:])
		return endpoint[:i], port
	}
	return endpoint, 0
}

// parseOpenConnect parses AnyConnect/GlobalProtect/Pulse XML profiles and
// simple key=value connection files.
func parseOpenConnect(text, ref string) (*model.Profile, error) {
	p := baseProfile(sourceName(ref), model.ProtocolOpenConnect)
	p.Engine = model.EngineOpenConnect
	p.ImportFormat = model.FormatOpenConnect
	p.RawFormat = "openconnect"
	p.Raw = []byte(text)
	p.Metadata = map[string]string{"protocol": "anyconnect"}
	p.Port = 443
	trimmed := strings.TrimSpace(text)
	if strings.HasPrefix(strings.ToLower(trimmed), "openconnect://") {
		return parseTunnelURI(trimmed)
	}
	if strings.HasPrefix(trimmed, "<") {
		values := collectXMLText(trimmed)
		for k, v := range values {
			switch strings.ToLower(k) {
			case "server", "host", "gateway", "serveraddress":
				p.Server = v
			case "user", "username":
				p.Username = v
			case "protocol", "preferredprotocol":
				p.Metadata["protocol"] = strings.ToLower(v)
			case "authgroup", "group", "usergroup":
				p.Metadata["authGroup"] = v
			case "clientcertificate", "certificate":
				p.Metadata["clientCertificatePath"] = v
				p.Metadata["certificateAuth"] = "true"
			case "clientkey", "key":
				p.Metadata["clientKeyPath"] = v
			case "ca", "cacertificate":
				p.Metadata["caPath"] = v
			case "servercertificate":
				p.Metadata["serverCertificate"] = v
			}
		}
	} else {
		for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			key, value, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			key = strings.TrimSpace(strings.ToLower(key))
			value = strings.TrimSpace(value)
			switch key {
			case "server", "host", "gateway":
				p.Server = value
			case "port":
				if port, err := strconv.Atoi(value); err == nil {
					p.Port = port
				}
			case "user", "username":
				p.Username = value
			case "password":
				p.Metadata["password"] = value
			case "protocol":
				p.Metadata["protocol"] = value
			case "group", "authgroup":
				p.Metadata["authGroup"] = value
			case "certificate", "clientcertificate":
				p.Metadata["clientCertificatePath"] = value
				p.Metadata["certificateAuth"] = "true"
			case "key", "clientkey":
				p.Metadata["clientKeyPath"] = value
			case "ca":
				p.Metadata["caPath"] = value
			case "servercert":
				p.Metadata["serverCertificate"] = value
			case "otp":
				p.Metadata["otpSecret"] = value
			}
		}
	}
	if p.Server == "" {
		return nil, fmt.Errorf("OpenConnect profile does not contain a server")
	}
	return p, nil
}

func collectXMLText(text string) map[string]string {
	out := map[string]string{}
	dec := xml.NewDecoder(strings.NewReader(text))
	var stack []string
	for {
		tok, err := dec.Token()
		if err != nil {
			if err == io.EOF {
				break
			}
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			stack = append(stack, strings.ToLower(t.Name.Local))
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		case xml.CharData:
			value := strings.TrimSpace(string(t))
			if value == "" || len(stack) == 0 {
				continue
			}
			key := stack[len(stack)-1]
			if _, exists := out[key]; !exists {
				out[key] = value
			}
		}
	}
	return out
}
