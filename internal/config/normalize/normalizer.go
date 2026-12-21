// Package normalize converts parser output into the canonical profile model,
// separates secrets from metadata and selects an engine.
package normalize

import (
	"fmt"
	"strings"

	"github.com/always-erfan/e2ray/internal/model"
)

var secretMetaKeys = map[string]bool{
	"password": true, "privatekey": true, "presharedkey": true, "passphrase": true,
	"otpsecret": true, "clientkey": true, "clientcert": true, "cacert": true,
	"inlinekey": true, "inlinecert": true, "inlineca": true, "inlinetlsauth": true,
	"inlinetlscrypt": true, "tlskey": true, "keypassword": true, "token": true,
	"auth": true, "secret": true,
}

// Normalize separates secrets, fills defaults and validates the core fields.
func Normalize(p *model.Profile) (*model.Profile, model.Secrets, error) {
	if p == nil {
		return nil, model.Secrets{}, fmt.Errorf("nil profile")
	}
	out := p.Clone()
	secrets := model.Secrets{Extra: map[string]string{}}
	if out.Metadata != nil {
		for k, v := range out.Metadata {
			lk := strings.ToLower(k)
			switch lk {
			case "password":
				secrets.Password = v
			case "privatekey":
				secrets.PrivateKey = v
			case "presharedkey":
				secrets.Extra["presharedKey"] = v
			case "passphrase", "keypassword":
				secrets.Passphrase = v
			case "otpsecret":
				secrets.OTPSecret = v
			case "clientkey":
				secrets.ClientKey = v
			case "clientcert":
				secrets.ClientCert = v
			case "cacert":
				secrets.CACert = v
			case "tlskey":
				secrets.TLSKey = v
			case "inlinekey":
				secrets.Extra["inlineKey"] = v
			case "inlinecert":
				secrets.Extra["inlineCert"] = v
			case "inlineca":
				secrets.Extra["inlineCA"] = v
			case "inlinetlsauth":
				secrets.Extra["inlineTLSAuth"] = v
			case "inlinetlscrypt":
				secrets.Extra["inlineTLSCrypt"] = v
			default:
				if secretMetaKeys[lk] {
					secrets.Extra[k] = v
				}
			}
			if secretMetaKeys[lk] {
				delete(out.Metadata, k)
			}
		}
	}
	if len(secrets.Extra) == 0 {
		secrets.Extra = nil
	}
	out.Server = strings.TrimSpace(out.Server)
	out.Name = strings.TrimSpace(out.Name)
	if out.Name == "" {
		if out.Server != "" {
			out.Name = out.Server
		} else {
			out.Name = string(out.Protocol) + " profile"
		}
	}
	if out.Port < 0 || out.Port > 65535 {
		return nil, secrets, fmt.Errorf("invalid port %d", out.Port)
	}
	if out.Engine == "" {
		out.Engine = SelectEngine(out)
	}
	if out.Routing.Mode == "" {
		out.Routing.Mode = "rule"
		out.Routing.BypassLAN = true
	}
	if out.DNS.Mode == "" {
		out.DNS.Mode = "tunnel"
		out.DNS.Strategy = "prefer_ipv4"
	}
	if out.Transport.Type == "" {
		out.Transport.Type = "tcp"
	}
	out.CredentialKeys = CredentialKeys(out, secrets)
	out.HasCredentials = len(secrets.Username) > 0 || !secrets.Empty()
	return out, secrets, nil
}

// SelectEngine chooses the primary engine for a profile.
func SelectEngine(p *model.Profile) model.EngineKind {
	switch p.Protocol {
	case model.ProtocolOpenVPN:
		return model.EngineOpenVPN
	case model.ProtocolOpenConnect:
		return model.EngineOpenConnect
	case model.ProtocolSSH:
		return model.EngineSSH
	}
	switch strings.ToLower(p.Transport.Type) {
	case "xhttp", "splithttp", "kcp", "mkcp":
		return model.EngineXray
	}
	return model.EngineSingBox
}

// CredentialKeys returns the keys that are present or required.
func CredentialKeys(p *model.Profile, s model.Secrets) []string {
	var keys []string
	switch p.Protocol {
	case model.ProtocolVLESS, model.ProtocolVMess:
		if p.UUID != "" {
			keys = append(keys, "uuid")
		}
	case model.ProtocolTrojan, model.ProtocolShadowsocks, model.ProtocolHysteria2, model.ProtocolTUIC:
		if s.Password != "" {
			keys = append(keys, "password")
		}
	case model.ProtocolSocks, model.ProtocolHTTP:
		if s.Username != "" || p.Username != "" {
			keys = append(keys, "username")
		}
		if s.Password != "" {
			keys = append(keys, "password")
		}
	case model.ProtocolWireGuard:
		if s.PrivateKey != "" {
			keys = append(keys, "privateKey")
		}
		if s.Extra["presharedKey"] != "" {
			keys = append(keys, "presharedKey")
		}
	case model.ProtocolOpenVPN:
		if s.Username != "" {
			keys = append(keys, "username")
		}
		if s.Password != "" {
			keys = append(keys, "password")
		}
		if s.Passphrase != "" {
			keys = append(keys, "passphrase")
		}
	case model.ProtocolOpenConnect:
		if s.Username != "" || p.Username != "" {
			keys = append(keys, "username")
		}
		if s.Password != "" {
			keys = append(keys, "password")
		}
		if s.OTPSecret != "" {
			keys = append(keys, "otp")
		}
		if s.ClientCert != "" {
			keys = append(keys, "clientCertificate")
		}
		if s.ClientKey != "" {
			keys = append(keys, "clientKey")
		}
	case model.ProtocolSSH:
		if s.Username != "" || p.Username != "" {
			keys = append(keys, "username")
		}
		if s.Password != "" {
			keys = append(keys, "password")
		}
		if s.PrivateKey != "" {
			keys = append(keys, "privateKey")
		}
	}
	return unique(keys)
}

// Requirements returns the dynamic authentication fields a profile needs.
func Requirements(p *model.Profile, have model.Secrets) []model.CredentialField {
	var fields []model.CredentialField
	need := func(key, label, kind string, secret bool) {
		fields = append(fields, model.CredentialField{Key: key, Label: label, Kind: kind, Required: true, Secret: secret})
	}
	switch p.Protocol {
	case model.ProtocolVLESS, model.ProtocolVMess:
		if p.UUID == "" && have.Username == "" {
			need("uuid", "UUID", "text", true)
		}
	case model.ProtocolTrojan, model.ProtocolShadowsocks, model.ProtocolHysteria2:
		if have.Password == "" {
			need("password", "Password", "password", true)
		}
	case model.ProtocolTUIC:
		if p.UUID == "" {
			need("uuid", "UUID", "text", true)
		}
		if have.Password == "" {
			need("password", "Password", "password", true)
		}
	case model.ProtocolSocks, model.ProtocolHTTP:
		if have.Password == "" && p.Username == "" {
			need("username", "Username", "text", false)
			need("password", "Password", "password", true)
		}
	case model.ProtocolWireGuard:
		if have.PrivateKey == "" {
			need("privateKey", "Private key", "private-key", true)
		}
	case model.ProtocolOpenVPN:
		if have.Username == "" && boolMeta(p, "authUserPass") {
			need("username", "Username", "text", false)
			need("password", "Password", "password", true)
		}
		if have.Passphrase == "" && boolMeta(p, "encryptedKey") {
			need("passphrase", "Private key passphrase", "password", true)
		}
	case model.ProtocolOpenConnect:
		if have.Username == "" && p.Username == "" {
			need("username", "Username", "text", false)
		}
		if have.Password == "" {
			need("password", "Password", "password", true)
		}
		if boolMeta(p, "certificateAuth") && have.ClientCert == "" {
			fields = append(fields, model.CredentialField{Key: "clientCertificate", Label: "Client certificate (PEM)", Kind: "certificate", Required: true, Secret: true})
		}
	case model.ProtocolSSH:
		if have.Username == "" && p.Username == "" {
			need("username", "Username", "text", false)
		}
		if have.Password == "" && have.PrivateKey == "" {
			fields = append(fields, model.CredentialField{Key: "authMethod", Label: "Authentication", Kind: "select", Required: true, Options: []string{"password", "private-key"}})
			fields = append(fields, model.CredentialField{Key: "password", Label: "Password", Kind: "password", Secret: true, Required: false})
			fields = append(fields, model.CredentialField{Key: "privateKey", Label: "Private key (PEM/OpenSSH)", Kind: "private-key", Secret: true, Required: false})
		}
	}
	return fields
}

func boolMeta(p *model.Profile, key string) bool {
	if p.Metadata == nil {
		return false
	}
	return p.Metadata[key] == "true" || p.Metadata[key] == "1"
}

func unique(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, v := range in {
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}
