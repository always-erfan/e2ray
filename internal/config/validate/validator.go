// Package validate performs structural validation of normalized profiles before
// any engine is started. It deliberately does not perform network I/O.
package validate

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/always-erfan/e2ray/internal/model"
)

// Result contains validation errors and non-fatal warnings.
type Result struct {
	Valid    bool     `json:"valid"`
	Errors   []string `json:"errors,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

// Profile validates a normalized profile.
func Profile(p *model.Profile) Result {
	var errs, warnings []string
	if p == nil {
		return Result{Errors: []string{"profile is nil"}}
	}
	if p.Name == "" {
		warnings = append(warnings, "profile has no name")
	}
	if p.Protocol == model.ProtocolUnknown || p.Engine == "" {
		errs = append(errs, "this profile uses a tunnel type that is not implemented by a bundled engine")
		return Result{Errors: errs, Warnings: warnings}
	}
	if p.Server != "" {
		if net.ParseIP(p.Server) == nil {
			if strings.ContainsAny(p.Server, " /\\") || !strings.Contains(p.Server, ".") && !strings.Contains(p.Server, ":") {
				errs = append(errs, fmt.Sprintf("invalid server address %q", p.Server))
			}
		}
	}
	if p.Port < 1 || p.Port > 65535 {
		errs = append(errs, fmt.Sprintf("invalid port %d", p.Port))
	}
	switch p.Protocol {
	case model.ProtocolVLESS, model.ProtocolVMess:
		if p.UUID == "" {
			errs = append(errs, "UUID is required")
		}
	case model.ProtocolShadowsocks:
		if p.Method == "" {
			errs = append(errs, "Shadowsocks method is required")
		}
		if !supportedSSCipher(p.Method) {
			warnings = append(warnings, fmt.Sprintf("Shadowsocks method %q may not be supported by the bundled sing-box build", p.Method))
		}
	case model.ProtocolWireGuard:
		if p.Server == "" {
			errs = append(errs, "WireGuard endpoint is required")
		}
		if p.Metadata == nil || p.Metadata["publicKey"] == "" {
			errs = append(errs, "WireGuard peer public key is required")
		}
	case model.ProtocolOpenVPN, model.ProtocolOpenConnect:
		if p.Server == "" {
			errs = append(errs, "server address is required")
		}
	case model.ProtocolSSH:
		if p.Server == "" {
			errs = append(errs, "SSH server is required")
		}
	}
	if p.Engine == model.EngineXray && p.Raw == nil {
		errs = append(errs, "Xray engine requires a preserved raw configuration")
	}
	return Result{Valid: len(errs) == 0, Errors: errs, Warnings: warnings}
}

// SupportedEngine reports whether an engine kind is implemented in this build.
func SupportedEngine(e model.EngineKind) bool {
	switch e {
	case model.EngineSingBox, model.EngineXray, model.EngineOpenVPN, model.EngineOpenConnect, model.EngineSSH:
		return true
	default:
		return false
	}
}

// ParsePort is a helper for adapters that receive ports as strings.
func ParsePort(s string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	return n, nil
}

func supportedSSCipher(method string) bool {
	switch strings.ToLower(method) {
	case "aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
		"xchacha20-ietf-poly1305", "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
		"2022-blake3-chacha20-poly1305", "none", "plain", "aes-128-ctr", "aes-192-ctr",
		"aes-256-ctr", "aes-128-cfb", "aes-192-cfb", "aes-256-cfb", "rc4-md5",
		"chacha20-ietf", "xchacha20":
		return true
	default:
		return false
	}
}
