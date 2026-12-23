// Package model contains the transport-neutral data model shared by the
// configuration pipeline, storage layer, engines and frontend services.
package model

import (
	"encoding/json"
	"strings"
	"time"
)

// Protocol identifies the VPN or proxy protocol carried by a profile.
type Protocol string

const (
	ProtocolVLESS       Protocol = "vless"
	ProtocolVMess       Protocol = "vmess"
	ProtocolTrojan      Protocol = "trojan"
	ProtocolShadowsocks Protocol = "shadowsocks"
	ProtocolSocks       Protocol = "socks"
	ProtocolHTTP        Protocol = "http"
	ProtocolWireGuard   Protocol = "wireguard"
	ProtocolHysteria2   Protocol = "hysteria2"
	ProtocolTUIC        Protocol = "tuic"
	ProtocolOpenVPN     Protocol = "openvpn"
	ProtocolOpenConnect Protocol = "openconnect"
	ProtocolSSH         Protocol = "ssh"
	ProtocolUnknown     Protocol = "unknown"
)

// EngineKind identifies a connection engine implementation.
type EngineKind string

const (
	EngineSingBox     EngineKind = "sing-box"
	EngineXray        EngineKind = "xray"
	EngineOpenVPN     EngineKind = "openvpn"
	EngineOpenConnect EngineKind = "openconnect"
	EngineSSH         EngineKind = "ssh"
)

// ImportFormat is the detected wire format of an imported configuration.
type ImportFormat string

const (
	FormatShareLink     ImportFormat = "share-link"
	FormatSubscription  ImportFormat = "subscription"
	FormatSingBoxJSON   ImportFormat = "sing-box-json"
	FormatXrayJSON      ImportFormat = "xray-json"
	FormatClashYAML     ImportFormat = "clash-yaml"
	FormatOpenVPN       ImportFormat = "openvpn"
	FormatOpenConnect   ImportFormat = "openconnect"
	FormatWireGuard     ImportFormat = "wireguard"
	FormatHappAdd       ImportFormat = "happ-add"
	FormatHappEncrypted ImportFormat = "happ-encrypted"
	FormatHiddify       ImportFormat = "hiddify"
	FormatNPV           ImportFormat = "npv"
	FormatNetMod        ImportFormat = "netmod"
	FormatUnknown       ImportFormat = "unknown"
)

// ProfileSource records how a profile entered the application.
type ProfileSource string

const (
	SourceManual       ProfileSource = "manual"
	SourceFile         ProfileSource = "file"
	SourceClipboard    ProfileSource = "clipboard"
	SourceURL          ProfileSource = "url"
	SourceQRCode       ProfileSource = "qr-code"
	SourceSubscription ProfileSource = "subscription"
)

// TLSConfig captures TLS and REALITY settings for engines that support them.
type TLSConfig struct {
	Enabled            bool     `json:"enabled"`
	ServerName         string   `json:"serverName,omitempty"`
	Insecure           bool     `json:"insecure,omitempty"`
	ALPN               []string `json:"alpn,omitempty"`
	Fingerprint        string   `json:"fingerprint,omitempty"`
	RealityPublicKey   string   `json:"realityPublicKey,omitempty"`
	RealityShortID     string   `json:"realityShortId,omitempty"`
	RealitySpiderX     string   `json:"realitySpiderX,omitempty"`
	CertificatePath    string   `json:"certificatePath,omitempty"`
	ClientCertificate  string   `json:"clientCertificatePath,omitempty"`
	ClientKeyPath      string   `json:"clientKeyPath,omitempty"`
	DisableSNI         bool     `json:"disableSni,omitempty"`
	UTLSFingerprint    string   `json:"utlsFingerprint,omitempty"`
	ECH                bool     `json:"ech,omitempty"`
	AllowInsecurePlain bool     `json:"allowInsecurePlain,omitempty"`
}

// TransportConfig captures the stream transport used by proxy protocols.
type TransportConfig struct {
	Type        string            `json:"type,omitempty"` // tcp, ws, grpc, http, httpupgrade, quic, kcp
	Host        string            `json:"host,omitempty"`
	Path        string            `json:"path,omitempty"`
	ServiceName string            `json:"serviceName,omitempty"`
	HeaderType  string            `json:"headerType,omitempty"`
	Method      string            `json:"method,omitempty"`
	EarlyData   int               `json:"earlyData,omitempty"`
	MaxEarly    int               `json:"maxEarlyData,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
}

// DNSConfig is the DNS policy requested by a profile.
type DNSConfig struct {
	Mode       string   `json:"mode,omitempty"` // system, tunnel, custom
	Servers    []string `json:"servers,omitempty"`
	Strategy   string   `json:"strategy,omitempty"`
	FakeIP     bool     `json:"fakeIp,omitempty"`
	DirectDNS  []string `json:"directDns,omitempty"`
	RemoteDNS  []string `json:"remoteDns,omitempty"`
	FinalQuery string   `json:"finalQuery,omitempty"`
}

// RoutingConfig is a portable subset of routing rules understood by the
// normalizer. Engine-specific rules remain in RawConfiguration.
type RoutingConfig struct {
	Mode        string      `json:"mode,omitempty"` // global, rule, direct
	BypassLAN   bool        `json:"bypassLan"`
	BypassChina bool        `json:"bypassChina"`
	Rules       []RouteRule `json:"rules,omitempty"`
	Final       string      `json:"final,omitempty"`
}

// RouteRule is a single routing decision.
type RouteRule struct {
	Action    string   `json:"action"` // proxy, direct, block
	Domains   []string `json:"domains,omitempty"`
	CIDRs     []string `json:"cidrs,omitempty"`
	Ports     []string `json:"ports,omitempty"`
	Protocols []string `json:"protocols,omitempty"`
}

// Secrets contains sensitive material. It is never serialised into profile
// JSON returned to the frontend and is stored in the OS credential vault.
type Secrets struct {
	Username   string            `json:"username,omitempty"`
	Password   string            `json:"password,omitempty"`
	PrivateKey string            `json:"privateKey,omitempty"`
	Passphrase string            `json:"passphrase,omitempty"`
	OTPSecret  string            `json:"otpSecret,omitempty"`
	ClientCert string            `json:"clientCert,omitempty"`
	ClientKey  string            `json:"clientKey,omitempty"`
	CACert     string            `json:"caCert,omitempty"`
	TLSKey     string            `json:"tlsKey,omitempty"`
	Extra      map[string]string `json:"extra,omitempty"`
}

// Empty reports whether the secret set contains no values.
func (s Secrets) Empty() bool {
	return s.Username == "" && s.Password == "" && s.PrivateKey == "" &&
		s.Passphrase == "" && s.OTPSecret == "" && s.ClientCert == "" &&
		s.ClientKey == "" && s.CACert == "" && s.TLSKey == "" && len(s.Extra) == 0
}

// Clone returns a deep copy.
func (s Secrets) Clone() Secrets {
	out := s
	if s.Extra != nil {
		out.Extra = make(map[string]string, len(s.Extra))
		for k, v := range s.Extra {
			out.Extra[k] = v
		}
	}
	return out
}

// CredentialField describes one secret a profile needs before connecting.
type CredentialField struct {
	Key         string   `json:"key"`
	Label       string   `json:"label"`
	Kind        string   `json:"kind"` // text, password, otp, private-key, certificate, select
	Required    bool     `json:"required"`
	Secret      bool     `json:"secret"`
	Placeholder string   `json:"placeholder,omitempty"`
	Help        string   `json:"help,omitempty"`
	Options     []string `json:"options,omitempty"`
}

// Profile is the normalized representation of an imported configuration.
type Profile struct {
	ID             string            `json:"id"`
	Name           string            `json:"name"`
	Description    string            `json:"description,omitempty"`
	Source         ProfileSource     `json:"source"`
	SourceRef      string            `json:"sourceRef,omitempty"`
	ImportFormat   ImportFormat      `json:"importFormat"`
	Protocol       Protocol          `json:"protocol"`
	Engine         EngineKind        `json:"engine"`
	Server         string            `json:"server"`
	Port           int               `json:"port"`
	Username       string            `json:"username,omitempty"`
	Method         string            `json:"method,omitempty"`
	UUID           string            `json:"uuid,omitempty"`
	Transport      TransportConfig   `json:"transport"`
	Security       string            `json:"security,omitempty"`
	TLS            TLSConfig         `json:"tls"`
	DNS            DNSConfig         `json:"dns"`
	Routing        RoutingConfig     `json:"routing"`
	LocalPort      int               `json:"localPort,omitempty"`
	Favorite       bool              `json:"favorite"`
	Group          string            `json:"group,omitempty"`
	Tags           []string          `json:"tags,omitempty"`
	SubscriptionID string            `json:"subscriptionId,omitempty"`
	Metadata       map[string]string `json:"metadata,omitempty"`
	HasCredentials bool              `json:"hasCredentials"`
	CredentialKeys []string          `json:"credentialKeys,omitempty"`
	RawFormat      string            `json:"rawFormat,omitempty"`
	Raw            []byte            `json:"-"`
	CreatedAt      time.Time         `json:"createdAt"`
	UpdatedAt      time.Time         `json:"updatedAt"`
}

// DisplayServer returns a host:port string suitable for the UI.
func (p *Profile) DisplayServer() string {
	if p.Port > 0 {
		return p.Server + ":" + itoa(p.Port)
	}
	return p.Server
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	var b [12]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}

// Clone returns a deep copy of the profile.
func (p *Profile) Clone() *Profile {
	out := *p
	out.Raw = append([]byte(nil), p.Raw...)
	out.TLS.ALPN = append([]string(nil), p.TLS.ALPN...)
	out.DNS.Servers = append([]string(nil), p.DNS.Servers...)
	out.DNS.DirectDNS = append([]string(nil), p.DNS.DirectDNS...)
	out.DNS.RemoteDNS = append([]string(nil), p.DNS.RemoteDNS...)
	out.Routing.Rules = append([]RouteRule(nil), p.Routing.Rules...)
	out.Tags = append([]string(nil), p.Tags...)
	if p.Metadata != nil {
		out.Metadata = make(map[string]string, len(p.Metadata))
		for k, v := range p.Metadata {
			out.Metadata[k] = v
		}
	}
	if p.Transport.Headers != nil {
		out.Transport.Headers = make(map[string]string, len(p.Transport.Headers))
		for k, v := range p.Transport.Headers {
			out.Transport.Headers[k] = v
		}
	}
	return &out
}

// Sanitized returns a copy safe to serialize to the frontend.
func (p *Profile) Sanitized() *Profile {
	out := p.Clone()
	out.Raw = nil
	if out.Metadata != nil {
		for k := range out.Metadata {
			lk := strings.ToLower(k)
			if strings.Contains(lk, "password") || strings.Contains(lk, "secret") ||
				strings.Contains(lk, "token") || strings.Contains(lk, "private") {
				delete(out.Metadata, k)
			}
		}
	}
	return out
}

// Subscription is a remote profile list.
type Subscription struct {
	ID             string       `json:"id"`
	Name           string       `json:"name"`
	URL            string       `json:"url"`
	Format         ImportFormat `json:"format,omitempty"`
	Enabled        bool         `json:"enabled"`
	AutoUpdate     bool         `json:"autoUpdate"`
	UpdateInterval int          `json:"updateIntervalMinutes"`
	LastUpdated    *time.Time   `json:"lastUpdated,omitempty"`
	LastError      string       `json:"lastError,omitempty"`
	ProfileCount   int          `json:"profileCount"`
	ETag           string       `json:"etag,omitempty"`
	LastModified   string       `json:"lastModified,omitempty"`
	CreatedAt      time.Time    `json:"createdAt"`
	UpdatedAt      time.Time    `json:"updatedAt"`
}

// Settings is the persisted application configuration.
type Settings struct {
	Theme              string `json:"theme"` // system, light, dark
	Language           string `json:"language"`
	LaunchAtLogin      bool   `json:"launchAtLogin"`
	StartMinimized     bool   `json:"startMinimized"`
	AutoConnectID      string `json:"autoConnectProfileId,omitempty"`
	AutoReconnect      bool   `json:"autoReconnect"`
	ReconnectAttempts  int    `json:"reconnectAttempts"`
	ConnectionTimeout  int    `json:"connectionTimeoutSeconds"`
	KillSwitch         bool   `json:"killSwitch"`
	DNSLeakProtection  bool   `json:"dnsLeakProtection"`
	IPv6LeakProtection bool   `json:"ipv6LeakProtection"`
	AllowLAN           bool   `json:"allowLan"`
	CustomDNS          string `json:"customDns,omitempty"`
	SubscriptionAuto   bool   `json:"subscriptionAutoUpdate"`
	SubscriptionHours  int    `json:"subscriptionUpdateHours"`
	LogLevel           string `json:"logLevel"`
	Telemetry          bool   `json:"telemetry"`
	CloseToTray        bool   `json:"closeToTray"`
	ConfirmQuit        bool   `json:"confirmQuitWhileConnected"`
}

// DefaultSettings returns production-safe defaults.
func DefaultSettings() Settings {
	return Settings{
		Theme:              "system",
		Language:           "en",
		AutoReconnect:      true,
		ReconnectAttempts:  5,
		ConnectionTimeout:  45,
		KillSwitch:         false,
		DNSLeakProtection:  true,
		IPv6LeakProtection: true,
		AllowLAN:           true,
		SubscriptionAuto:   true,
		SubscriptionHours:  12,
		LogLevel:           "info",
		ConfirmQuit:        true,
	}
}

// ConnectionState is the externally observable lifecycle state.
type ConnectionState string

const (
	StateDisconnected   ConnectionState = "disconnected"
	StatePreparing      ConnectionState = "preparing"
	StateAuthenticating ConnectionState = "authenticating"
	StateConnecting     ConnectionState = "connecting"
	StateConnected      ConnectionState = "connected"
	StateReconnecting   ConnectionState = "reconnecting"
	StateDisconnecting  ConnectionState = "disconnecting"
	StateFailed         ConnectionState = "failed"
)

// ConnectionStatus is emitted to the frontend on every transition.
type ConnectionStatus struct {
	State            ConnectionState `json:"state"`
	ProfileID        string          `json:"profileId,omitempty"`
	ProfileName      string          `json:"profileName,omitempty"`
	Engine           EngineKind      `json:"engine,omitempty"`
	Server           string          `json:"server,omitempty"`
	Interface        string          `json:"interface,omitempty"`
	Since            *time.Time      `json:"since,omitempty"`
	Error            string          `json:"error,omitempty"`
	Warning          string          `json:"warning,omitempty"`
	Verified         bool            `json:"verified"`
	KillSwitch       bool            `json:"killSwitch"`
	ReconnectAttempt int             `json:"reconnectAttempt"`
	UploadBps        int64           `json:"uploadBps"`
	DownloadBps      int64           `json:"downloadBps"`
	TotalUpload      int64           `json:"totalUpload"`
	TotalDownload    int64           `json:"totalDownload"`
	LatencyMs        int64           `json:"latencyMs"`
	PublicIP         string          `json:"publicIp,omitempty"`
	DirectIP         string          `json:"directIp,omitempty"`
	AuthRequired     bool            `json:"authRequired"`
	AuthChallenge    *AuthChallenge  `json:"authChallenge,omitempty"`
}

// AuthChallenge represents one interactive authentication step.
type AuthChallenge struct {
	ID          string            `json:"id"`
	ProfileID   string            `json:"profileId"`
	Protocol    Protocol          `json:"protocol"`
	Title       string            `json:"title"`
	Message     string            `json:"message"`
	Fields      []CredentialField `json:"fields"`
	Step        int               `json:"step"`
	MaxSteps    int               `json:"maxSteps"`
	CanRemember bool              `json:"canRemember"`
	ExpiresAt   time.Time         `json:"expiresAt"`
}

// EngineInfo describes a discovered engine binary.
type EngineInfo struct {
	Name         EngineKind `json:"name"`
	Path         string     `json:"path"`
	Version      string     `json:"version,omitempty"`
	Available    bool       `json:"available"`
	Bundled      bool       `json:"bundled"`
	System       bool       `json:"system"`
	Verified     bool       `json:"verified"`
	Error        string     `json:"error,omitempty"`
	Capabilities []string   `json:"capabilities,omitempty"`
	License      string     `json:"license,omitempty"`
	Homepage     string     `json:"homepage,omitempty"`
}

// LogEntry is a structured log record. Secrets must be redacted before
// entries reach this type.
type LogEntry struct {
	ID        int64             `json:"id"`
	Time      time.Time         `json:"time"`
	Level     string            `json:"level"`
	Source    string            `json:"source"`
	Message   string            `json:"message"`
	Fields    map[string]string `json:"fields,omitempty"`
	ProfileID string            `json:"profileId,omitempty"`
}

// ConnectionRecord is persisted connection history.
type ConnectionRecord struct {
	ID          int64      `json:"id"`
	ProfileID   string     `json:"profileId"`
	ProfileName string     `json:"profileName"`
	Engine      EngineKind `json:"engine"`
	Server      string     `json:"server"`
	StartedAt   time.Time  `json:"startedAt"`
	EndedAt     *time.Time `json:"endedAt,omitempty"`
	BytesUp     int64      `json:"bytesUp"`
	BytesDown   int64      `json:"bytesDown"`
	PublicIP    string     `json:"publicIp,omitempty"`
	Error       string     `json:"error,omitempty"`
}

// Detection is the result of inspecting a configuration payload.
type Detection struct {
	Format     ImportFormat `json:"format"`
	Confidence float64      `json:"confidence"`
	Reason     string       `json:"reason"`
	Multi      bool         `json:"multi"`
	Count      int          `json:"count"`
	Ecosystem  string       `json:"ecosystem,omitempty"`
}

// ImportResult is returned by the import pipeline.
type ImportResult struct {
	Profiles []*Profile    `json:"profiles"`
	Errors   []ImportError `json:"errors,omitempty"`
	Detected Detection     `json:"detected"`
	Warnings []string      `json:"warnings,omitempty"`
}

// ImportError describes a single failed item inside a batch import.
type ImportError struct {
	Index   int    `json:"index"`
	Name    string `json:"name,omitempty"`
	Message string `json:"message"`
}

// MarshalSecrets is used only by the credential vault.
func (s Secrets) MarshalSecrets() ([]byte, error) { return json.Marshal(s) }

// UnmarshalSecrets decodes a vault payload.
func UnmarshalSecrets(data []byte) (Secrets, error) {
	var s Secrets
	err := json.Unmarshal(data, &s)
	return s, err
}

// AuthInput is submitted by the frontend for an authentication challenge.
type AuthInput struct {
	ChallengeID string            `json:"challengeId"`
	Values      map[string]string `json:"values"`
	Remember    bool              `json:"remember"`
}

// DiagnosticsReport summarises platform readiness.
type DiagnosticsReport struct {
	OS              string            `json:"os"`
	Arch            string            `json:"arch"`
	Privileged      bool              `json:"privileged"`
	PrivilegeMethod string            `json:"privilegeMethod"`
	TUNSupported    bool              `json:"tunSupported"`
	IPv6Supported   bool              `json:"ipv6Supported"`
	DNSBackend      string            `json:"dnsBackend"`
	FirewallBackend string            `json:"firewallBackend"`
	Engines         []EngineInfo      `json:"engines"`
	Checks          []DiagnosticCheck `json:"checks"`
	Network         NetworkSummary    `json:"network"`
	DataDirectory   string            `json:"dataDirectory"`
	Version         string            `json:"version"`
	Commit          string            `json:"commit"`
}

// DiagnosticCheck is one readiness check.
type DiagnosticCheck struct {
	Name    string `json:"name"`
	Status  string `json:"status"` // pass, warn, fail
	Message string `json:"message"`
	Hint    string `json:"hint,omitempty"`
}

// NetworkSummary is a snapshot of host networking.
type NetworkSummary struct {
	DefaultInterface string   `json:"defaultInterface"`
	DefaultGateway   string   `json:"defaultGateway"`
	DNS              []string `json:"dns"`
	IPv6Enabled      bool     `json:"ipv6Enabled"`
	Interfaces       []string `json:"interfaces"`
}
