package services

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/always-erfan/e2ray/internal/credentials"
	"github.com/always-erfan/e2ray/internal/model"
	"github.com/always-erfan/e2ray/internal/platform"
	"github.com/always-erfan/e2ray/internal/privilege"
)

// Bootstrap is the initial state snapshot sent to the frontend.
type Bootstrap struct {
	Version       string                  `json:"version"`
	Commit        string                  `json:"commit"`
	Settings      model.Settings          `json:"settings"`
	Status        model.ConnectionStatus  `json:"status"`
	Engines       []model.EngineInfo      `json:"engines"`
	Diagnostics   model.DiagnosticsReport `json:"diagnostics"`
	Subscriptions []*model.Subscription   `json:"subscriptions"`
	ProfileCount  int                     `json:"profileCount"`
	Groups        []string                `json:"groups"`
	VaultMode     string                  `json:"vaultMode"`
	VaultError    string                  `json:"vaultError,omitempty"`
	LogPath       string                  `json:"logPath"`
	DataDir       string                  `json:"dataDir"`
}

// AppService exposes application-level settings, diagnostics and lifecycle.
type AppService struct {
	core *Core
}

// NewAppService creates the service.
func NewAppService(core *Core) *AppService { return &AppService{core: core} }

// ServiceStartup wires events and background workers after the Wails app is ready.
func (s *AppService) ServiceStartup(ctx context.Context, options application.ServiceOptions) error {
	c := s.core
	c.startCtx = ctx
	if c.newBinding != nil {
		c.app = c.newBinding()
	} else {
		c.app = newWailsBinding()
	}
	if c.Manager != nil {
		c.Manager.SetEmitter(func(name string, data any) {
			c.emit(name, data)
		})
	}
	if settings, err := c.Store.GetSettings(); err != nil {
		c.Log.Warn("settings", "load settings: %v", err)
	} else {
		c.Log.SetLevel(settings.LogLevel)
		if settings.LaunchAtLogin && c.app != nil {
			go func() {
				if err := c.app.SetAutostart(true); err != nil {
					c.Log.Warn("settings", "sync launch at login: %v", err)
				}
			}()
		}
		if id := strings.TrimSpace(settings.AutoConnectID); id != "" {
			if _, err := c.Store.GetProfile(id); err != nil {
				c.Log.Warn("connection", "auto-connect profile %s is unavailable: %v", id, err)
			} else {
				go func() {
					if err := c.Manager.Connect(id); err != nil {
						c.Log.Warn("connection", "auto-connect %s: %v", id, err)
					} else {
						c.Log.Info("connection", "auto-connect requested for %s", id)
					}
				}()
			}
		}
	}
	ch, unsub := c.Log.Subscribe(256)
	c.mu.Lock()
	c.autoStop = make(chan struct{})
	stop := c.autoStop
	c.mu.Unlock()
	c.logUnsub = unsub
	go func() {
		for entry := range ch {
			c.emit("log:entry", entry)
		}
	}()
	go c.autoUpdater(stop)
	// Restore any stale privileged helper state asynchronously.
	go func() {
		if privilege.HasStaleState() {
			if err := privilege.CleanupStale(); err != nil {
				c.Log.Warn("privilege", "stale helper cleanup: %v", err)
			} else {
				c.Log.Info("privilege", "cleaned up stale helper state from a previous session")
			}
		}
	}()
	return nil
}

// ServiceShutdown cleans up resources when the application exits.
func (s *AppService) ServiceShutdown() error {
	c := s.core
	c.autoOnce.Do(func() {
		c.mu.Lock()
		if c.autoStop != nil {
			close(c.autoStop)
		}
		unsub := c.logUnsub
		c.mu.Unlock()
		if unsub != nil {
			unsub()
		}
		if c.Manager != nil {
			c.Manager.Shutdown()
		}
		if c.Store != nil {
			_ = c.Store.Close()
		}
		if c.Log != nil {
			_ = c.Log.Close()
		}
	})
	return nil
}

// GetBootstrap returns the initial application snapshot.
func (s *AppService) GetBootstrap() (Bootstrap, error) {
	c := s.core
	settings, err := c.Store.GetSettings()
	if err != nil {
		return Bootstrap{}, err
	}
	subs, _ := c.Store.ListSubscriptions()
	groups, _ := c.Store.Groups()
	count, _ := c.Store.CountProfiles()
	if subs == nil {
		subs = []*model.Subscription{}
	}
	if groups == nil {
		groups = []string{}
	}
	return Bootstrap{
		Version:       c.Build.Version,
		Commit:        c.Build.Commit,
		Settings:      settings,
		Status:        c.Manager.Status(),
		Engines:       c.Resolver.List(),
		Diagnostics:   s.buildDiagnostics(settings),
		Subscriptions: subs,
		ProfileCount:  count,
		Groups:        groups,
		VaultMode:     string(c.Vault.Mode()),
		VaultError:    errString(c.Vault.ProbeError()),
		LogPath:       c.Log.FilePath(),
		DataDir:       c.DataDir,
	}, nil
}

// GetSettings returns persisted settings.
func (s *AppService) GetSettings() (model.Settings, error) {
	return s.core.Store.GetSettings()
}

// SaveSettings validates and persists settings. Launch-at-login changes are
// applied to the operating system before the setting is committed so the UI
// never reports a state that the OS rejected.
func (s *AppService) SaveSettings(in model.Settings) (model.Settings, error) {
	out, err := validateSettings(in)
	if err != nil {
		return model.Settings{}, err
	}
	c := s.core
	previous, perr := c.Store.GetSettings()
	if perr != nil {
		previous = model.DefaultSettings()
	}
	autostartChanged := out.LaunchAtLogin != previous.LaunchAtLogin
	if autostartChanged {
		if c.app == nil {
			return model.Settings{}, fmt.Errorf("launch at login cannot be changed before the desktop shell is ready")
		}
		if err := c.app.SetAutostart(out.LaunchAtLogin); err != nil {
			return model.Settings{}, fmt.Errorf("update launch at login: %w", err)
		}
	}
	if err := c.Store.SaveSettings(out); err != nil {
		if autostartChanged {
			_ = c.app.SetAutostart(previous.LaunchAtLogin)
		}
		return model.Settings{}, err
	}
	c.Log.SetLevel(out.LogLevel)
	c.Log.Info("settings", "settings updated")
	return out, nil
}

func validateSettings(in model.Settings) (model.Settings, error) {
	out := in
	switch out.Theme {
	case "system", "light", "dark":
	default:
		return out, fmt.Errorf("theme must be system, light or dark")
	}
	out.Language = strings.ToLower(strings.TrimSpace(out.Language))
	if out.Language == "" {
		out.Language = "en"
	}
	if out.Language != "en" {
		return out, fmt.Errorf("unsupported language %q: only English (en) is available", out.Language)
	}
	// e2ray does not collect or transmit telemetry. Keep the compatibility
	// field disabled so persisted settings cannot claim otherwise.
	out.Telemetry = false
	out.AutoConnectID = strings.TrimSpace(out.AutoConnectID)
	if out.ConnectionTimeout < 10 || out.ConnectionTimeout > 180 {
		return out, fmt.Errorf("connection timeout must be between 10 and 180 seconds")
	}
	if out.ReconnectAttempts < 0 || out.ReconnectAttempts > 20 {
		return out, fmt.Errorf("reconnect attempts must be between 0 and 20")
	}
	if out.SubscriptionHours < 1 || out.SubscriptionHours > 168 {
		return out, fmt.Errorf("subscription update interval must be between 1 and 168 hours")
	}
	switch strings.ToLower(out.LogLevel) {
	case "debug", "info", "warn", "error":
		out.LogLevel = strings.ToLower(out.LogLevel)
	default:
		return out, fmt.Errorf("log level must be debug, info, warn or error")
	}
	if out.CustomDNS != "" {
		var clean []string
		for _, entry := range strings.Split(out.CustomDNS, ",") {
			entry = strings.TrimSpace(entry)
			if entry == "" {
				continue
			}
			ip := net.ParseIP(entry)
			if ip == nil {
				return out, fmt.Errorf("invalid custom DNS server %q: enter IP addresses such as 1.1.1.1 or 2606:4700:4700::1111", entry)
			}
			clean = append(clean, ip.String())
		}
		out.CustomDNS = strings.Join(clean, ", ")
	}
	return out, nil
}

// GetDiagnostics builds a readiness report.
func (s *AppService) GetDiagnostics() (model.DiagnosticsReport, error) {
	settings, _ := s.core.Store.GetSettings()
	return s.buildDiagnostics(settings), nil
}

func (s *AppService) buildDiagnostics(settings model.Settings) model.DiagnosticsReport {
	c := s.core
	net := platform.Snapshot()
	rep := model.DiagnosticsReport{
		OS: runtime.GOOS, Arch: runtime.GOARCH, Version: c.Build.Version, Commit: c.Build.Commit,
		DataDirectory: c.DataDir, Engines: c.Resolver.List(), Network: net,
		IPv6Supported:   net.IPv6Enabled,
		TUNSupported:    tunSupported(),
		DNSBackend:      dnsBackend(),
		FirewallBackend: firewallBackend(),
	}
	rep.Privileged, rep.PrivilegeMethod = privilegeState()
	var checks []model.DiagnosticCheck
	add := func(name, status, msg, hint string) {
		checks = append(checks, model.DiagnosticCheck{Name: name, Status: status, Message: msg, Hint: hint})
	}
	// Data directory.
	if err := os.MkdirAll(c.DataDir, 0o700); err != nil {
		add("Data directory", "fail", "cannot create data directory: "+err.Error(), "Choose a writable home directory with sufficient permissions.")
	} else {
		add("Data directory", "pass", c.DataDir, "")
	}
	// Database.
	if err := c.Store.Ping(); err != nil {
		add("Database", "fail", "SQLite is not reachable: "+err.Error(), "Check disk space and permissions on the data directory.")
	} else {
		add("Database", "pass", "SQLite database is healthy", "")
	}
	// Credential vault.
	switch c.Vault.Mode() {
	case credentials.ModeKeyring:
		add("Credential vault", "pass", "OS keyring is active; secrets are stored in the system credential vault", "")
	case credentials.ModeFile:
		msg := "OS keyring unavailable; using an AES-256-GCM encrypted local vault"
		if pe := c.Vault.ProbeError(); pe != nil {
			msg += " (" + pe.Error() + ")"
		}
		add("Credential vault", "warn", msg, "Install and unlock a Secret Service provider (GNOME Keyring or KWallet) to use the OS keyring.")
	default:
		add("Credential vault", "warn", "Credential vault is memory-only; stored credentials will be lost when e2ray exits", "Install and unlock a Secret Service provider (GNOME Keyring or KWallet) to persist credentials securely.")
	}
	// Privilege.
	if rep.Privileged {
		add("Privilege", "pass", "Privileged networking available via "+rep.PrivilegeMethod, "")
	} else {
		add("Privilege", "warn", "No privilege elevation helper found: "+rep.PrivilegeMethod, "Install polkit (pkexec) or run the application with the required privileges.")
	}
	if rep.TUNSupported {
		add("TUN device", "pass", "TUN support is available", "")
	} else {
		add("TUN device", "fail", "TUN support is not available", "Load the tun kernel module and ensure /dev/net/tun exists.")
	}
	// Engines.
	for _, e := range rep.Engines {
		switch {
		case !e.Available:
			status := "warn"
			if e.Name == model.EngineSingBox || e.Name == model.EngineXray {
				status = "fail"
			}
			add("Engine "+string(e.Name), status, e.Error, "Reinstall the application package or set E2RAY_ENGINES_DIR to a directory containing the engine binary.")
		case e.Bundled && e.Verified:
			add("Engine "+string(e.Name), "pass", fmt.Sprintf("%s %s (bundled, SHA-256 verified)", e.Name, e.Version), "")
		case e.Bundled && !e.Verified:
			add("Engine "+string(e.Name), "warn", fmt.Sprintf("%s %s (bundled, not pinned in manifest)", e.Name, e.Version), "Use a release package with an accompanying engines/manifest.json to verify engine hashes.")
		default:
			add("Engine "+string(e.Name), "pass", fmt.Sprintf("%s %s (system binary at %s, not hash-pinned)", e.Name, e.Version, e.Path), "")
		}
	}
	if settings.KillSwitch {
		if rep.FirewallBackend == "" {
			add("Kill switch", "fail", "Kill switch is enabled but nftables is not installed", "Install nftables or disable the kill switch.")
		} else {
			add("Kill switch", "pass", "Firewall backend: "+rep.FirewallBackend, "")
		}
	}
	if rep.DNSBackend == "" {
		add("DNS backend", "warn", "No DNS backend detected", "Install systemd-resolved or ensure /etc/resolv.conf is writable by the helper.")
	} else {
		add("DNS backend", "pass", "DNS backend: "+rep.DNSBackend, "")
	}
	rep.Checks = checks
	return rep
}

func privilegeState() (bool, string) {
	if runtime.GOOS == "windows" {
		if privilege.DirectNative() {
			return true, "administrator token"
		}
		return false, "run as Administrator"
	}
	if os.Geteuid() == 0 {
		return true, "root"
	}
	if _, err := exec.LookPath("pkexec"); err == nil {
		return true, "polkit (pkexec)"
	}
	if path, err := exec.LookPath("sudo"); err == nil {
		if exec.Command(path, "-n", "true").Run() == nil {
			return true, "sudo (non-interactive)"
		}
		return false, "sudo requires a password environment"
	}
	return false, "no pkexec or sudo found"
}

func tunSupported() bool {
	if runtime.GOOS != "linux" {
		return runtime.GOOS == "windows"
	}
	st, err := os.Stat("/dev/net/tun")
	return err == nil && !st.IsDir()
}

func dnsBackend() string {
	if runtime.GOOS == "linux" {
		if _, err := exec.LookPath("resolvectl"); err == nil {
			if st, serr := os.Stat("/run/systemd/resolve"); serr == nil && st.IsDir() {
				return "systemd-resolved (resolvectl)"
			}
		}
		if _, err := os.Lstat("/etc/resolv.conf"); err == nil {
			return "/etc/resolv.conf"
		}
		return ""
	}
	return "Windows DNS (per-interface)"
}

func firewallBackend() string {
	if runtime.GOOS == "linux" {
		for _, p := range []string{"/usr/sbin/nft", "/usr/bin/nft"} {
			if _, err := os.Stat(p); err == nil {
				return "nftables"
			}
		}
		if _, err := exec.LookPath("nft"); err == nil {
			return "nftables"
		}
		return ""
	}
	if runtime.GOOS == "windows" {
		return "Windows Filtering Platform (not configured by this build)"
	}
	return ""
}

// RefreshNetwork returns the current host network summary.
func (s *AppService) RefreshNetwork() model.NetworkSummary {
	return platform.Snapshot()
}

// OpenDataDirectory returns the local data directory path.
func (s *AppService) OpenDataDirectory() string { return s.core.DataDir }

// RefreshDirectIP probes the public IP while disconnected.
func (s *AppService) RefreshDirectIP() (string, error) {
	return s.core.Manager.RefreshDirectIP()
}

// WindowHide hides the main window.
func (s *AppService) WindowHide() {
	if s.core.app != nil {
		s.core.app.WindowHide()
	}
}

// WindowShow shows the main window.
func (s *AppService) WindowShow() {
	if s.core.app != nil {
		s.core.app.WindowShow()
	}
}

// Quit exits the application.
func (s *AppService) Quit() {
	if s.core.app != nil {
		go s.core.app.Quit()
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
