// Package manager owns the connection lifecycle: credential challenges,
// engine preparation, privileged process supervision, tunnel verification,
// real traffic statistics, history and automatic reconnection.
package manager

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/always-erfan/e2ray/internal/config/normalize"
	"github.com/always-erfan/e2ray/internal/credentials"
	"github.com/always-erfan/e2ray/internal/engine"
	"github.com/always-erfan/e2ray/internal/engine/openconnect"
	"github.com/always-erfan/e2ray/internal/engine/openvpn"
	"github.com/always-erfan/e2ray/internal/engine/singbox"
	"github.com/always-erfan/e2ray/internal/engine/ssh"
	"github.com/always-erfan/e2ray/internal/engine/supervisor"
	"github.com/always-erfan/e2ray/internal/engine/xray"
	"github.com/always-erfan/e2ray/internal/logger"
	"github.com/always-erfan/e2ray/internal/model"
	"github.com/always-erfan/e2ray/internal/platform"
	"github.com/always-erfan/e2ray/internal/storage"
)

var errAuthPending = errors.New("authentication required")

type challenge struct {
	model.AuthChallenge
	gen         uint64
	interactive bool
	processName string
}

// Manager coordinates all connection activity.
type Manager struct {
	store    *storage.Store
	vault    *credentials.Vault
	log      *logger.Logger
	resolver *engine.Resolver
	engines  map[model.EngineKind]engine.Engine
	dataDir  string
	emit     func(name string, data any)

	mu          sync.Mutex
	status      model.ConnectionStatus
	generation  uint64
	active      *attempt
	challenges  map[string]*challenge
	directIP    string
	userStopped bool
	closed      bool
}

// New constructs a manager with all engine adapters registered.
func New(store *storage.Store, vault *credentials.Vault, log *logger.Logger, resolver *engine.Resolver, dataDir string) *Manager {
	m := &Manager{
		store: store, vault: vault, log: log, resolver: resolver, dataDir: dataDir,
		challenges: map[string]*challenge{},
		status:     model.ConnectionStatus{State: model.StateDisconnected},
		engines: map[model.EngineKind]engine.Engine{
			model.EngineSingBox:     singbox.New(resolver),
			model.EngineXray:        xray.New(resolver),
			model.EngineOpenVPN:     openvpn.New(resolver),
			model.EngineOpenConnect: openconnect.New(resolver),
			model.EngineSSH:         ssh.New(resolver),
		},
	}
	return m
}

// SetEmitter registers the function that receives UI events.
func (m *Manager) SetEmitter(fn func(name string, data any)) {
	m.mu.Lock()
	m.emit = fn
	m.mu.Unlock()
}

// Status returns a snapshot of the connection state.
func (m *Manager) Status() model.ConnectionStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.status
	if st.AuthChallenge != nil {
		c := *st.AuthChallenge
		st.AuthChallenge = &c
	}
	return st
}

func (m *Manager) emitStatusLocked() {
	st := m.status
	if st.AuthChallenge != nil {
		c := *st.AuthChallenge
		st.AuthChallenge = &c
	}
	emit := m.emit
	if emit == nil {
		return
	}
	go emit("connection:status", st)
}

func (m *Manager) updateStatus(gen uint64, fn func(*model.ConnectionStatus)) bool {
	m.mu.Lock()
	if gen != m.generation {
		m.mu.Unlock()
		return false
	}
	fn(&m.status)
	m.emitStatusLocked()
	m.mu.Unlock()
	return true
}

// DirectIP returns the last observed direct public IP.
func (m *Manager) DirectIP() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.directIP
}

// RefreshDirectIP probes the public IP without a tunnel. It does not run
// while connected because the probe would travel through the tunnel.
func (m *Manager) RefreshDirectIP() (string, error) {
	m.mu.Lock()
	connected := m.status.State == model.StateConnected || m.status.State == model.StateConnecting || m.status.State == model.StatePreparing
	m.mu.Unlock()
	if connected {
		return m.DirectIP(), nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	ip, _, err := platform.FetchPublicIP(ctx, "https://api.ipify.org?format=json", 7*time.Second)
	if err != nil {
		return m.DirectIP(), err
	}
	m.mu.Lock()
	m.directIP = ip
	m.mu.Unlock()
	m.updateStatus(m.currentGen(), func(st *model.ConnectionStatus) { st.DirectIP = ip })
	return ip, nil
}

func (m *Manager) currentGen() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.generation
}

// Connect starts a profile. It returns once the attempt is scheduled; state
// changes are reported through connection:status events.
func (m *Manager) Connect(profileID string) error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return fmt.Errorf("application is shutting down")
	}
	switch m.status.State {
	case model.StatePreparing, model.StateConnecting, model.StateConnected, model.StateReconnecting, model.StateDisconnecting:
		m.mu.Unlock()
		return fmt.Errorf("cannot connect while %s", m.status.State)
	}
	m.userStopped = false
	m.generation++
	gen := m.generation
	m.mu.Unlock()

	go func() {
		err := m.connectOnce(profileID, gen)
		if err == nil || errors.Is(err, errAuthPending) || !m.isCurrent(gen) {
			return
		}
		m.setFailed(gen, profileID, err.Error())
	}()
	return nil
}

func (m *Manager) clearActive(a *attempt) {
	m.mu.Lock()
	if m.active == a {
		m.active = nil
	}
	m.mu.Unlock()
}

func (m *Manager) isCurrent(gen uint64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return gen == m.generation && !m.closed
}

func (m *Manager) setFailed(gen uint64, profileID, errMsg string) {
	redacted := m.log.Redact(errMsg)
	m.updateStatus(gen, func(st *model.ConnectionStatus) {
		st.State = model.StateFailed
		st.ProfileID = profileID
		st.Error = redacted
		st.AuthRequired = false
		st.AuthChallenge = nil
		st.Verified = false
		st.Since = nil
	})
	m.log.Error("connection", "connection failed: %s", redacted)
}

type attempt struct {
	mgr        *Manager
	gen        uint64
	profile    *model.Profile
	secrets    model.Secrets
	spec       *engine.LaunchSpec
	workDir    string
	ctx        context.Context
	cancel     context.CancelFunc
	session    *supervisor.Session
	pumpStop   chan struct{}
	pumpDone   chan struct{}
	startedAt  time.Time
	interface_ string

	mu          sync.Mutex
	recent      []string
	exitName    string
	exitCode    int
	exitErr     string
	exited      bool
	connected   bool
	historyID   int64
	publicIP    string
	totalUp     int64
	totalDown   int64
	upBps       int64
	downBps     int64
	latencyMs   int64
	finalized   bool
	cleanupOnce sync.Once
}

func (a *attempt) pushRecent(text string) {
	a.mu.Lock()
	a.recent = append(a.recent, text)
	if len(a.recent) > 25 {
		a.recent = a.recent[len(a.recent)-25:]
	}
	a.mu.Unlock()
}

func (a *attempt) recentText() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	lines := append([]string(nil), a.recent...)
	if len(lines) > 8 {
		lines = lines[len(lines)-8:]
	}
	return strings.Join(lines, " | ")
}

func (a *attempt) markExited(name string, code int, errMsg string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.exited {
		return false
	}
	a.exited = true
	a.exitName = name
	a.exitCode = code
	a.exitErr = errMsg
	return true
}

func (a *attempt) exitDetails() (bool, string, int, string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.exited, a.exitName, a.exitCode, a.exitErr
}

func (a *attempt) cleanup(stopSession bool) {
	a.cleanupOnce.Do(func() {
		if a.cancel != nil {
			a.cancel()
		}
		if a.pumpStop != nil {
			close(a.pumpStop)
		}
		if stopSession && a.session != nil {
			a.session.Stop(5 * time.Second)
		}
		if a.workDir != "" {
			_ = os.RemoveAll(a.workDir)
		}
	})
}

func (a *attempt) finalize(errMsg string) {
	a.mu.Lock()
	if a.finalized || a.historyID == 0 {
		a.mu.Unlock()
		return
	}
	a.finalized = true
	id := a.historyID
	up, down := a.totalUp, a.totalDown
	ip := a.publicIP
	a.mu.Unlock()
	if err := a.mgr.store.FinishHistory(id, time.Now(), up, down, ip, a.mgr.log.Redact(errMsg)); err != nil {
		a.mgr.log.Warn("storage", "update history: %v", err)
	}
}

func (a *attempt) stopAndFinalize(errMsg string) {
	a.mgr.clearActive(a)
	a.cleanup(true)
	a.finalize(errMsg)
}

// connectOnce performs one complete connection attempt. On success it
// returns nil and leaves the process pump and monitor running.
func (m *Manager) connectOnce(profileID string, gen uint64) error {
	p, err := m.store.GetProfile(profileID)
	if err != nil {
		return fmt.Errorf("load profile: %w", err)
	}
	secrets, err := m.loadSecrets(p)
	if err != nil {
		return fmt.Errorf("load credentials: %w", err)
	}
	// Credential requirements. Ignore optional fields for protocols that
	// support unauthenticated access.
	reqs := normalize.Requirements(p, secrets)
	var required []model.CredentialField
	for _, f := range reqs {
		if f.Required {
			required = append(required, f)
		}
	}
	// SSH: password/private-key are marked optional individually but one is
	// required when no credentials exist.
	if p.Protocol == model.ProtocolSSH && secrets.Password == "" && secrets.PrivateKey == "" {
		required = reqs
	}
	if p.Protocol == model.ProtocolSocks || p.Protocol == model.ProtocolHTTP {
		required = nil
	}
	if len(required) > 0 {
		ch := m.newChallenge(p, required, gen, false, "")
		m.updateStatus(gen, func(st *model.ConnectionStatus) {
			st.State = model.StateAuthenticating
			st.ProfileID = p.ID
			st.ProfileName = p.Name
			st.Server = p.DisplayServer()
			st.Engine = p.Engine
			st.Error = ""
			st.AuthRequired = true
			st.AuthChallenge = &ch.AuthChallenge
		})
		return errAuthPending
	}

	settings, err := m.store.GetSettings()
	if err != nil {
		return fmt.Errorf("load settings: %w", err)
	}
	m.log.SetLevel(settings.LogLevel)
	adapter, ok := m.engines[p.Engine]
	if !ok {
		return fmt.Errorf("no engine adapter for %q", p.Engine)
	}
	if ok, err := adapter.Available(context.Background()); !ok {
		if err == nil {
			err = engine.ErrUnavailable
		}
		return fmt.Errorf("engine %s is unavailable: %w", p.Engine, err)
	}
	if !m.updateStatus(gen, func(st *model.ConnectionStatus) {
		st.State = model.StatePreparing
		st.ProfileID = p.ID
		st.ProfileName = p.Name
		st.Engine = p.Engine
		st.Server = p.DisplayServer()
		st.Error = ""
		st.Warning = ""
		st.Verified = false
		st.AuthRequired = false
		st.AuthChallenge = nil
		st.ReconnectAttempt = 0
		st.Since = nil
		st.UploadBps, st.DownloadBps, st.TotalUpload, st.TotalDownload = 0, 0, 0, 0
		st.PublicIP = ""
		st.LatencyMs = 0
	}) {
		return fmt.Errorf("connection superseded")
	}
	m.log.Info("connection", "preparing %s (%s via %s)", p.Name, p.Server, p.Engine)

	tunName := "e2ray0"
	for i := 0; i < 10; i++ {
		candidate := "e2ray" + strconv.Itoa(i)
		if !platform.InterfaceExists(candidate) {
			tunName = candidate
			break
		}
	}
	workDir := filepath.Join(m.dataDir, "run", safeID(p.ID)+"-"+strconv.FormatInt(time.Now().UnixNano(), 36))
	ctx, cancel := context.WithCancel(context.Background())
	att := &attempt{
		mgr: m, gen: gen, profile: p, secrets: secrets, ctx: ctx, cancel: cancel,
		workDir: workDir, startedAt: time.Now(), pumpStop: make(chan struct{}), pumpDone: make(chan struct{}),
	}

	// Direct baseline IP for verification.
	directIP := m.DirectIP()
	if directIP == "" {
		dctx, dcancel := context.WithTimeout(ctx, 5*time.Second)
		if ip, _, derr := platform.FetchPublicIP(dctx, "https://api.ipify.org?format=json", 4*time.Second); derr == nil {
			directIP = ip
			m.mu.Lock()
			m.directIP = ip
			m.mu.Unlock()
		}
		dcancel()
	}

	dns := []string(nil)
	if settings.DNSLeakProtection {
		dns = desiredDNS(settings, p)
	}
	var serverIPs []string
	if settings.KillSwitch || settings.IPv6LeakProtection {
		rctx, rcancel := context.WithTimeout(ctx, 8*time.Second)
		serverIPs, err = platform.ResolveServerIPs(rctx, p.Server, p.Port)
		rcancel()
		if err != nil {
			if settings.KillSwitch {
				att.cleanup(false)
				return fmt.Errorf("kill switch requires resolving the VPN server: %w", err)
			}
			m.log.Warn("connection", "IPv6 leak protection could not resolve server addresses: %v", err)
			serverIPs = nil
			err = nil
		}
	}
	leakWarning := ""
	if settings.IPv6LeakProtection && (runtime.GOOS != "linux" || os.Getenv("E2RAY_PRIVILEGE_DIRECT") == "1") {
		leakWarning = "IPv6 leak protection is only enforced by the Linux privileged helper; IPv6 traffic may bypass the tunnel on this platform"
		m.log.Warn("connection", "%s", leakWarning)
	}
	req := &engine.Request{
		Profile: p, Secrets: secrets, Settings: settings, WorkDir: workDir,
		TUNName: tunName, KillSwitch: settings.KillSwitch, DNS: dns,
	}
	spec, err := adapter.Prepare(ctx, req)
	if err != nil {
		att.cleanup(false)
		return fmt.Errorf("prepare %s: %w", p.Engine, err)
	}
	if err := writeRuntimeFiles(workDir, spec.Files); err != nil {
		att.cleanup(false)
		return fmt.Errorf("write engine configuration: %w", err)
	}
	att.spec = spec
	if spec.TUNName != "" {
		tunName = spec.TUNName
	}
	att.interface_ = tunName
	for _, note := range spec.Notes {
		m.log.Info("engine", "%s", note)
	}

	m.mu.Lock()
	if gen != m.generation || m.closed {
		m.mu.Unlock()
		cancel()
		_ = os.RemoveAll(workDir)
		return fmt.Errorf("connection cancelled")
	}
	m.active = att
	m.mu.Unlock()

	// Register secrets for log redaction.
	for _, s := range secretValues(secrets) {
		m.log.RegisterSecret(s)
	}

	session, err := supervisor.Start(ctx, spec.Processes, supervisor.Options{
		ID: p.ID, KillSwitch: settings.KillSwitch, IPv6LeakProtection: settings.IPv6LeakProtection && runtime.GOOS == "linux" && os.Getenv("E2RAY_PRIVILEGE_DIRECT") != "1", DNS: dns, TUNName: tunName, ServerIPs: serverIPs,
	})
	if err != nil {
		m.clearActive(att)
		att.cleanup(false)
		return fmt.Errorf("start engine: %w", err)
	}
	att.session = session
	go att.pump()

	// OpenConnect reads the password from stdin. Always send one line so a
	// password-less certificate-based profile never blocks waiting for input.
	if p.Protocol == model.ProtocolOpenConnect {
		if err := session.Input("openconnect", secrets.Password+"\n"); err != nil {
			m.log.Debug("connection", "send OpenConnect password: %v", err)
		}
	}

	// Record history for every started session.
	histID, herr := m.store.AddHistory(&model.ConnectionRecord{
		ProfileID: p.ID, ProfileName: p.Name, Engine: p.Engine, Server: p.DisplayServer(), StartedAt: att.startedAt,
	})
	if herr == nil {
		att.mu.Lock()
		att.historyID = histID
		att.mu.Unlock()
	}

	if !m.updateStatus(gen, func(st *model.ConnectionStatus) {
		st.State = model.StateConnecting
		st.Interface = tunName
		st.KillSwitch = settings.KillSwitch
		st.Warning = leakWarning
		st.DirectIP = directIP
	}) {
		att.stopAndFinalize("connection cancelled")
		return fmt.Errorf("connection cancelled")
	}

	// Mark the attempt connected only after verification below; failures in
	// waitForTunnel and verification finalize the history record.

	if err := m.waitForTunnel(att, settings, tunName); err != nil {
		att.stopAndFinalize(err.Error())
		return err
	}

	// Verify real connectivity through the tunnel.
	healthURL := spec.HealthCheckURL
	if healthURL == "" {
		healthURL = "https://api.ipify.org?format=json"
	}
	timeoutSec := settings.ConnectionTimeout
	if timeoutSec <= 0 {
		timeoutSec = 45
	}
	vctx, vcancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	publicIP, latency, verr := platform.FetchPublicIP(vctx, healthURL, 12*time.Second)
	vcancel()
	if verr != nil {
		err := fmt.Errorf("tunnel interface %s is up but traffic verification failed: %v", tunName, verr)
		m.log.Error("connection", "%s", m.log.Redact(err.Error()))
		att.stopAndFinalize(err.Error())
		// Avoid duplicate failed-event status.
		return err
	}
	if directIP != "" && publicIP == directIP {
		err := fmt.Errorf("public IP stayed at %s after connecting; traffic is not routed through the tunnel", publicIP)
		m.log.Error("connection", "%s", err.Error())
		att.stopAndFinalize(err.Error())
		return err
	}
	if exited, name, code, eerr := att.exitDetails(); exited {
		msg := fmt.Sprintf("engine process %s exited with code %d", name, code)
		if eerr != "" {
			msg += ": " + eerr
		}
		att.stopAndFinalize(msg)
		return errors.New(msg)
	}

	att.mu.Lock()
	att.connected = true
	att.publicIP = publicIP
	att.latencyMs = latency
	att.mu.Unlock()

	m.updateStatus(gen, func(st *model.ConnectionStatus) {
		st.State = model.StateConnected
		st.Verified = true
		st.PublicIP = publicIP
		st.LatencyMs = latency
		st.Interface = tunName
		st.DirectIP = directIP
		st.Error = ""
		st.Warning = leakWarning
		now := time.Now()
		st.Since = &now
	})
	m.log.Info("connection", "connected to %s via %s; tunnel %s verified, public IP %s, latency %d ms",
		p.Name, p.Engine, tunName, publicIP, latency)

	go att.statsLoop()
	return nil
}

func (m *Manager) waitForTunnel(att *attempt, settings model.Settings, tunName string) error {
	timeout := settings.ConnectionTimeout
	if timeout <= 0 {
		timeout = 45
	}
	deadline := time.Now().Add(time.Duration(timeout) * time.Second)
	for {
		if !m.isCurrent(att.gen) {
			return fmt.Errorf("connection cancelled")
		}
		if exited, name, code, eerr := att.exitDetails(); exited {
			msg := fmt.Sprintf("engine process %s exited with code %d", name, code)
			if eerr != "" {
				msg += " (" + eerr + ")"
			}
			if recent := att.recentText(); recent != "" {
				msg += ": " + recent
			}
			return fmt.Errorf("%s", m.log.Redact(msg))
		}
		if platform.InterfaceExists(tunName) {
			time.Sleep(500 * time.Millisecond)
			return nil
		}
		if time.Now().After(deadline) {
			recent := att.recentText()
			msg := fmt.Sprintf("timed out after %ds waiting for tunnel interface %s", timeout, tunName)
			if recent != "" {
				msg += ": " + recent
			}
			return fmt.Errorf("%s", m.log.Redact(msg))
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func (a *attempt) pump() {
	defer close(a.pumpDone)
	m := a.mgr
	for {
		select {
		case <-a.pumpStop:
			return
		case line, ok := <-a.session.Lines():
			if !ok {
				return
			}
			text := m.log.Redact(line.Text)
			a.pushRecent(text)
			if text != "" {
				m.log.Info(line.Name, "%s", text)
			}
			m.handleOutputLine(a, line.Name, line.Stream, text)
		case ev, ok := <-a.session.Events():
			if !ok {
				return
			}
			switch ev.Type {
			case "exit":
				msg := ev.Error
				if msg == "" && ev.Code != 0 {
					msg = fmt.Sprintf("exit code %d", ev.Code)
				}
				first := a.markExited(ev.Name, ev.Code, msg)
				a.mu.Lock()
				connected := a.connected
				a.mu.Unlock()
				if first && connected {
					go m.handleLost(a, ev.Name, ev.Code, msg)
				}
			case "error":
				m.log.Error("supervisor", "%s", ev.Error)
			}
		}
	}
}

func (m *Manager) handleLost(a *attempt, name string, code int, errMsg string) {
	m.mu.Lock()
	if a.gen != m.generation || m.userStopped || m.closed {
		m.mu.Unlock()
		return
	}
	m.generation++
	gen := m.generation
	if m.active == a {
		m.active = nil
	}
	m.mu.Unlock()

	reason := fmt.Sprintf("engine process %s exited unexpectedly (code %d)", name, code)
	if errMsg != "" {
		reason += ": " + errMsg
	}
	reason = m.log.Redact(reason)
	m.log.Error("connection", "%s", reason)
	a.stopAndFinalize(reason)

	settings, err := m.store.GetSettings()
	if err != nil {
		settings = model.DefaultSettings()
	}
	maxAttempts := settings.ReconnectAttempts
	if !settings.AutoReconnect {
		maxAttempts = 0
	}
	if maxAttempts <= 0 {
		m.setFailed(gen, a.profile.ID, reason)
		return
	}
	go m.reconnectLoop(a.profile, gen, maxAttempts, reason)
}

func (m *Manager) reconnectLoop(p *model.Profile, gen uint64, maxAttempts int, lastErr string) {
	for i := 1; i <= maxAttempts; i++ {
		if !m.isCurrent(gen) {
			return
		}
		m.updateStatus(gen, func(st *model.ConnectionStatus) {
			st.State = model.StateReconnecting
			st.ReconnectAttempt = i
			st.Error = lastErr
			st.Since = nil
			st.Verified = false
		})
		m.log.Warn("connection", "reconnect attempt %d/%d for %s", i, maxAttempts, p.Name)
		backoff := time.Duration(1<<uint(minInt(i-1, 3))) * time.Second
		if !m.sleepInterruptible(gen, backoff) {
			return
		}
		err := m.connectOnce(p.ID, gen)
		if err == nil || errors.Is(err, errAuthPending) {
			return
		}
		if !m.isCurrent(gen) {
			return
		}
		lastErr = err.Error()
		m.log.Warn("connection", "reconnect attempt %d failed: %s", i, lastErr)
	}
	if m.isCurrent(gen) {
		m.setFailed(gen, p.ID, lastErr)
	}
}

func (m *Manager) sleepInterruptible(gen uint64, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if !m.isCurrent(gen) {
			return false
		}
		time.Sleep(100 * time.Millisecond)
	}
	return m.isCurrent(gen)
}

// Disconnect stops any active session and restores the disconnected state.
func (m *Manager) Disconnect() error {
	m.mu.Lock()
	m.userStopped = true
	m.generation++
	gen := m.generation
	att := m.active
	m.active = nil
	m.challenges = map[string]*challenge{}
	wasActive := att != nil || m.status.State != model.StateDisconnected
	m.status = model.ConnectionStatus{State: model.StateDisconnecting, DirectIP: m.directIP}
	m.emitStatusLocked()
	m.mu.Unlock()

	if att != nil {
		m.log.Info("connection", "disconnecting %s", att.profile.Name)
		att.stopAndFinalize("")
		// Finalize history for a connection that never reached connected.
		att.mu.Lock()
		wasConnected := att.connected
		att.mu.Unlock()
		if wasConnected {
			m.log.Info("connection", "disconnected from %s", att.profile.Name)
		}
	}
	m.updateStatus(gen, func(st *model.ConnectionStatus) {
		st.State = model.StateDisconnected
		st.DirectIP = m.directIP
	})
	if !wasActive {
		m.log.Debug("connection", "disconnect requested while already disconnected")
	}
	return nil
}

// Shutdown disconnects and marks the manager closed.
func (m *Manager) Shutdown() {
	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()
	_ = m.Disconnect()
}

func (a *attempt) statsLoop() {
	m := a.mgr
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	var lastUp, lastDown int64
	lastAt := time.Now()
	for {
		select {
		case <-a.ctx.Done():
			return
		case <-ticker.C:
		}
		now := time.Now()
		dt := now.Sub(lastAt).Seconds()
		if dt <= 0 {
			dt = 1
		}
		var up, down int64
		ok := false
		if a.spec != nil && a.spec.StatsURL != "" {
			u, d, err := fetchClashTotals(a.ctx, a.spec.StatsURL, a.spec.StatsSecret)
			if err == nil {
				up, down, ok = u, d, true
			}
		}
		if !ok {
			rx, tx, err := platform.InterfaceCounters(a.interface_)
			if err == nil {
				down, up, ok = rx, tx, true
			}
		}
		if !ok {
			continue
		}
		if lastUp == 0 && lastDown == 0 {
			lastUp, lastDown, lastAt = up, down, now
			continue
		}
		upBps := int64(float64(up-lastUp) / dt)
		downBps := int64(float64(down-lastDown) / dt)
		if upBps < 0 {
			upBps = 0
		}
		if downBps < 0 {
			downBps = 0
		}
		lastUp, lastDown, lastAt = up, down, now
		a.mu.Lock()
		a.totalUp, a.totalDown, a.upBps, a.downBps = up, down, upBps, downBps
		publicIP, latency, connected := a.publicIP, a.latencyMs, a.connected
		a.mu.Unlock()
		if !connected {
			return
		}
		m.updateStatus(a.gen, func(st *model.ConnectionStatus) {
			if st.State != model.StateConnected || st.ProfileID != a.profile.ID {
				return
			}
			st.TotalUpload, st.TotalDownload = up, down
			st.UploadBps, st.DownloadBps = upBps, downBps
			st.PublicIP = publicIP
			st.LatencyMs = latency
		})
	}
}

func fetchClashTotals(ctx context.Context, baseURL, secret string) (up, down int64, err error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(baseURL, "/")+"/connections", nil)
	if err != nil {
		return 0, 0, err
	}
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, 0, fmt.Errorf("stats endpoint returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return 0, 0, err
	}
	var payload struct {
		UploadTotal   int64 `json:"uploadTotal"`
		DownloadTotal int64 `json:"downloadTotal"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return 0, 0, err
	}
	return payload.UploadTotal, payload.DownloadTotal, nil
}

func desiredDNS(settings model.Settings, p *model.Profile) []string {
	if custom := strings.TrimSpace(settings.CustomDNS); custom != "" {
		var out []string
		for _, s := range strings.Split(custom, ",") {
			if v := strings.TrimSpace(s); v != "" {
				out = append(out, v)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	if p.DNS.Mode == "custom" && len(p.DNS.Servers) > 0 {
		return p.DNS.Servers
	}
	return []string{"1.1.1.1", "1.0.0.1"}
}

func writeRuntimeFiles(dir string, files []engine.File) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	cleanDir := filepath.Clean(dir) + string(os.PathSeparator)
	for _, f := range files {
		if !strings.HasPrefix(filepath.Clean(f.Path), cleanDir) {
			return fmt.Errorf("refusing to write runtime file outside work directory: %s", f.Path)
		}
		mode := f.Mode
		if mode == 0 {
			mode = 0o600
		}
		tmp := f.Path + ".tmp"
		_ = os.Remove(tmp)
		if err := os.WriteFile(tmp, f.Data, mode); err != nil {
			return err
		}
		if err := os.Chmod(tmp, mode); err != nil {
			return err
		}
		if err := os.Rename(tmp, f.Path); err != nil {
			return err
		}
	}
	return nil
}

func secretValues(s model.Secrets) []string {
	var out []string
	for _, v := range []string{s.Username, s.Password, s.PrivateKey, s.Passphrase, s.OTPSecret, s.ClientCert, s.ClientKey, s.CACert, s.TLSKey} {
		if len(v) >= 3 {
			out = append(out, v)
		}
	}
	for _, v := range s.Extra {
		if len(v) >= 3 {
			out = append(out, v)
		}
	}
	return out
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

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

var _ = uuid.NewString
