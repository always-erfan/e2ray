package services

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/always-erfan/e2ray/internal/credentials"
	"github.com/always-erfan/e2ray/internal/engine"
	"github.com/always-erfan/e2ray/internal/logger"
	"github.com/always-erfan/e2ray/internal/manager"
	"github.com/always-erfan/e2ray/internal/model"
	"github.com/always-erfan/e2ray/internal/storage"
)

type fakeApp struct {
	mu           sync.Mutex
	events       []string
	shown, hides int
	quits        int
	autostart    []bool
	autostartErr error
	openPath     string
	savePath     string
}

func (f *fakeApp) Emit(name string, data ...any) {
	f.mu.Lock()
	f.events = append(f.events, name)
	f.mu.Unlock()
}
func (f *fakeApp) DialogOpenFile(string) (string, error) { return f.openPath, nil }
func (f *fakeApp) DialogSaveFile(string, string) (string, error) {
	return f.savePath, nil
}
func (f *fakeApp) WindowShow() { f.mu.Lock(); f.shown++; f.mu.Unlock() }
func (f *fakeApp) WindowHide() { f.mu.Lock(); f.hides++; f.mu.Unlock() }
func (f *fakeApp) Quit()       { f.mu.Lock(); f.quits++; f.mu.Unlock() }
func (f *fakeApp) SetAutostart(enabled bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.autostart = append(f.autostart, enabled)
	return f.autostartErr
}
func (f *fakeApp) snapshot() (quits, shown, hides int, autostart []bool, events []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.quits, f.shown, f.hides, append([]bool(nil), f.autostart...), append([]string(nil), f.events...)
}

func newTestCore(t *testing.T, fake *fakeApp) *Core {
	t.Helper()
	dir := t.TempDir()
	vault := credentials.NewVault(dir)
	store, err := storage.Open(filepath.Join(dir, "e2ray.db"), vault)
	if err != nil {
		t.Fatal(err)
	}
	log, err := logger.New(filepath.Join(dir, "logs"), "info")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = log.Close()
		_ = store.Close()
	})
	resolver := &engine.Resolver{DataDir: dir, Roots: []string{filepath.Join(dir, "missing-engines")}}
	mgr := manager.New(store, vault, log, resolver, dir)
	t.Cleanup(mgr.Shutdown)
	core := &Core{
		Store: store, Vault: vault, Log: log, Resolver: resolver, Manager: mgr,
		DataDir: dir, Build: BuildInfo{Version: "test-version", Commit: "abc123"},
	}
	if fake != nil {
		core.newBinding = func() appBinding { return fake }
		core.app = fake
	}
	return core
}

func TestValidateSettings(t *testing.T) {
	valid := model.DefaultSettings()
	valid.Telemetry = true
	valid.Language = " EN "
	valid.LogLevel = "DEBUG"
	valid.AutoConnectID = "  p1  "
	out, err := validateSettings(valid)
	if err != nil {
		t.Fatalf("valid settings rejected: %v", err)
	}
	if out.Language != "en" || out.LogLevel != "debug" || out.Telemetry || out.AutoConnectID != "p1" {
		t.Fatalf("normalization failed: %+v", out)
	}
	cases := []struct {
		name string
		edit func(*model.Settings)
	}{
		{"theme", func(s *model.Settings) { s.Theme = "neon" }},
		{"language", func(s *model.Settings) { s.Language = "fr" }},
		{"timeout low", func(s *model.Settings) { s.ConnectionTimeout = 9 }},
		{"timeout high", func(s *model.Settings) { s.ConnectionTimeout = 181 }},
		{"reconnect low", func(s *model.Settings) { s.ReconnectAttempts = -1 }},
		{"reconnect high", func(s *model.Settings) { s.ReconnectAttempts = 21 }},
		{"subscription hours", func(s *model.Settings) { s.SubscriptionHours = 169 }},
		{"log level", func(s *model.Settings) { s.LogLevel = "trace" }},
		{"custom dns whitespace", func(s *model.Settings) { s.CustomDNS = "1.1.1.1, bad dns" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := model.DefaultSettings()
			tc.edit(&in)
			if _, err := validateSettings(in); err == nil {
				t.Fatalf("expected validation error")
			}
		})
	}
	for _, dns := range []string{"1.1.1.1, 9.9.9.9", "2606:4700:4700::1111"} {
		in := model.DefaultSettings()
		in.CustomDNS = dns
		if _, err := validateSettings(in); err != nil {
			t.Errorf("custom DNS %q rejected: %v", dns, err)
		}
	}
	for _, dns := range []string{"tls://1.1.1.1", "https://dns.example.com/dns-query", "1.1.1.1:53", "bad dns"} {
		in := model.DefaultSettings()
		in.CustomDNS = dns
		if _, err := validateSettings(in); err == nil {
			t.Errorf("custom DNS %q accepted", dns)
		}
	}
}

func TestSaveSettingsAutostartAndPersistence(t *testing.T) {
	fake := &fakeApp{}
	core := newTestCore(t, fake)
	svc := NewAppService(core)

	in := model.DefaultSettings()
	in.LaunchAtLogin = true
	in.LogLevel = "debug"
	out, err := svc.SaveSettings(in)
	if err != nil {
		t.Fatal(err)
	}
	if !out.LaunchAtLogin || out.LogLevel != "debug" {
		t.Fatalf("settings = %+v", out)
	}
	stored, err := core.Store.GetSettings()
	if err != nil || !stored.LaunchAtLogin || stored.LogLevel != "debug" {
		t.Fatalf("stored = %+v, %v", stored, err)
	}
	if _, _, _, autostart, _ := fake.snapshot(); len(autostart) != 1 || !autostart[0] {
		t.Fatalf("autostart calls = %v", autostart)
	}
	// Unchanged launch-at-login must not touch the OS integration again.
	in.LogLevel = "warn"
	if _, err := svc.SaveSettings(in); err != nil {
		t.Fatal(err)
	}
	if _, _, _, autostart, _ := fake.snapshot(); len(autostart) != 1 {
		t.Fatalf("unexpected extra autostart calls: %v", autostart)
	}
}

func TestSaveSettingsAutostartFailureKeepsState(t *testing.T) {
	fake := &fakeApp{autostartErr: errors.New("polkit denied")}
	core := newTestCore(t, fake)
	svc := NewAppService(core)
	in := model.DefaultSettings()
	in.LaunchAtLogin = true
	if _, err := svc.SaveSettings(in); err == nil {
		t.Fatal("expected autostart error")
	}
	stored, _ := core.Store.GetSettings()
	if stored.LaunchAtLogin {
		t.Fatal("settings were persisted despite autostart failure")
	}
}

func TestSaveSettingsRequiresBindingForAutostart(t *testing.T) {
	core := newTestCore(t, nil)
	svc := NewAppService(core)
	in := model.DefaultSettings()
	in.LaunchAtLogin = true
	if _, err := svc.SaveSettings(in); err == nil {
		t.Fatal("expected error without desktop shell binding")
	}
}

func TestSaveSettingsRevertsAutostartWhenStoreFails(t *testing.T) {
	fake := &fakeApp{}
	core := newTestCore(t, fake)
	svc := NewAppService(core)
	if err := core.Store.Close(); err != nil {
		t.Fatal(err)
	}
	in := model.DefaultSettings()
	in.LaunchAtLogin = true
	if _, err := svc.SaveSettings(in); err == nil {
		t.Fatal("expected save error on closed store")
	}
	_, _, _, autostart, _ := fake.snapshot()
	if len(autostart) != 2 || !autostart[0] || autostart[1] {
		t.Fatalf("autostart rollback calls = %v", autostart)
	}
}

func TestServiceStartupAppliesSavedSettings(t *testing.T) {
	fake := &fakeApp{}
	core := newTestCore(t, fake)
	settings := model.DefaultSettings()
	settings.LaunchAtLogin = true
	settings.LogLevel = "error"
	settings.AutoConnectID = "missing-profile"
	if err := core.Store.SaveSettings(settings); err != nil {
		t.Fatal(err)
	}
	svc := NewAppService(core)
	if err := svc.ServiceStartup(context.Background(), application.ServiceOptions{}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		_, _, _, autostart, _ := fake.snapshot()
		if len(autostart) == 1 && autostart[0] {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("startup did not sync autostart: %v", autostart)
		}
		time.Sleep(10 * time.Millisecond)
	}
	before := len(core.Log.Entries("", "", "", 0))
	core.Log.Info("test", "should be filtered")
	if after := len(core.Log.Entries("", "", "", 0)); after != before {
		t.Fatalf("info entry persisted while startup level is error (%d -> %d)", before, after)
	}
	core.Log.Error("test", "visible")
	if got := len(core.Log.Entries("error", "test", "visible", 0)); got != 1 {
		t.Fatalf("error entry not recorded: %d", got)
	}
	if st := core.Manager.Status(); st.State != model.StateDisconnected {
		t.Fatalf("missing auto-connect profile should not start a session: %+v", st)
	}
	if err := svc.ServiceShutdown(); err != nil {
		t.Fatal(err)
	}
	// Second shutdown is a no-op.
	if err := svc.ServiceShutdown(); err != nil {
		t.Fatal(err)
	}
}

func TestGetBootstrapAndDiagnostics(t *testing.T) {
	fake := &fakeApp{}
	core := newTestCore(t, fake)
	svc := NewAppService(core)
	boot, err := svc.GetBootstrap()
	if err != nil {
		t.Fatal(err)
	}
	if boot.Version != "test-version" || boot.Commit != "abc123" || boot.DataDir != core.DataDir {
		t.Fatalf("bootstrap = %+v", boot)
	}
	if boot.Status.State != model.StateDisconnected {
		t.Fatalf("status = %+v", boot.Status)
	}
	if len(boot.Engines) != 5 {
		t.Fatalf("engines = %+v", boot.Engines)
	}
	seenDB := false
	for _, c := range boot.Diagnostics.Checks {
		if c.Name == "Database" && c.Status == "pass" {
			seenDB = true
		}
	}
	if !seenDB {
		t.Fatalf("database check missing: %+v", boot.Diagnostics.Checks)
	}
	if boot.Diagnostics.OS == "" || boot.Diagnostics.Arch == "" {
		t.Fatalf("diagnostics platform missing: %+v", boot.Diagnostics)
	}
	// Diagnostics reflect a kill switch with no firewall backend on this host.
	settings := model.DefaultSettings()
	settings.KillSwitch = true
	if _, err := svc.SaveSettings(settings); err != nil {
		t.Fatal(err)
	}
	rep, err := svc.GetDiagnostics()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range rep.Checks {
		if c.Name == "Kill switch" {
			found = true
		}
	}
	if !found {
		t.Fatalf("kill switch diagnostic missing: %+v", rep.Checks)
	}
}

func TestAppWindowAndQuitDelegation(t *testing.T) {
	fake := &fakeApp{}
	core := newTestCore(t, fake)
	svc := NewAppService(core)
	svc.WindowShow()
	svc.WindowHide()
	if _, shown, hides, _, _ := fake.snapshot(); shown != 1 || hides != 1 {
		t.Fatalf("window calls shown=%d hides=%d", shown, hides)
	}
	svc.Quit()
	deadline := time.Now().Add(time.Second)
	for {
		if quits, _, _, _, _ := fake.snapshot(); quits == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("quit was not delegated")
		}
		time.Sleep(5 * time.Millisecond)
	}
	// File-dialog helpers surface the fake selection.
	core.app.(*fakeApp).openPath = "/tmp/a.conf"
	if p, err := core.app.DialogOpenFile("x"); err != nil || p != "/tmp/a.conf" {
		t.Fatalf("open dialog = %q, %v", p, err)
	}
}

func TestDataDirErrorIsReported(t *testing.T) {
	// A file where the data directory should be must fail diagnostics cleanly.
	fake := &fakeApp{}
	core := newTestCore(t, fake)
	file := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	core.DataDir = file
	rep := NewAppService(core).buildDiagnostics(model.DefaultSettings())
	failed := false
	for _, c := range rep.Checks {
		if c.Name == "Data directory" && c.Status == "fail" {
			failed = true
		}
	}
	if !failed {
		t.Fatalf("expected data directory failure: %+v", rep.Checks)
	}
}
