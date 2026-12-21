package manager

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/always-erfan/e2ray/internal/credentials"
	"github.com/always-erfan/e2ray/internal/engine"
	"github.com/always-erfan/e2ray/internal/logger"
	"github.com/always-erfan/e2ray/internal/model"
	"github.com/always-erfan/e2ray/internal/storage"
)

var (
	testProfile  = model.Profile{ID: "profile", Name: "Profile", DNS: model.DNSConfig{}}
	testSettings = model.DefaultSettings()
)

func defaultSettingsForTest() model.Settings { return model.DefaultSettings() }

func testSecrets() model.Secrets {
	return model.Secrets{Username: "alice", Password: "secret-password", PrivateKey: "private-key-material"}
}

func newTestManager(t *testing.T) (*Manager, *storage.Store, *credentials.Vault) {
	t.Helper()
	dir := t.TempDir()
	vault := credentials.NewVault(dir)
	store, err := storage.Open(filepath.Join(dir, "e2ray.db"), vault)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	log, err := logger.New(filepath.Join(dir, "logs"), "debug")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	// The resolver deliberately has no engine roots so engine availability
	// checks fail deterministically without touching the network.
	resolver := &engine.Resolver{DataDir: dir, Roots: []string{filepath.Join(dir, "missing-engines")}}
	m := New(store, vault, log, resolver, dir)
	// Keep tests hermetic: never resolve engines from PATH or fetch public IPs.
	t.Setenv("PATH", filepath.Join(dir, "empty-bin"))
	m.directIP = "203.0.113.9"
	t.Cleanup(m.Shutdown)
	return m, store, vault
}

func waitForState(t *testing.T, m *Manager, want model.ConnectionState, timeout time.Duration) model.ConnectionStatus {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		st := m.Status()
		if st.State == want {
			return st
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for state %s; last status: %+v", want, m.Status())
	return model.ConnectionStatus{}
}

func TestCredentialChallengeAndSessionSecrets(t *testing.T) {
	m, store, vault := newTestManager(t)
	p := &model.Profile{
		ID: "trojan-1", Name: "Trojan", Protocol: model.ProtocolTrojan, Engine: model.EngineSingBox,
		Server: "example.com", Port: 443, Source: model.SourceManual, ImportFormat: model.FormatShareLink,
		TLS: model.TLSConfig{Enabled: true, ServerName: "example.com"},
	}
	if err := store.SaveProfile(p); err != nil {
		t.Fatal(err)
	}
	if err := m.Connect(p.ID); err != nil {
		t.Fatal(err)
	}
	st := waitForState(t, m, model.StateAuthenticating, 3*time.Second)
	if st.AuthChallenge == nil || len(st.AuthChallenge.Fields) == 0 {
		t.Fatalf("expected a credential challenge, got %+v", st)
	}
	ch := st.AuthChallenge
	if ch.Fields[0].Key != "password" {
		t.Fatalf("expected password field, got %+v", ch.Fields)
	}
	// Wrong required field must be rejected without destroying the challenge.
	if err := m.SubmitAuth(model.AuthInput{ChallengeID: ch.ID, Values: map[string]string{}}); err == nil {
		t.Fatal("empty password was accepted")
	}
	if err := m.SubmitAuth(model.AuthInput{ChallengeID: ch.ID, Values: map[string]string{"password": "session-pass"}, Remember: false}); err != nil {
		t.Fatal(err)
	}
	// The connection proceeds to the engine check and then fails because no
	// engine is installed; the temporary secret must still be available.
	waitForState(t, m, model.StateFailed, 5*time.Second)
	raw, ok := vault.GetTemporary(pendingSecretsKey(p.ID))
	if !ok {
		t.Fatal("temporary credentials were not stored")
	}
	var secrets model.Secrets
	if err := json.Unmarshal([]byte(raw), &secrets); err != nil {
		t.Fatal(err)
	}
	if secrets.Password != "session-pass" {
		t.Fatalf("temporary password = %q", secrets.Password)
	}
	if _, err := vault.GetProfileSecrets(p.ID); err == nil {
		if persisted, _ := vault.GetProfileSecrets(p.ID); persisted.Password != "" {
			t.Fatal("remember=false credentials were persisted to the vault")
		}
	}
}

func TestSaveCredentialsRemember(t *testing.T) {
	m, store, vault := newTestManager(t)
	p := &model.Profile{ID: "ss-1", Name: "SS", Protocol: model.ProtocolShadowsocks, Engine: model.EngineSingBox, Server: "example.com", Port: 8388, Method: "aes-256-gcm", Source: model.SourceManual, ImportFormat: model.FormatShareLink}
	if err := store.SaveProfile(p); err != nil {
		t.Fatal(err)
	}
	if err := m.SaveCredentials(p.ID, map[string]string{"password": "stored-pass"}, true); err != nil {
		t.Fatal(err)
	}
	secrets, err := vault.GetProfileSecrets(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if secrets.Password != "stored-pass" {
		t.Fatalf("persisted password = %q", secrets.Password)
	}
	if raw, ok := vault.GetTemporary(pendingSecretsKey(p.ID)); ok {
		t.Fatalf("temporary secret left after remember=true: %s", raw)
	}
}

func TestCancelCredentialChallenge(t *testing.T) {
	m, store, _ := newTestManager(t)
	p := &model.Profile{ID: "trojan-cancel", Name: "Trojan", Protocol: model.ProtocolTrojan, Engine: model.EngineSingBox, Server: "example.com", Port: 443, Source: model.SourceManual, ImportFormat: model.FormatShareLink}
	if err := store.SaveProfile(p); err != nil {
		t.Fatal(err)
	}
	if err := m.Connect(p.ID); err != nil {
		t.Fatal(err)
	}
	st := waitForState(t, m, model.StateAuthenticating, 3*time.Second)
	if st.AuthChallenge == nil {
		t.Fatal("missing challenge")
	}
	if err := m.CancelAuth(st.AuthChallenge.ID); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if m.Status().State == model.StateDisconnected {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("state did not return to disconnected: %+v", m.Status())
}

func TestDisconnectWhenIdle(t *testing.T) {
	m, _, _ := newTestManager(t)
	if err := m.Disconnect(); err != nil {
		t.Fatal(err)
	}
	if st := m.Status(); st.State != model.StateDisconnected {
		t.Fatalf("state = %s", st.State)
	}
}

func TestWriteRuntimeFilesRejectsTraversal(t *testing.T) {
	dir := t.TempDir()
	if err := writeRuntimeFiles(dir, []engine.File{{Path: filepath.Join(dir, "ok.conf"), Data: []byte("ok"), Mode: 0o600}}); err != nil {
		t.Fatal(err)
	}
	if err := writeRuntimeFiles(dir, []engine.File{{Path: filepath.Join(dir, "..", "escape.conf"), Data: []byte("bad")}}); err == nil {
		t.Fatal("path traversal was accepted")
	}
	if err := writeRuntimeFiles(dir, []engine.File{{Path: "/tmp/escape.conf", Data: []byte("bad")}}); err == nil {
		t.Fatal("absolute path outside work directory was accepted")
	}
	data, err := os.ReadFile(filepath.Join(dir, "ok.conf"))
	if err != nil || string(data) != "ok" {
		t.Fatalf("runtime file = %q, %v", data, err)
	}
}

func TestLoadSecretsMergesProfileUsernameAndTemporary(t *testing.T) {
	m, store, vault := newTestManager(t)
	p := &model.Profile{ID: "merge-1", Name: "Merge", Protocol: model.ProtocolSSH, Engine: model.EngineSSH, Server: "example.com", Port: 22, Username: "bob", Source: model.SourceManual, ImportFormat: model.FormatShareLink}
	if err := store.SaveProfile(p); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(model.Secrets{Password: "temp-pass"})
	vault.PutTemporary(pendingSecretsKey(p.ID), string(raw), time.Minute)
	secrets, err := m.LoadProfileSecrets(p)
	if err != nil {
		t.Fatal(err)
	}
	if secrets.Username != "bob" || secrets.Password != "temp-pass" {
		t.Fatalf("secrets = %+v", secrets)
	}
	if secrets.Extra["authMethod"] != "password" {
		t.Fatalf("SSH auth method not inferred: %+v", secrets.Extra)
	}
}

func TestStatusEventEmitter(t *testing.T) {
	m, _, _ := newTestManager(t)
	events := make(chan string, 4)
	m.SetEmitter(func(name string, data any) {
		events <- name
	})
	m.mu.Lock()
	m.status.State = model.StateDisconnected
	m.emitStatusLocked()
	m.mu.Unlock()
	select {
	case name := <-events:
		if !strings.HasPrefix(name, "connection:") {
			t.Fatalf("unexpected event %q", name)
		}
	case <-time.After(time.Second):
		t.Fatal("no event emitted")
	}
}
