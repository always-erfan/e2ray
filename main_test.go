package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/always-erfan/e2ray/internal/model"
)

func TestConnectionActive(t *testing.T) {
	active := []model.ConnectionState{
		model.StatePreparing, model.StateAuthenticating, model.StateConnecting,
		model.StateConnected, model.StateReconnecting, model.StateDisconnecting,
	}
	for _, state := range active {
		if !connectionActive(state) {
			t.Errorf("connectionActive(%q) = false, want true", state)
		}
	}
	for _, state := range []model.ConnectionState{
		model.StateDisconnected, model.StateFailed, "", "unknown",
	} {
		if connectionActive(state) {
			t.Errorf("connectionActive(%q) = true, want false", state)
		}
	}
}

func TestResolveDataDir(t *testing.T) {
	custom := filepath.Join(t.TempDir(), "custom-data")
	t.Setenv("E2RAY_DATA_DIR", "  "+custom+"  ")
	got, err := resolveDataDir()
	if err != nil {
		t.Fatal(err)
	}
	if got != custom {
		t.Fatalf("override = %q, want %q", got, custom)
	}
	t.Setenv("E2RAY_DATA_DIR", "")
	got, err = resolveDataDir()
	if err != nil {
		t.Fatal(err)
	}
	if got == "" || filepath.Base(got) != "e2ray" {
		t.Fatalf("default data dir = %q", got)
	}
	base, err := os.UserConfigDir()
	if err == nil && got != filepath.Join(base, "e2ray") {
		t.Fatalf("default data dir = %q, want under %q", got, base)
	}
}
