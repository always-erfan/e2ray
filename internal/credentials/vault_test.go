package credentials

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/always-erfan/e2ray/internal/model"
)

func newMemoryVault(t *testing.T) *Vault {
	t.Helper()
	return &Vault{store: newMemoryStore(), mode: ModeMemory, temp: map[string]tempSecret{}}
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	v := newMemoryVault(t)
	plain := []byte("private key material: -----BEGIN PRIVATE KEY-----")
	sealed, err := v.Encrypt(plain)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, plain) {
		t.Fatal("ciphertext contains plaintext")
	}
	got, err := v.Decrypt(sealed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("round trip = %q, want %q", got, plain)
	}
	// A modified byte must fail authentication.
	sealed[len(sealed)-1] ^= 0xff
	if _, err := v.Decrypt(sealed); err == nil {
		t.Fatal("tampered ciphertext was accepted")
	}
}

func TestMasterKeyStable(t *testing.T) {
	v := newMemoryVault(t)
	a, err := v.MasterKey()
	if err != nil {
		t.Fatal(err)
	}
	b, err := v.MasterKey()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) || len(a) != 32 {
		t.Fatalf("master key not stable or wrong length: %d/%d", len(a), len(b))
	}
}

func TestProfileSecretsLifecycle(t *testing.T) {
	v := newMemoryVault(t)
	secrets := model.Secrets{Username: "alice", Password: "s3cret", PrivateKey: "key", Extra: map[string]string{"authMethod": "password"}}
	if err := v.SetProfileSecrets("profile-1", secrets); err != nil {
		t.Fatal(err)
	}
	got, err := v.GetProfileSecrets("profile-1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Username != "alice" || got.Password != "s3cret" || got.Extra["authMethod"] != "password" {
		t.Fatalf("unexpected secrets: %+v", got)
	}
	if err := v.SetProfileSecrets("profile-1", model.Secrets{}); err != nil {
		t.Fatal(err)
	}
	if _, err := v.store.Get(servicePrefix+"profile-1", "profile-1"); err == nil {
		t.Fatal("empty secrets should delete the stored entry")
	}
}

func TestTemporarySecretsExpire(t *testing.T) {
	v := newMemoryVault(t)
	v.PutTemporary("k", "v", 50*time.Millisecond)
	if got, ok := v.GetTemporary("k"); !ok || got != "v" {
		t.Fatalf("temporary secret not available: %q %v", got, ok)
	}
	time.Sleep(70 * time.Millisecond)
	if _, ok := v.GetTemporary("k"); ok {
		t.Fatal("temporary secret did not expire")
	}
	v.PutTemporary("k2", "v2", time.Minute)
	v.DeleteTemporary("k2")
	if _, ok := v.GetTemporary("k2"); ok {
		t.Fatal("temporary secret was not deleted")
	}
}

func TestEncryptedFileStorePersists(t *testing.T) {
	dir := t.TempDir()
	s1, err := newEncryptedStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s1.Set("svc", "user", "top-secret-value"); err != nil {
		t.Fatal(err)
	}
	if err := s1.persistLocked(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "secrets.enc"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("top-secret-value")) {
		t.Fatal("fallback vault file contains plaintext")
	}
	s2, err := newEncryptedStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s2.Get("svc", "user")
	if err != nil || got != "top-secret-value" {
		t.Fatalf("persisted secret = %q, %v", got, err)
	}
}
