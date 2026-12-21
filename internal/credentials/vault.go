// Package credentials stores secrets in the operating system credential vault.
// On Linux this is the Secret Service (libsecret/DBus); on Windows it is the
// Credential Manager. When no vault is available the package falls back to an
// AES-GCM encrypted file with restrictive permissions and reports that mode to
// the caller so the UI can warn the user.
package credentials

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/zalando/go-keyring"

	"github.com/always-erfan/e2ray/internal/model"
)

const (
	servicePrefix = "e2ray.profile."
	masterService = "e2ray.master"
	masterUser    = "database-key"
)

// Mode describes where secrets are persisted.
type Mode string

const (
	ModeKeyring Mode = "system-keyring"
	ModeFile    Mode = "encrypted-file"
	ModeMemory  Mode = "memory-only"
)

// Store is the low-level secret backend.
type Store interface {
	Set(service, user, secret string) error
	Get(service, user string) (string, error)
	Delete(service, user string) error
	Available() bool
	Name() string
}

type keyringStore struct{}

func (keyringStore) Set(service, user, secret string) error { return keyring.Set(service, user, secret) }
func (keyringStore) Get(service, user string) (string, error) {
	v, err := keyring.Get(service, user)
	if errors.Is(err, keyring.ErrNotFound) {
		return "", os.ErrNotExist
	}
	return v, err
}
func (keyringStore) Delete(service, user string) error { return keyring.Delete(service, user) }
func (keyringStore) Available() bool                    { return true }
func (keyringStore) Name() string                       { return string(ModeKeyring) }

type memoryStore struct {
	mu sync.RWMutex
	m  map[string]string
}

func newMemoryStore() *memoryStore { return &memoryStore{m: make(map[string]string)} }
func (s *memoryStore) Set(service, user, secret string) error {
	s.mu.Lock()
	s.m[service+"\x00"+user] = secret
	s.mu.Unlock()
	return nil
}
func (s *memoryStore) Get(service, user string) (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.m[service+"\x00"+user]
	if !ok {
		return "", os.ErrNotExist
	}
	return v, nil
}
func (s *memoryStore) Delete(service, user string) error {
	s.mu.Lock()
	delete(s.m, service+"\x00"+user)
	s.mu.Unlock()
	return nil
}
func (s *memoryStore) Available() bool { return true }
func (s *memoryStore) Name() string    { return string(ModeMemory) }

// Vault manages profile secrets and database encryption.
type Vault struct {
	mu       sync.RWMutex
	store    Store
	mode     Mode
	dataDir  string
	fallback *encryptedStore
	temp     map[string]tempSecret
	probeErr error
}

type tempSecret struct {
	value   string
	expires time.Time
}

// NewVault probes the OS keyring and falls back safely.
func NewVault(dataDir string) *Vault {
	v := &Vault{dataDir: dataDir, temp: make(map[string]tempSecret)}
	ks := keyringStore{}
	probe := "probe-" + randomHex(8)
	if err := ks.Set(masterService, "probe", probe); err == nil {
		if got, gerr := ks.Get(masterService, "probe"); gerr == nil && got == probe {
			_ = ks.Delete(masterService, "probe")
			v.store = ks
			v.mode = ModeKeyring
			return v
		}
	}
	v.probeErr = fmt.Errorf("system credential vault unavailable")
	if dataDir != "" {
		fs, err := newEncryptedStore(filepath.Join(dataDir, "vault"))
		if err == nil {
			v.store = fs
			v.fallback = fs
			v.mode = ModeFile
			return v
		}
		v.probeErr = err
	}
	v.store = newMemoryStore()
	v.mode = ModeMemory
	return v
}

// Mode reports the active secret backend.
func (v *Vault) Mode() Mode { return v.mode }

// ProbeError reports why the OS keyring could not be used.
func (v *Vault) ProbeError() error { return v.probeErr }

// SetProfileSecrets persists secrets for one profile.
func (v *Vault) SetProfileSecrets(profileID string, secrets model.Secrets) error {
	if secrets.Empty() {
		return v.DeleteProfileSecrets(profileID)
	}
	data, err := secrets.MarshalSecrets()
	if err != nil {
		return err
	}
	return v.store.Set(servicePrefix+profileID, profileID, string(data))
}

// GetProfileSecrets loads secrets for one profile.
func (v *Vault) GetProfileSecrets(profileID string) (model.Secrets, error) {
	raw, err := v.store.Get(servicePrefix+profileID, profileID)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return model.Secrets{}, nil
		}
		return model.Secrets{}, err
	}
	return model.UnmarshalSecrets([]byte(raw))
}

// DeleteProfileSecrets removes persisted secrets.
func (v *Vault) DeleteProfileSecrets(profileID string) error {
	err := v.store.Delete(servicePrefix+profileID, profileID)
	if errors.Is(err, keyring.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// PutTemporary stores a secret in memory for a bounded time.
func (v *Vault) PutTemporary(key, value string, ttl time.Duration) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.temp[key] = tempSecret{value: value, expires: time.Now().Add(ttl)}
}

// GetTemporary retrieves a non-expired temporary secret.
func (v *Vault) GetTemporary(key string) (string, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	t, ok := v.temp[key]
	if !ok || time.Now().After(t.expires) {
		delete(v.temp, key)
		return "", false
	}
	return t.value, true
}

// DeleteTemporary removes a temporary secret.
func (v *Vault) DeleteTemporary(key string) {
	v.mu.Lock()
	delete(v.temp, key)
	v.mu.Unlock()
}

// MasterKey returns the 32-byte key used to encrypt raw configurations.
func (v *Vault) MasterKey() ([]byte, error) {
	const user = masterUser
	if raw, err := v.store.Get(masterService, user); err == nil {
		key, err := base64.StdEncoding.DecodeString(raw)
		if err == nil && len(key) == 32 {
			return key, nil
		}
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := v.store.Set(masterService, user, base64.StdEncoding.EncodeToString(key)); err != nil {
		return nil, fmt.Errorf("persist master key: %w", err)
	}
	return key, nil
}

// Encrypt seals data with AES-256-GCM.
func (v *Vault) Encrypt(plain []byte) ([]byte, error) {
	if len(plain) == 0 {
		return nil, nil
	}
	key, err := v.MasterKey()
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := append([]byte("e2ray1:"), nonce...)
	out = gcm.Seal(out, nonce, plain, nil)
	return out, nil
}

// Decrypt opens AES-256-GCM data produced by Encrypt.
func (v *Vault) Decrypt(sealed []byte) ([]byte, error) {
	if len(sealed) == 0 {
		return nil, nil
	}
	if !strings.HasPrefix(string(sealed), "e2ray1:") {
		return nil, errors.New("unsupported encrypted payload")
	}
	key, err := v.MasterKey()
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	payload := sealed[len("e2ray1:"):]
	if len(payload) < gcm.NonceSize() {
		return nil, errors.New("truncated encrypted payload")
	}
	nonce, ciphertext := payload[:gcm.NonceSize()], payload[gcm.NonceSize():]
	return gcm.Open(nil, nonce, ciphertext, nil)
}

// encryptedStore is a file-backed fallback vault. The file is encrypted with a
// key derived from a random machine-local key file; both files are 0600.
type encryptedStore struct {
	mu      sync.Mutex
	key     []byte
	path    string
	entries map[string]string
}

func newEncryptedStore(dir string) (*encryptedStore, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &encryptedStore{path: filepath.Join(dir, "secrets.enc"), entries: map[string]string{}}
	keyPath := filepath.Join(dir, "vault.key")
	key, err := os.ReadFile(keyPath)
	if err != nil {
		if !os.IsNotExist(err) {
			return nil, err
		}
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		if err := os.WriteFile(keyPath, key, 0o600); err != nil {
			return nil, err
		}
	}
	if len(key) != 32 {
		return nil, errors.New("invalid vault key length")
	}
	s.key = key
	if err := s.load(); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	return s, nil
}

func (s *encryptedStore) load() error {
	raw, err := os.ReadFile(s.path)
	if err != nil {
		return err
	}
	block, err := aes.NewCipher(s.key)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	if len(raw) < gcm.NonceSize() {
		return errors.New("corrupt vault")
	}
	plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
	if err != nil {
		return err
	}
	return json.Unmarshal(plain, &s.entries)
}

func (s *encryptedStore) persistLocked() error {
	plain, err := json.Marshal(s.entries)
	if err != nil {
		return err
	}
	block, err := aes.NewCipher(s.key)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	out := gcm.Seal(nonce, nonce, plain, nil)
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, out, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *encryptedStore) Set(service, user, secret string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries[service+"\x00"+user] = secret
	return s.persistLocked()
}
func (s *encryptedStore) Get(service, user string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.entries[service+"\x00"+user]
	if !ok {
		return "", os.ErrNotExist
	}
	return v, nil
}
func (s *encryptedStore) Delete(service, user string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.entries, service+"\x00"+user)
	return s.persistLocked()
}
func (s *encryptedStore) Available() bool { return true }
func (s *encryptedStore) Name() string    { return string(ModeFile) }

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		sum := sha256.Sum256([]byte(fmt.Sprintf("%d", time.Now().UnixNano())))
		return hex.EncodeToString(sum[:n])
	}
	return hex.EncodeToString(b)
}
