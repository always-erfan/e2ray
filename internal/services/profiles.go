package services

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/always-erfan/e2ray/internal/config/normalize"
	"github.com/always-erfan/e2ray/internal/model"
	"github.com/always-erfan/e2ray/internal/storage"
)

// ProfileService manages stored VPN profiles.
type ProfileService struct {
	core *Core
}

// NewProfileService creates the service.
func NewProfileService(core *Core) *ProfileService { return &ProfileService{core: core} }

// ListProfiles returns profiles matching the filter.
func (s *ProfileService) ListProfiles(filter storage.ProfileFilter) ([]*model.Profile, error) {
	list, err := s.core.Store.ListProfiles(filter)
	if err != nil {
		return nil, err
	}
	out := sanitizeProfiles(list)
	if out == nil {
		out = []*model.Profile{}
	}
	return out, nil
}

// GetProfile returns one sanitized profile.
func (s *ProfileService) GetProfile(id string) (*model.Profile, error) {
	p, err := s.core.Store.GetProfile(id)
	if err != nil {
		return nil, err
	}
	return p.Sanitized(), nil
}

// ImportText parses and saves configuration text (share links, subscription
// content, JSON, YAML, OpenVPN, WireGuard, Happ, NPV/NetMod or OpenConnect).
func (s *ProfileService) ImportText(text string) (model.ImportResult, error) {
	return s.importBytes([]byte(text), model.SourceClipboard, "")
}

func (s *ProfileService) importBytes(data []byte, source model.ProfileSource, sourceRef string) (model.ImportResult, error) {
	var result model.ImportResult
	saved, res, err := s.core.importPayload(data, source, sourceRef, "", true)
	if res != nil {
		result.Detected = res.Detection
		result.Errors = res.Errors
		result.Warnings = res.Warnings
	}
	if err != nil {
		if res != nil {
			result.Profiles = sanitizeProfiles(nil)
		}
		return result, err
	}
	result.Profiles = sanitizeProfiles(saved)
	for _, p := range result.Profiles {
		s.core.Log.Info("profiles", "imported profile %s (%s via %s)", p.Name, p.Protocol, p.Engine)
	}
	s.core.emit("profiles:changed", len(saved))
	return result, nil
}

// ImportFile imports a configuration file from disk, resolving relative
// sidecar files (for example OpenVPN certificates or auth-user-pass files)
// against the file's directory.
func (s *ProfileService) ImportFile(path string) (model.ImportResult, error) {
	if strings.TrimSpace(path) == "" {
		return model.ImportResult{}, fmt.Errorf("no file selected")
	}
	st, err := os.Stat(path)
	if err != nil {
		return model.ImportResult{}, fmt.Errorf("open file: %w", err)
	}
	if st.IsDir() {
		return model.ImportResult{}, fmt.Errorf("selected path is a directory")
	}
	if st.Size() > 8<<20 {
		return model.ImportResult{}, fmt.Errorf("file exceeds the 8 MB limit")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return model.ImportResult{}, fmt.Errorf("read file: %w", err)
	}
	res, err := s.importBytes(data, model.SourceFile, path)
	if res.Detected.Format == "" {
		res.Detected.Format = model.FormatUnknown
	}
	return res, err
}

// ImportFileDialog opens the native file picker and imports the chosen file.
func (s *ProfileService) ImportFileDialog() (model.ImportResult, error) {
	if s.core.app == nil {
		return model.ImportResult{}, fmt.Errorf("file dialog is unavailable")
	}
	path, err := s.core.app.DialogOpenFile("Import VPN configuration")
	if err != nil {
		return model.ImportResult{}, err
	}
	if path == "" {
		return model.ImportResult{}, fmt.Errorf("no file selected")
	}
	return s.ImportFile(path)
}

// UpdateProfile updates user-editable fields.
func (s *ProfileService) UpdateProfile(id, name, description, group string, favorite bool, tags []string) (*model.Profile, error) {
	p, err := s.core.Store.GetProfile(id)
	if err != nil {
		return nil, err
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("profile name cannot be empty")
	}
	if len(name) > 120 {
		return nil, fmt.Errorf("profile name is too long")
	}
	p.Name = name
	p.Description = strings.TrimSpace(description)
	p.Group = strings.TrimSpace(group)
	p.Favorite = favorite
	var cleanTags []string
	for _, t := range tags {
		t = strings.TrimSpace(t)
		if t != "" && len(t) <= 40 {
			cleanTags = append(cleanTags, t)
		}
	}
	p.Tags = cleanTags
	if err := s.core.Store.UpdateProfileEditable(p); err != nil {
		return nil, err
	}
	s.core.emit("profiles:changed", 0)
	return p.Sanitized(), nil
}

// ToggleFavorite flips the favourite flag.
func (s *ProfileService) ToggleFavorite(id string) (*model.Profile, error) {
	p, err := s.core.Store.GetProfile(id)
	if err != nil {
		return nil, err
	}
	p.Favorite = !p.Favorite
	if err := s.core.Store.UpdateProfileEditable(p); err != nil {
		return nil, err
	}
	s.core.emit("profiles:changed", 0)
	return p.Sanitized(), nil
}

// DuplicateProfile creates a copy with a new identity.
func (s *ProfileService) DuplicateProfile(id string) (*model.Profile, error) {
	p, err := s.core.Store.GetProfile(id)
	if err != nil {
		return nil, err
	}
	cp := p.Clone()
	cp.ID = uuid.NewString()
	cp.Name = p.Name + " (copy)"
	cp.Favorite = false
	cp.Source = model.SourceManual
	cp.CreatedAt = time.Now().UTC()
	cp.UpdatedAt = cp.CreatedAt
	if err := s.core.Store.SaveProfile(cp); err != nil {
		return nil, err
	}
	if secrets, serr := s.core.Vault.GetProfileSecrets(id); serr == nil && !secrets.Empty() {
		if err := s.core.Vault.SetProfileSecrets(cp.ID, secrets); err != nil {
			s.core.Log.Warn("profiles", "copy credentials: %v", err)
		}
	}
	s.core.emit("profiles:changed", 0)
	return cp.Sanitized(), nil
}

// DeleteProfile removes a profile and its stored credentials.
func (s *ProfileService) DeleteProfile(id string) error {
	st := s.core.Manager.Status()
	switch st.State {
	case model.StatePreparing, model.StateConnecting, model.StateConnected, model.StateReconnecting, model.StateAuthenticating, model.StateDisconnecting:
		if st.ProfileID == id {
			return fmt.Errorf("disconnect before deleting the active profile")
		}
	}
	if err := s.core.Store.DeleteProfile(id); err != nil {
		return err
	}
	_ = s.core.Vault.DeleteProfileSecrets(id)
	s.core.Vault.DeleteTemporary("pending-secrets:" + id)
	s.core.Log.Info("profiles", "deleted profile")
	s.core.emit("profiles:changed", 0)
	return nil
}

// CredentialRequirements returns the credential fields currently needed or
// editable for a profile.
func (s *ProfileService) CredentialRequirements(id string) ([]model.CredentialField, error) {
	p, err := s.core.Store.GetProfile(id)
	if err != nil {
		return nil, err
	}
	secrets, err := s.core.Manager.LoadProfileSecrets(p)
	if err != nil {
		return nil, err
	}
	return normalize.Requirements(p, secrets), nil
}

// SaveCredentials stores edited credentials for a profile.
func (s *ProfileService) SaveCredentials(id string, values map[string]string, remember bool) error {
	if err := s.core.Manager.SaveCredentials(id, values, remember); err != nil {
		return err
	}
	s.core.emit("profiles:changed", 0)
	return nil
}

// RemoveCredentials deletes stored credentials for a profile.
func (s *ProfileService) RemoveCredentials(id string) error {
	if _, err := s.core.Store.GetProfile(id); err != nil {
		return err
	}
	if err := s.core.Vault.DeleteProfileSecrets(id); err != nil {
		return err
	}
	s.core.Vault.DeleteTemporary("pending-secrets:" + id)
	s.core.emit("profiles:changed", 0)
	return nil
}

// ClearUnusedTemporarySecrets drops temporary auth state.
func (c *Core) clearProfileTemp(id string) {
	c.Vault.DeleteTemporary("pending-secrets:" + id)
}
