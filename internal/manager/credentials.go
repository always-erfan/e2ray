package manager

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/always-erfan/e2ray/internal/model"
)

// LoadProfileSecrets returns the effective secrets for a profile, including
// temporary session credentials.
func (m *Manager) LoadProfileSecrets(p *model.Profile) (model.Secrets, error) {
	return m.loadSecrets(p)
}

// SaveCredentials merges edited credential values into the profile's secret
// store. When remember is false the values are kept in memory for the session.
func (m *Manager) SaveCredentials(profileID string, values map[string]string, remember bool) error {
	p, err := m.store.GetProfile(profileID)
	if err != nil {
		return err
	}
	secrets, err := m.loadSecrets(p)
	if err != nil {
		return fmt.Errorf("load credentials: %w", err)
	}
	oldUUID, oldUser := p.UUID, p.Username
	if err := applyAuthValues(p, &secrets, values); err != nil {
		return err
	}
	if p.UUID != oldUUID || p.Username != oldUser {
		if err := m.store.SaveProfile(p); err != nil {
			return fmt.Errorf("save profile: %w", err)
		}
	}
	for _, s := range secretValues(secrets) {
		m.log.RegisterSecret(s)
	}
	if remember {
		if err := m.vault.SetProfileSecrets(p.ID, secrets); err != nil {
			return fmt.Errorf("store credentials: %w", err)
		}
		m.vault.DeleteTemporary(pendingSecretsKey(p.ID))
	} else {
		data, err := json.Marshal(secrets)
		if err != nil {
			return err
		}
		m.vault.PutTemporary(pendingSecretsKey(p.ID), string(data), 30*time.Minute)
	}
	m.log.Info("profiles", "updated credentials for %s", p.Name)
	return nil
}
