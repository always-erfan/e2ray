package manager

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/always-erfan/e2ray/internal/model"
)

func pendingSecretsKey(profileID string) string { return "pending-secrets:" + profileID }

// loadSecrets merges persisted credentials with temporary credentials entered
// for this session.
func (m *Manager) loadSecrets(p *model.Profile) (model.Secrets, error) {
	base, err := m.vault.GetProfileSecrets(p.ID)
	if err != nil {
		return model.Secrets{}, err
	}
	if raw, ok := m.vault.GetTemporary(pendingSecretsKey(p.ID)); ok {
		if temp, terr := model.UnmarshalSecrets([]byte(raw)); terr == nil {
			base = mergeSecrets(base, temp)
		}
	}
	if base.Username == "" && p.Username != "" {
		base.Username = p.Username
	}
	if base.Extra == nil {
		base.Extra = map[string]string{}
	}
	if p.Protocol == model.ProtocolSSH && base.Extra["authMethod"] == "" {
		if base.PrivateKey != "" {
			base.Extra["authMethod"] = "private-key"
		} else if base.Password != "" {
			base.Extra["authMethod"] = "password"
		}
	}
	return base, nil
}

func mergeSecrets(base, overlay model.Secrets) model.Secrets {
	out := base.Clone()
	if overlay.Username != "" {
		out.Username = overlay.Username
	}
	if overlay.Password != "" {
		out.Password = overlay.Password
	}
	if overlay.PrivateKey != "" {
		out.PrivateKey = overlay.PrivateKey
	}
	if overlay.Passphrase != "" {
		out.Passphrase = overlay.Passphrase
	}
	if overlay.OTPSecret != "" {
		out.OTPSecret = overlay.OTPSecret
	}
	if overlay.ClientCert != "" {
		out.ClientCert = overlay.ClientCert
	}
	if overlay.ClientKey != "" {
		out.ClientKey = overlay.ClientKey
	}
	if overlay.CACert != "" {
		out.CACert = overlay.CACert
	}
	if overlay.TLSKey != "" {
		out.TLSKey = overlay.TLSKey
	}
	if len(overlay.Extra) > 0 {
		if out.Extra == nil {
			out.Extra = map[string]string{}
		}
		for k, v := range overlay.Extra {
			if v != "" {
				out.Extra[k] = v
			}
		}
	}
	return out
}

func (m *Manager) newChallenge(p *model.Profile, fields []model.CredentialField, gen uint64, interactive bool, procName string) *challenge {
	ch := &challenge{
		AuthChallenge: model.AuthChallenge{
			ID: uuid.NewString(), ProfileID: p.ID, Protocol: p.Protocol,
			Title:  "Sign in to " + p.Name,
			Fields: fields, Step: 1, MaxSteps: 1,
			CanRemember: !interactive,
			ExpiresAt:   time.Now().Add(10 * time.Minute),
		},
		gen: gen, interactive: interactive, processName: procName,
	}
	if interactive {
		ch.Title = "Authentication required"
		ch.Message = "The VPN server is asking for additional information."
	}
	m.mu.Lock()
	m.challenges[ch.ID] = ch
	m.mu.Unlock()
	return ch
}

// SubmitAuth answers an authentication challenge from the UI.
func (m *Manager) SubmitAuth(input model.AuthInput) error {
	m.mu.Lock()
	ch, ok := m.challenges[input.ChallengeID]
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("authentication request is no longer valid")
	}
	copied := *ch
	copied.Fields = append([]model.CredentialField(nil), ch.Fields...)
	expired := time.Now().After(ch.ExpiresAt)
	m.mu.Unlock()
	if expired {
		m.removeChallenge(input.ChallengeID)
		return fmt.Errorf("authentication request expired")
	}
	if copied.interactive {
		return m.submitInteractive(&copied, input)
	}
	return m.submitCredentials(&copied, input)
}

func (m *Manager) removeChallenge(id string) {
	m.mu.Lock()
	delete(m.challenges, id)
	m.mu.Unlock()
}

func (m *Manager) hasInteractiveChallenge(gen uint64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	for _, c := range m.challenges {
		if c.gen == gen && c.interactive && now.Before(c.ExpiresAt) {
			return true
		}
	}
	return false
}

func (m *Manager) submitInteractive(ch *challenge, input model.AuthInput) error {
	value := input.Values["input"]
	if value == "" {
		for _, v := range input.Values {
			if v != "" {
				value = v
				break
			}
		}
	}
	if strings.TrimSpace(value) == "" {
		return fmt.Errorf("a response is required")
	}
	m.mu.Lock()
	att := m.active
	current := ch.gen == m.generation
	m.mu.Unlock()
	if !current || att == nil || att.gen != ch.gen {
		m.removeChallenge(ch.ID)
		return fmt.Errorf("connection attempt is no longer active")
	}
	if err := att.session.Input(ch.processName, value+"\n"); err != nil {
		return fmt.Errorf("send authentication response: %w", err)
	}
	m.removeChallenge(ch.ID)
	m.updateStatus(ch.gen, func(st *model.ConnectionStatus) {
		if st.AuthChallenge != nil && st.AuthChallenge.ID == ch.ID {
			st.AuthRequired = false
			st.AuthChallenge = nil
		}
	})
	m.log.Info("auth", "submitted interactive authentication response")
	return nil
}

func (m *Manager) submitCredentials(ch *challenge, input model.AuthInput) error {
	p, err := m.store.GetProfile(ch.ProfileID)
	if err != nil {
		return fmt.Errorf("load profile: %w", err)
	}
	secrets, err := m.loadSecrets(p)
	if err != nil {
		return fmt.Errorf("load credentials: %w", err)
	}
	values := map[string]string{}
	allowed := map[string]bool{}
	for _, f := range ch.Fields {
		allowed[f.Key] = true
	}
	for k, v := range input.Values {
		if allowed[k] {
			if k == "username" {
				v = strings.TrimSpace(v)
			}
			values[k] = v
		}
	}
	// Validate required fields in the challenge.
	for _, f := range ch.Fields {
		if f.Required && strings.TrimSpace(values[f.Key]) == "" {
			return fmt.Errorf("%s is required", f.Label)
		}
	}
	if p.Protocol == model.ProtocolSSH {
		method := strings.ToLower(values["authMethod"])
		if method == "" {
			method = strings.ToLower(secrets.Extra["authMethod"])
		}
		if method == "" {
			if values["password"] != "" || secrets.Password != "" {
				method = "password"
			} else if values["privateKey"] != "" || secrets.PrivateKey != "" {
				method = "private-key"
			}
		}
		switch method {
		case "password":
			if strings.TrimSpace(values["password"]) == "" && secrets.Password == "" {
				return fmt.Errorf("password is required")
			}
			values["authMethod"] = "password"
		case "private-key":
			if strings.TrimSpace(values["privateKey"]) == "" && secrets.PrivateKey == "" {
				return fmt.Errorf("private key is required")
			}
			values["authMethod"] = "private-key"
		default:
			return fmt.Errorf("choose password or private key authentication")
		}
	}
	if p.Protocol == model.ProtocolOpenConnect {
		if strings.TrimSpace(values["clientCertificate"]) != "" {
			secrets.Extra["certificateAuth"] = "true"
		}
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
	data, err := json.Marshal(secrets)
	if err != nil {
		return err
	}
	for _, s := range secretValues(secrets) {
		m.log.RegisterSecret(s)
	}
	if input.Remember {
		if err := m.vault.SetProfileSecrets(p.ID, secrets); err != nil {
			return fmt.Errorf("store credentials: %w", err)
		}
		m.vault.DeleteTemporary(pendingSecretsKey(p.ID))
		m.log.Info("auth", "stored credentials in the credential vault for %s", p.Name)
	} else {
		m.vault.PutTemporary(pendingSecretsKey(p.ID), string(data), 30*time.Minute)
		m.log.Info("auth", "credentials accepted for this session only for %s", p.Name)
	}
	m.removeChallenge(ch.ID)
	m.log.Info("auth", "submitted credentials for %s", p.Name)
	// Connect increments the generation and resets challenge state.
	return m.Connect(p.ID)
}

func applyAuthValues(p *model.Profile, secrets *model.Secrets, values map[string]string) error {
	if secrets.Extra == nil {
		secrets.Extra = map[string]string{}
	}
	for k, raw := range values {
		v := raw
		if k != "password" && k != "privateKey" && k != "clientKey" && k != "passphrase" && k != "clientCertificate" && k != "caCert" {
			v = strings.TrimSpace(v)
		}
		if v == "" {
			continue
		}
		switch k {
		case "username":
			secrets.Username = v
		case "password":
			secrets.Password = v
		case "uuid":
			if _, err := uuid.Parse(v); err != nil {
				return fmt.Errorf("invalid UUID: %w", err)
			}
			p.UUID = v
		case "privateKey":
			secrets.PrivateKey = v
		case "passphrase":
			secrets.Passphrase = v
		case "otp", "otpSecret":
			secrets.OTPSecret = strings.ReplaceAll(strings.TrimSpace(v), " ", "")
		case "clientCertificate", "clientCert":
			secrets.ClientCert = v
		case "clientKey":
			secrets.ClientKey = v
		case "caCert", "cacert":
			secrets.CACert = v
		case "authMethod":
			secrets.Extra["authMethod"] = v
		case "presharedKey":
			secrets.Extra["presharedKey"] = v
		default:
			secrets.Extra[k] = v
		}
	}
	return nil
}

var (
	ansiRe            = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)
	promptDirectRe    = regexp.MustCompile(`(?i)^(?:[A-Za-z0-9 ._()/-]{1,40}\s+)?(password|passcode|passwd|pin|token|otp|one[- ]?time(?: password| code)?|verification code|authenticator code|challenge(?: code)?|response|username|user name|login|account|group|realm|domain)(?:\s*[(\[][^)\]]*[)\]])?\s*:\s*$`)
	promptEnterRe     = regexp.MustCompile(`(?i)\b(?:enter|provide|input)\b[^:]{0,60}\b(password|passcode|pin|token|otp|username|user name|challenge|verification code|code|group|realm|login)\b[^:]{0,30}:?\s*$`)
	promptQuestionRe  = regexp.MustCompile(`(?i)(password|passcode|token|verification code|challenge|username|user name|group|realm)\s*\?\s*$`)
	promptNegativeRe  = regexp.MustCompile(`(?i)(failed|failure|error|denied|invalid|incorrect|wrong|connected|success|warning|timed out)`)
	sensitivePromptRe = regexp.MustCompile(`(?i)(password|passcode|passwd|pin|token|otp|secret|code|challenge)`)
	otpPromptRe       = regexp.MustCompile(`(?i)(otp|one[- ]?time|verification code|authenticator|passcode|token)`)
)

// cleanTerminalText strips ANSI escapes and control characters from process
// output before prompt detection.
func cleanTerminalText(s string) string {
	s = ansiRe.ReplaceAllString(s, "")
	var b strings.Builder
	for _, r := range s {
		if r == '\t' || r >= 0x20 {
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

func looksLikePrompt(line string) bool {
	line = cleanTerminalText(line)
	if line == "" || len(line) > 240 {
		return false
	}
	if promptNegativeRe.MatchString(line) {
		return false
	}
	if promptDirectRe.MatchString(line) || promptEnterRe.MatchString(line) || promptQuestionRe.MatchString(line) {
		return true
	}
	return false
}

func (m *Manager) handleOutputLine(a *attempt, procName, stream, text string) {
	if a.spec == nil || !a.spec.AuthInteractive {
		return
	}
	clean := cleanTerminalText(text)
	if clean == "" || !looksLikePrompt(clean) {
		return
	}
	if m.hasInteractiveChallenge(a.gen) {
		return
	}
	// Automatically answer OTP prompts when an OTP secret is available.
	if otpPromptRe.MatchString(clean) && a.secrets.OTPSecret != "" {
		if code, err := TOTP(a.secrets.OTPSecret, time.Now()); err == nil {
			if a.session != nil {
				if err := a.session.Input(procName, code+"\n"); err == nil {
					m.log.Info("auth", "answered one-time password prompt automatically")
					return
				}
			}
		} else {
			m.log.Warn("auth", "OTP secret could not be used: %v", err)
		}
	}
	kind := "text"
	if sensitivePromptRe.MatchString(clean) {
		kind = "password"
	}
	label := clean
	if len(label) > 90 {
		label = label[:90]
	}
	field := model.CredentialField{Key: "input", Label: label, Kind: kind, Required: true, Secret: kind == "password"}
	ch := m.newChallenge(a.profile, []model.CredentialField{field}, a.gen, true, procName)
	m.updateStatus(a.gen, func(st *model.ConnectionStatus) {
		st.AuthRequired = true
		st.AuthChallenge = &ch.AuthChallenge
	})
	m.log.Info("auth", "VPN server requested additional input: %s", label)
}

// CancelAuth dismisses an authentication challenge. Interactive challenges
// keep the connection attempt running; credential challenges abort it.
func (m *Manager) CancelAuth(challengeID string) error {
	m.mu.Lock()
	ch, ok := m.challenges[challengeID]
	gen := m.generation
	interactive := ok && ch.interactive
	pendingProfile := ""
	if ok && !ch.interactive {
		pendingProfile = ch.ProfileID
	}
	m.mu.Unlock()
	if !ok {
		return nil
	}
	m.removeChallenge(challengeID)
	if interactive {
		m.updateStatus(gen, func(st *model.ConnectionStatus) {
			st.AuthRequired = false
			st.AuthChallenge = nil
		})
		return nil
	}
	_ = pendingProfile
	// Abort pending connection attempt but keep previous error state clean.
	m.updateStatus(gen, func(st *model.ConnectionStatus) {
		st.State = model.StateDisconnected
		st.AuthRequired = false
		st.AuthChallenge = nil
		st.Error = ""
		st.ProfileID = ""
		st.ProfileName = ""
	})
	return nil
}

// PrettyDirectIP returns the cached direct IP or refreshes it.
func (m *Manager) PrettyDirectIP() string {
	if ip := m.DirectIP(); ip != "" {
		return ip
	}
	if ip, err := m.RefreshDirectIP(); err == nil {
		return ip
	}
	return ""
}
