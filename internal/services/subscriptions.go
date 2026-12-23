package services

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/always-erfan/e2ray/internal/config/parse"
	"github.com/always-erfan/e2ray/internal/model"
	"github.com/always-erfan/e2ray/internal/storage"
)

// SubscriptionService manages remote profile subscriptions.
type SubscriptionService struct {
	core *Core
}

// NewSubscriptionService creates the service.
func NewSubscriptionService(core *Core) *SubscriptionService { return &SubscriptionService{core: core} }

// List returns all subscriptions.
func (s *SubscriptionService) List() ([]*model.Subscription, error) {
	list, err := s.core.Store.ListSubscriptions()
	if err != nil {
		return nil, err
	}
	if list == nil {
		list = []*model.Subscription{}
	}
	return list, nil
}

// Add downloads, parses and stores a new subscription.
func (s *SubscriptionService) Add(name, rawURL string) (*model.Subscription, error) {
	c := s.core
	c.subMu.Lock()
	defer c.subMu.Unlock()
	rawURL = strings.TrimSpace(rawURL)
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("enter a valid http or https subscription URL")
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = u.Hostname()
	}
	if len(name) > 120 {
		return nil, fmt.Errorf("subscription name is too long")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	fetched, err := fetchURL(ctx, rawURL, "", "")
	if err != nil {
		return nil, err
	}
	interval := 720
	if settings, serr := c.Store.GetSettings(); serr == nil && settings.SubscriptionHours >= 1 && settings.SubscriptionHours <= 168 {
		interval = settings.SubscriptionHours * 60
	}
	sub := &model.Subscription{
		ID: uuid.NewString(), Name: name, URL: rawURL, Enabled: true, AutoUpdate: true,
		UpdateInterval: interval, ETag: fetched.ETag, LastModified: fetched.LastModified,
	}
	data := trimPayload(fetched.Body)
	res, perr := parse.Parse(data, model.SourceSubscription, "", sub.ID)
	if perr != nil {
		if res == nil {
			return nil, perr
		}
		if len(res.Profiles) == 0 {
			return nil, perr
		}
	}
	now := time.Now().UTC()
	sub.LastUpdated = &now
	sub.Format = res.Detection.Format
	saved, err := c.saveSubscriptionProfiles(sub, res)
	if err != nil {
		return nil, err
	}
	if saved == 0 {
		return nil, fmt.Errorf("subscription contains no importable profiles")
	}
	sub.ProfileCount = saved
	if err := c.Store.SaveSubscription(sub); err != nil {
		return nil, err
	}
	c.Log.Info("subscriptions", "added subscription %s with %d profiles (%s)", sub.Name, saved, sub.Format)
	c.emit("subscriptions:changed", saved)
	c.emit("profiles:changed", saved)
	return sub, nil
}

// Update refreshes a subscription from its source.
func (s *SubscriptionService) Update(id string) (*model.Subscription, error) {
	s.core.subMu.Lock()
	defer s.core.subMu.Unlock()
	return s.core.refreshSubscription(id)
}

// UpdateSettings changes subscription metadata and update policy.
func (s *SubscriptionService) UpdateSettings(id, name string, autoUpdate bool, intervalMinutes int) (*model.Subscription, error) {
	sub, err := s.core.Store.GetSubscription(id)
	if err != nil {
		return nil, err
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("subscription name cannot be empty")
	}
	if len(name) > 120 {
		return nil, fmt.Errorf("subscription name is too long")
	}
	if intervalMinutes < 0 || intervalMinutes > 10080 || (intervalMinutes > 0 && intervalMinutes < 15) {
		return nil, fmt.Errorf("update interval must be between 15 minutes and 7 days")
	}
	if intervalMinutes == 0 {
		if settings, serr := s.core.Store.GetSettings(); serr == nil && settings.SubscriptionHours >= 1 && settings.SubscriptionHours <= 168 {
			intervalMinutes = settings.SubscriptionHours * 60
		} else {
			intervalMinutes = 720
		}
	}
	sub.Name = name
	sub.AutoUpdate = autoUpdate
	sub.UpdateInterval = intervalMinutes
	if err := s.core.Store.SaveSubscription(sub); err != nil {
		return nil, err
	}
	s.core.emit("subscriptions:changed", 0)
	return sub, nil
}

// SetEnabled enables or disables a subscription.
func (s *SubscriptionService) SetEnabled(id string, enabled bool) (*model.Subscription, error) {
	sub, err := s.core.Store.GetSubscription(id)
	if err != nil {
		return nil, err
	}
	sub.Enabled = enabled
	if err := s.core.Store.SaveSubscription(sub); err != nil {
		return nil, err
	}
	s.core.emit("subscriptions:changed", 0)
	return sub, nil
}

// Delete removes a subscription and its profiles.
func (s *SubscriptionService) Delete(id string) error {
	c := s.core
	c.subMu.Lock()
	defer c.subMu.Unlock()
	if _, err := c.Store.GetSubscription(id); err != nil {
		return err
	}
	ids, err := c.Store.ListSubscriptionProfileIDs(id)
	if err != nil {
		return err
	}
	st := c.Manager.Status()
	for _, pid := range ids {
		switch st.State {
		case model.StatePreparing, model.StateConnecting, model.StateConnected, model.StateReconnecting, model.StateDisconnecting, model.StateAuthenticating:
			if st.ProfileID == pid {
				return fmt.Errorf("disconnect from the active subscription profile before deleting it")
			}
		}
	}
	for _, pid := range ids {
		_ = c.Vault.DeleteProfileSecrets(pid)
		c.clearProfileTemp(pid)
	}
	if err := c.Store.DeleteSubscription(id); err != nil {
		return err
	}
	c.Log.Info("subscriptions", "deleted subscription and %d profiles", len(ids))
	c.emit("subscriptions:changed", 0)
	c.emit("profiles:changed", 0)
	return nil
}

func (c *Core) saveSubscriptionProfiles(sub *model.Subscription, res *parse.Result) (int, error) {
	existing, err := c.Store.ListProfiles(storage.ProfileFilter{SubscriptionID: sub.ID})
	if err != nil {
		return 0, err
	}
	byFP := map[string]*model.Profile{}
	for _, p := range existing {
		byFP[storage.Fingerprint(p)] = p
	}
	keep := map[string]bool{}
	saved := 0
	for _, p := range res.Profiles {
		parsedID := p.ID
		secrets := res.Secrets[parsedID]
		if p.ID == "" {
			p.ID = uuid.NewString()
		}
		fp := storage.Fingerprint(p)
		if old := byFP[fp]; old != nil {
			p.ID = old.ID
			p.CreatedAt = old.CreatedAt
			p.Favorite = old.Favorite
			p.Group = old.Group
			if strings.TrimSpace(p.Description) == "" {
				p.Description = old.Description
			}
		}
		p.Source = model.SourceSubscription
		p.SubscriptionID = sub.ID
		p.SourceRef = ""
		if err := c.Store.SaveProfile(p); err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("save profile %s: %v", p.Name, err))
			continue
		}
		if !secrets.Empty() {
			if err := c.Vault.SetProfileSecrets(p.ID, secrets); err != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("store credentials for %s: %v", p.Name, err))
			} else {
				for _, sv := range secretValues(secrets) {
					c.Log.RegisterSecret(sv)
				}
			}
		}
		keep[p.ID] = true
		saved++
	}
	// Remove profiles that disappeared from the subscription.
	for _, old := range existing {
		if !keep[old.ID] {
			_ = c.Store.DeleteProfile(old.ID)
			_ = c.Vault.DeleteProfileSecrets(old.ID)
			c.clearProfileTemp(old.ID)
		}
	}
	return saved, nil
}

func (c *Core) refreshSubscription(id string) (*model.Subscription, error) {
	sub, err := c.Store.GetSubscription(id)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	fetched, ferr := fetchURL(ctx, sub.URL, sub.ETag, sub.LastModified)
	now := time.Now().UTC()
	if ferr != nil {
		sub.LastError = ferr.Error()
		_ = c.Store.SaveSubscription(sub)
		c.emit("subscriptions:changed", 0)
		return nil, ferr
	}
	if fetched.NotModified {
		sub.LastUpdated = &now
		sub.LastError = ""
		if err := c.Store.SaveSubscription(sub); err != nil {
			return nil, err
		}
		c.emit("subscriptions:changed", 0)
		return sub, nil
	}
	data := trimPayload(fetched.Body)
	res, perr := parse.Parse(data, model.SourceSubscription, "", sub.ID)
	if perr != nil && (res == nil || len(res.Profiles) == 0) {
		msg := perr.Error()
		if res != nil && len(res.Errors) > 0 {
			msg = res.Errors[0].Message
		}
		sub.LastError = msg
		_ = c.Store.SaveSubscription(sub)
		c.emit("subscriptions:changed", 0)
		return nil, perr
	}
	saved, err := c.saveSubscriptionProfiles(sub, res)
	if err != nil {
		sub.LastError = err.Error()
		_ = c.Store.SaveSubscription(sub)
		return nil, err
	}
	sub.ProfileCount = saved
	sub.LastUpdated = &now
	sub.LastError = ""
	if fetched.ETag != "" {
		sub.ETag = fetched.ETag
	}
	if fetched.LastModified != "" {
		sub.LastModified = fetched.LastModified
	}
	if sub.Format == "" {
		sub.Format = res.Detection.Format
	}
	if err := c.Store.SaveSubscription(sub); err != nil {
		return nil, err
	}
	c.Log.Info("subscriptions", "updated subscription %s: %d profiles", sub.Name, saved)
	c.emit("subscriptions:changed", saved)
	c.emit("profiles:changed", saved)
	return sub, nil
}

func (c *Core) autoUpdater(stop <-chan struct{}) {
	// Initial delay avoids racing with application startup.
	select {
	case <-stop:
		return
	case <-time.After(45 * time.Second):
	}
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		c.runDueSubscriptions()
		select {
		case <-stop:
			return
		case <-ticker.C:
		}
	}
}

func (c *Core) runDueSubscriptions() {
	settings, err := c.Store.GetSettings()
	if err != nil || !settings.SubscriptionAuto {
		return
	}
	subs, err := c.Store.ListSubscriptions()
	if err != nil {
		return
	}
	now := time.Now()
	for _, sub := range subs {
		if !sub.Enabled || !sub.AutoUpdate {
			continue
		}
		interval := sub.UpdateInterval
		if interval <= 0 {
			interval = settings.SubscriptionHours * 60
		}
		if interval <= 0 {
			interval = 720
		}
		if sub.LastUpdated != nil && now.Before(sub.LastUpdated.Add(time.Duration(interval)*time.Minute)) {
			continue
		}
		c.subMu.Lock()
		_, err := c.refreshSubscription(sub.ID)
		c.subMu.Unlock()
		if err != nil {
			c.Log.Warn("subscriptions", "automatic update of %s failed: %v", sub.Name, err)
		}
	}
}

var _ = storage.Fingerprint
