// Package services exposes the application capabilities to the Wails
// frontend. Each service is bound independently and reports events through
// the Wails event bus.
package services

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/always-erfan/e2ray/internal/config/parse"
	"github.com/always-erfan/e2ray/internal/credentials"
	"github.com/always-erfan/e2ray/internal/engine"
	"github.com/always-erfan/e2ray/internal/logger"
	"github.com/always-erfan/e2ray/internal/manager"
	"github.com/always-erfan/e2ray/internal/model"
	"github.com/always-erfan/e2ray/internal/storage"
)

// BuildInfo carries version metadata injected at link time.
type BuildInfo struct {
	Version string
	Commit  string
	Date    string
}

// Core holds shared dependencies for all bound services.
type Core struct {
	Store      *storage.Store
	Vault      *credentials.Vault
	Log        *logger.Logger
	Resolver   *engine.Resolver
	Manager    *manager.Manager
	DataDir    string
	Build      BuildInfo
	startCtx   context.Context
	app        appBinding
	newBinding func() appBinding
	mu         sync.Mutex
	autoStop   chan struct{}
	autoOnce   sync.Once
	logUnsub   func()
	subMu      sync.Mutex
}

type appBinding interface {
	Emit(name string, data ...any)
	DialogOpenFile(title string) (string, error)
	DialogSaveFile(title, defaultName string) (string, error)
	WindowShow()
	WindowHide()
	Quit()
	SetAutostart(enabled bool) error
}

type httpResult struct {
	Body         []byte
	ETag         string
	LastModified string
	NotModified  bool
	StatusCode   int
}

func fetchURL(ctx context.Context, rawURL, etag, lastModified string) (*httpResult, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid subscription URL: only http and https URLs are supported")
	}
	client := &http.Client{
		Timeout: 25 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many redirects")
			}
			if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
				return fmt.Errorf("redirect to unsupported scheme")
			}
			return nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "e2ray/1.0")
	req.Header.Set("Accept", "*/*")
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if lastModified != "" {
		req.Header.Set("If-Modified-Since", lastModified)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch subscription: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		return &httpResult{NotModified: true, StatusCode: resp.StatusCode, ETag: etag, LastModified: lastModified}, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("subscription server returned HTTP %d", resp.StatusCode)
	}
	body, err := readLimited(resp.Body, 8<<20)
	if err != nil {
		return nil, fmt.Errorf("read subscription: %w", err)
	}
	return &httpResult{
		Body: body, ETag: resp.Header.Get("ETag"), LastModified: resp.Header.Get("Last-Modified"), StatusCode: resp.StatusCode,
	}, nil
}

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("response exceeds %d MB limit", limit>>20)
	}
	return data, nil
}

func trimPayload(data []byte) []byte {
	return bytes.TrimSpace(bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF}))
}

// importPayload runs the parser and persists resulting profiles. When dedupe
// is true, profiles matching an existing fingerprint update that profile in
// place instead of creating duplicates.
func (c *Core) importPayload(data []byte, source model.ProfileSource, sourceRef, subID string, dedupe bool) ([]*model.Profile, *parse.Result, error) {
	data = trimPayload(data)
	if len(data) == 0 {
		return nil, nil, fmt.Errorf("configuration is empty")
	}
	if len(data) > 8<<20 {
		return nil, nil, fmt.Errorf("configuration exceeds the 8 MB limit")
	}
	res, err := parse.Parse(data, source, sourceRef, subID)
	if err != nil {
		if res == nil {
			return nil, nil, err
		}
		// A partial parse still returns errors; surface the first error.
		if len(res.Profiles) == 0 {
			return nil, res, err
		}
	}
	var saved []*model.Profile
	for _, p := range res.Profiles {
		parsedID := p.ID
		secrets := res.Secrets[parsedID]
		if p.ID == "" {
			p.ID = uuid.NewString()
		}
		if dedupe {
			if existing, _ := c.Store.FindByFingerprint(storage.Fingerprint(p)); existing != nil {
				p.ID = existing.ID
				p.CreatedAt = existing.CreatedAt
				p.Favorite = existing.Favorite
				p.Group = existing.Group
				if strings.TrimSpace(p.Description) == "" {
					p.Description = existing.Description
				}
				if p.Name == "" {
					p.Name = existing.Name
				}
			}
		}
		if err := c.Store.SaveProfile(p); err != nil {
			res.Errors = append(res.Errors, model.ImportError{Name: p.Name, Message: "save profile: " + err.Error()})
			continue
		}
		if !secrets.Empty() {
			if err := c.Vault.SetProfileSecrets(p.ID, secrets); err != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("could not store credentials for %s: %v", p.Name, err))
			} else {
				c.Log.Info("profiles", "stored credentials for %s in the credential vault", p.Name)
			}
		}
		for _, s := range secretValues(secrets) {
			c.Log.RegisterSecret(s)
		}
		saved = append(saved, p)
	}
	if len(saved) == 0 {
		return nil, res, fmt.Errorf("no profiles could be saved")
	}
	return saved, res, nil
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

func sanitizeProfiles(in []*model.Profile) []*model.Profile {
	out := make([]*model.Profile, 0, len(in))
	for _, p := range in {
		if p != nil {
			out = append(out, p.Sanitized())
		}
	}
	return out
}

// emit publishes a Wails event.
func (c *Core) emit(name string, data any) {
	if c.app != nil {
		c.app.Emit(name, data)
	}
}

func (c *Core) appContext() context.Context {
	if c.startCtx != nil {
		return c.startCtx
	}
	return context.Background()
}
