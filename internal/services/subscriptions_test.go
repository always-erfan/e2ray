package services

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/always-erfan/e2ray/internal/model"
	"github.com/always-erfan/e2ray/internal/storage"
)

const twoNodes = "vless://11111111-1111-1111-1111-111111111111@example.com:443?encryption=none&security=tls&sni=example.com&type=tcp#NodeOne\n" +
	"trojan://secret-pass@example.net:443?sni=example.net#NodeTwo\n"

const oneNode = "trojan://secret-pass@example.net:443?sni=example.net#NodeTwo\n"

func TestSubscriptionAddUpdateDelete(t *testing.T) {
	var mu sync.Mutex
	body := twoNodes
	etag := `"v1"`
	hits := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		hits++
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", etag)
		w.Header().Set("Last-Modified", "Mon, 02 Jan 2006 15:04:05 GMT")
		_, _ = w.Write([]byte(body))
	}))
	defer server.Close()

	fake := &fakeApp{}
	core := newTestCore(t, fake)
	settings := model.DefaultSettings()
	settings.SubscriptionHours = 6
	if err := core.Store.SaveSettings(settings); err != nil {
		t.Fatal(err)
	}
	subSvc := NewSubscriptionService(core)
	profSvc := NewProfileService(core)

	if _, err := subSvc.Add("bad", "ftp://example.com/list"); err == nil {
		t.Fatal("non-http subscription URL accepted")
	}
	if _, err := subSvc.Add("bad", "not a url"); err == nil {
		t.Fatal("invalid subscription URL accepted")
	}
	sub, err := subSvc.Add("Demo", server.URL)
	if err != nil {
		t.Fatal(err)
	}
	if sub.Name != "Demo" || !sub.Enabled || !sub.AutoUpdate || sub.ProfileCount != 2 {
		t.Fatalf("subscription = %+v", sub)
	}
	if sub.UpdateInterval != 360 {
		t.Fatalf("interval = %d, want 360 from settings", sub.UpdateInterval)
	}
	if sub.ETag != `"v1"` || sub.LastUpdated == nil || sub.LastError != "" {
		t.Fatalf("subscription metadata = %+v", sub)
	}
	profiles, err := profSvc.ListProfiles(storage.ProfileFilter{SubscriptionID: sub.ID})
	if err != nil || len(profiles) != 2 {
		t.Fatalf("subscription profiles = %d, %v", len(profiles), err)
	}
	// Credentials parsed from the subscription must be stored in the vault,
	// not exposed on the sanitized profile.
	for _, p := range profiles {
		if strings.Contains(p.Server, "secret-pass") {
			t.Fatalf("profile leaked credentials: %+v", p)
		}
	}
	foundSecrets := 0
	for _, p := range profiles {
		if s, err := core.Vault.GetProfileSecrets(p.ID); err == nil && !s.Empty() {
			foundSecrets++
		}
	}
	if foundSecrets != 1 {
		t.Fatalf("vault holds credentials for %d profiles, want 1", foundSecrets)
	}

	// A second update sends If-None-Match and handles 304.
	again, err := subSvc.Update(sub.ID)
	if err != nil {
		t.Fatal(err)
	}
	if again.ProfileCount != 2 || again.LastError != "" {
		t.Fatalf("not-modified update = %+v", again)
	}
	mu.Lock()
	before := hits
	mu.Unlock()
	if before < 2 {
		t.Fatalf("server hits = %d", before)
	}

	// The source drops one profile; the update must delete it locally.
	mu.Lock()
	body = oneNode
	etag = `"v2"`
	mu.Unlock()
	updated, err := subSvc.Update(sub.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.ProfileCount != 1 || updated.ETag != `"v2"` {
		t.Fatalf("updated subscription = %+v", updated)
	}
	profiles, _ = profSvc.ListProfiles(storage.ProfileFilter{SubscriptionID: sub.ID})
	if len(profiles) != 1 || profiles[0].Name != "NodeTwo" {
		t.Fatalf("profiles after update = %+v", profiles)
	}

	// Metadata editing and default interval resolution.
	edited, err := subSvc.UpdateSettings(sub.ID, "Renamed", false, 0)
	if err != nil {
		t.Fatal(err)
	}
	if edited.Name != "Renamed" || edited.AutoUpdate || edited.UpdateInterval != 360 {
		t.Fatalf("edited = %+v", edited)
	}
	if _, err := subSvc.UpdateSettings(sub.ID, " ", true, 30); err == nil {
		t.Fatal("empty name accepted")
	}
	if _, err := subSvc.UpdateSettings(sub.ID, "x", true, 5); err == nil {
		t.Fatal("interval below 15 minutes accepted")
	}
	if _, err := subSvc.UpdateSettings(sub.ID, "x", true, 10081); err == nil {
		t.Fatal("interval above 7 days accepted")
	}
	if _, err := subSvc.SetEnabled(sub.ID, false); err != nil {
		t.Fatal(err)
	}
	if got, _ := core.Store.GetSubscription(sub.ID); got == nil || got.Enabled {
		t.Fatalf("disabled subscription = %+v", got)
	}

	// Deleting removes the subscription and its profiles.
	if err := subSvc.Delete(sub.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := core.Store.GetSubscription(sub.ID); err == nil {
		t.Fatal("subscription still present after delete")
	}
	if left, _ := core.Store.CountProfiles(); left != 0 {
		t.Fatalf("profiles left after delete = %d", left)
	}
}

func TestSubscriptionUpdateFailureIsRecorded(t *testing.T) {
	fail := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail {
			http.Error(w, "boom", http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte(twoNodes))
	}))
	defer server.Close()
	core := newTestCore(t, &fakeApp{})
	subSvc := NewSubscriptionService(core)
	sub, err := subSvc.Add("Demo", server.URL)
	if err != nil {
		t.Fatal(err)
	}
	fail = true
	if _, err := subSvc.Update(sub.ID); err == nil {
		t.Fatal("expected update error")
	}
	stored, err := core.Store.GetSubscription(sub.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.LastError == "" || stored.ProfileCount != 2 {
		t.Fatalf("failed update should preserve profiles and record error: %+v", stored)
	}
}

func TestRunDueSubscriptionsHonorsSchedule(t *testing.T) {
	var mu sync.Mutex
	hits := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		_, _ = w.Write([]byte(twoNodes))
	}))
	defer server.Close()
	core := newTestCore(t, &fakeApp{})
	subSvc := NewSubscriptionService(core)
	sub, err := subSvc.Add("Due", server.URL)
	if err != nil {
		t.Fatal(err)
	}
	settings := model.DefaultSettings()
	settings.SubscriptionAuto = false
	if err := core.Store.SaveSettings(settings); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	before := hits
	mu.Unlock()
	core.runDueSubscriptions()
	mu.Lock()
	afterDisabled := hits
	mu.Unlock()
	if afterDisabled != before {
		t.Fatalf("auto updater fetched while disabled (%d -> %d)", before, afterDisabled)
	}

	settings.SubscriptionAuto = true
	if err := core.Store.SaveSettings(settings); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-24 * time.Hour)
	sub.LastUpdated = &old
	if err := core.Store.SaveSubscription(sub); err != nil {
		t.Fatal(err)
	}
	core.runDueSubscriptions()
	mu.Lock()
	afterDue := hits
	mu.Unlock()
	if afterDue != before+1 {
		t.Fatalf("auto updater did not fetch due subscription (%d -> %d)", before, afterDue)
	}
	// A freshly updated subscription is not fetched again.
	core.runDueSubscriptions()
	mu.Lock()
	afterFresh := hits
	mu.Unlock()
	if afterFresh != afterDue {
		t.Fatalf("auto updater fetched fresh subscription (%d -> %d)", afterDue, afterFresh)
	}
}

func TestFetchURLValidationAndLimit(t *testing.T) {
	if _, err := fetchURL(t.Context(), "file:///etc/passwd", "", ""); err == nil {
		t.Fatal("file URL accepted")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/ok", http.StatusFound)
			return
		}
		if r.URL.Path == "/big" {
			_, _ = w.Write([]byte(strings.Repeat("a", (8<<20)+1)))
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()
	res, err := fetchURL(t.Context(), server.URL+"/redirect", "", "")
	if err != nil || string(res.Body) != "ok" || res.StatusCode != 200 {
		t.Fatalf("redirect fetch = %+v, %v", res, err)
	}
	if _, err := fetchURL(t.Context(), server.URL+"/big", "", ""); err == nil {
		t.Fatal("oversized response accepted")
	}
}

func TestProfileLifecycleAndCredentials(t *testing.T) {
	fake := &fakeApp{}
	core := newTestCore(t, fake)
	svc := NewProfileService(core)

	res, err := svc.ImportText(twoNodes)
	if err != nil || len(res.Profiles) != 2 {
		t.Fatalf("import = %+v, %v", res, err)
	}
	if res.Detected.Format != model.FormatShareLink {
		t.Fatalf("detected format = %q", res.Detected.Format)
	}
	// Re-importing updates matching profiles instead of duplicating them.
	if again, err := svc.ImportText(twoNodes); err != nil || len(again.Profiles) != 2 {
		t.Fatalf("re-import = %+v, %v", again, err)
	}
	if count, _ := core.Store.CountProfiles(); count != 2 {
		t.Fatalf("profiles after re-import = %d", count)
	}
	p := res.Profiles[0]
	updated, err := svc.UpdateProfile(p.ID, "Renamed", "desc", "group", true, []string{" fast ", "", strings.Repeat("x", 50)})
	if err != nil {
		t.Fatal(err)
	}
	if updated.Name != "Renamed" || !updated.Favorite || updated.Group != "group" || len(updated.Tags) != 1 {
		t.Fatalf("updated = %+v", updated)
	}
	if _, err := svc.UpdateProfile(p.ID, "  ", "", "", false, nil); err == nil {
		t.Fatal("empty profile name accepted")
	}
	toggled, err := svc.ToggleFavorite(p.ID)
	if err != nil || toggled.Favorite {
		t.Fatalf("toggle = %+v, %v", toggled, err)
	}
	dup, err := svc.DuplicateProfile(p.ID)
	if err != nil || dup.ID == p.ID || dup.Name != "Renamed (copy)" {
		t.Fatalf("duplicate = %+v, %v", dup, err)
	}

	var trojan *model.Profile
	for _, candidate := range res.Profiles {
		if candidate.Protocol == model.ProtocolTrojan {
			trojan = candidate
		}
	}
	if trojan == nil {
		t.Fatal("trojan profile missing from import")
	}
	reqs, err := svc.CredentialRequirements(trojan.ID)
	if err != nil || len(reqs) != 0 {
		t.Fatalf("satisfied credentials should need no fields: %+v, %v", reqs, err)
	}
	if err := svc.SaveCredentials(trojan.ID, map[string]string{"password": "new-secret"}, true); err != nil {
		t.Fatal(err)
	}
	if sec, _ := core.Vault.GetProfileSecrets(trojan.ID); sec.Password != "new-secret" {
		t.Fatalf("saved vault secret = %+v", sec)
	}
	if err := svc.RemoveCredentials(trojan.ID); err != nil {
		t.Fatal(err)
	}
	if sec, err := core.Vault.GetProfileSecrets(trojan.ID); err == nil && !sec.Empty() {
		t.Fatalf("credentials still present after remove: %+v", sec)
	}
	reqs, err = svc.CredentialRequirements(trojan.ID)
	if err != nil || len(reqs) == 0 || reqs[0].Key != "password" || !reqs[0].Required {
		t.Fatalf("requirements after remove = %+v, %v", reqs, err)
	}

	if path := filepath.Join(t.TempDir(), "nodes.txt"); true {
		if err := os.WriteFile(path, []byte(twoNodes), 0o600); err != nil {
			t.Fatal(err)
		}
		fres, err := svc.ImportFile(path)
		if err != nil || len(fres.Profiles) != 2 {
			t.Fatalf("file import = %+v, %v", fres, err)
		}
		fake.openPath = path
		dres, err := svc.ImportFileDialog()
		if err != nil || len(dres.Profiles) != 2 {
			t.Fatalf("dialog import = %+v, %v", dres, err)
		}
	}
	if _, err := svc.ImportFile(""); err == nil {
		t.Fatal("empty path accepted")
	}
	if err := svc.DeleteProfile(p.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.GetProfile(p.ID); err == nil {
		t.Fatal("deleted profile still readable")
	}
}

func TestLogServiceLifecycle(t *testing.T) {
	fake := &fakeApp{}
	core := newTestCore(t, fake)
	svc := NewLogService(core)
	core.Log.Info("test", "hello world")
	core.Log.RegisterSecret("super-secret-token")
	core.Log.Warn("auth", "failed with super-secret-token")
	entries := svc.Query("warn", "auth", "", 10)
	if len(entries) != 1 || strings.Contains(entries[0].Message, "super-secret-token") {
		t.Fatalf("entries = %+v", entries)
	}
	path, err := svc.Export()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(data), "hello world") || strings.Contains(string(data), "super-secret-token") {
		t.Fatalf("exported log = %q, %v", string(data), err)
	}
	fake.savePath = filepath.Join(t.TempDir(), "custom.log")
	if p, err := svc.ExportDialog(); err != nil || p != fake.savePath {
		t.Fatalf("export dialog = %q, %v", p, err)
	}
	fake.savePath = ""
	if _, err := svc.ExportDialog(); err == nil || !strings.Contains(err.Error(), "cancelled") {
		t.Fatalf("cancel error = %v", err)
	}
	if err := svc.Clear(); err != nil {
		t.Fatal(err)
	}
	if got := svc.Query("", "", "", 0); len(got) != 0 {
		t.Fatalf("entries after clear = %+v", got)
	}
	if _, _, _, _, events := fake.snapshot(); !contains(events, "logs:cleared") {
		t.Fatalf("events = %v", events)
	}
	if !strings.Contains(svc.FilePath(), "e2ray.log") {
		t.Fatalf("log path = %q", svc.FilePath())
	}
}

func TestConnectionServiceHistory(t *testing.T) {
	core := newTestCore(t, &fakeApp{})
	svc := NewConnectionService(core)
	if st := svc.Status(); st.State != model.StateDisconnected {
		t.Fatalf("status = %+v", st)
	}
	if hist, err := svc.History(10); err != nil || len(hist) != 0 {
		t.Fatalf("history = %+v, %v", hist, err)
	}
	id, err := core.Store.AddHistory(&model.ConnectionRecord{ProfileID: "p", ProfileName: "P", Engine: model.EngineSSH, Server: "example.com", StartedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if err := core.Store.FinishHistory(id, time.Now().Add(time.Second), 10, 20, "1.2.3.4", ""); err != nil {
		t.Fatal(err)
	}
	hist, err := svc.History(10)
	if err != nil || len(hist) != 1 || hist[0].BytesUp != 10 || hist[0].BytesDown != 20 {
		t.Fatalf("history = %+v, %v", hist, err)
	}
	if err := svc.ClearHistory(); err != nil {
		t.Fatal(err)
	}
	if hist, _ := svc.History(10); len(hist) != 0 {
		t.Fatalf("history after clear = %+v", hist)
	}
	if err := svc.Disconnect(); err != nil {
		t.Fatal(err)
	}
	if engines := NewEngineService(core).List(); len(engines) != 5 {
		t.Fatalf("engine list service returned %d engines", len(engines))
	}
}

func contains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}
