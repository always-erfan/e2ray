package storage

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/always-erfan/e2ray/internal/credentials"
	"github.com/always-erfan/e2ray/internal/model"
)

func newTestStore(t *testing.T) (*Store, *credentials.Vault, string) {
	t.Helper()
	dir := t.TempDir()
	vault := credentials.NewVault(dir)
	store, err := Open(filepath.Join(dir, "e2ray.db"), vault)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store, vault, dir
}

func testProfile(id string) *model.Profile {
	return &model.Profile{
		ID: id, Name: "Profile " + id, Description: "description", Source: model.SourceManual,
		ImportFormat: model.FormatShareLink, Protocol: model.ProtocolVLESS, Engine: model.EngineSingBox,
		Server: "Example.COM", Port: 443, UUID: "11111111-1111-4111-8111-111111111111",
		Security: "tls", TLS: model.TLSConfig{Enabled: true, ServerName: "example.com"},
		Transport: model.TransportConfig{Type: "ws", Path: "/ws"},
		Metadata:  map[string]string{"flow": "xtls-rprx-vision"}, Tags: []string{"work", "fast"},
		Favorite: true, Group: "Work", RawFormat: "share-link", Raw: []byte("vless://secret-link-material"),
		HasCredentials: true, CredentialKeys: []string{"uuid"},
	}
}

func TestProfileRoundTripAndEncryption(t *testing.T) {
	store, _, dir := newTestStore(t)
	p := testProfile("p1")
	if err := store.SaveProfile(p); err != nil {
		t.Fatal(err)
	}
	got, err := store.GetProfile("p1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != p.Name || got.Protocol != p.Protocol || got.Engine != p.Engine || got.Server != p.Server {
		t.Fatalf("profile fields not preserved: %+v", got)
	}
	if got.Transport.Path != "/ws" || got.TLS.ServerName != "example.com" || got.Metadata["flow"] != "xtls-rprx-vision" {
		t.Fatalf("nested fields not preserved: %+v", got)
	}
	if string(got.Raw) != string(p.Raw) {
		t.Fatalf("raw configuration not preserved: %q", got.Raw)
	}
	// The database file must not contain raw configuration plaintext.
	data, err := os.ReadFile(filepath.Join(dir, "e2ray.db"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "secret-link-material") {
		t.Fatal("raw configuration was stored in plaintext")
	}
}

func TestListProfilesFiltersAndGroups(t *testing.T) {
	store, _, _ := newTestStore(t)
	a := testProfile("a")
	a.Name = "Alpha"
	a.Favorite = false
	a.Group = "Work"
	b := testProfile("b")
	b.Name = "Beta"
	b.Group = "Home"
	b.Server = "other.example.net"
	b.Protocol = model.ProtocolTrojan
	b.Engine = model.EngineSingBox
	for _, p := range []*model.Profile{a, b} {
		if err := store.SaveProfile(p); err != nil {
			t.Fatal(err)
		}
	}
	list, err := store.ListProfiles(ProfileFilter{Query: "alph"})
	if err != nil || len(list) != 1 || list[0].ID != "a" {
		t.Fatalf("query filter = %+v, %v", list, err)
	}
	list, err = store.ListProfiles(ProfileFilter{FavoritesOnly: true})
	if err != nil || len(list) != 1 || list[0].ID != "b" {
		t.Fatalf("favorites filter = %+v, %v", list, err)
	}
	list, err = store.ListProfiles(ProfileFilter{Group: "Home"})
	if err != nil || len(list) != 1 || list[0].ID != "b" {
		t.Fatalf("group filter = %+v, %v", list, err)
	}
	list, err = store.ListProfiles(ProfileFilter{Engine: string(model.EngineSingBox), Limit: 1})
	if err != nil || len(list) != 1 {
		t.Fatalf("engine filter = %+v, %v", list, err)
	}
	groups, err := store.Groups()
	if err != nil || len(groups) != 2 {
		t.Fatalf("groups = %v, %v", groups, err)
	}
	count, err := store.CountProfiles()
	if err != nil || count != 2 {
		t.Fatalf("count = %d, %v", count, err)
	}
}

func TestFingerprintAndDuplicateLookup(t *testing.T) {
	store, _, _ := newTestStore(t)
	p := testProfile("fp")
	if err := store.SaveProfile(p); err != nil {
		t.Fatal(err)
	}
	fp := Fingerprint(p)
	// Case-insensitive server and whitespace-stable fields.
	other := testProfile("other")
	other.Server = "example.com"
	if Fingerprint(other) != fp {
		t.Fatalf("fingerprint is case sensitive: %s vs %s", Fingerprint(other), fp)
	}
	other.Port = 8443
	if Fingerprint(other) == fp {
		t.Fatal("different ports produced the same fingerprint")
	}
	found, err := store.FindByFingerprint(fp)
	if err != nil || found == nil || found.ID != "fp" {
		t.Fatalf("FindByFingerprint = %+v, %v", found, err)
	}
	if _, err := store.FindByFingerprint("does-not-exist"); err == nil {
		t.Fatal("missing fingerprint returned no error")
	}
}

func TestSubscriptionURLSealed(t *testing.T) {
	store, _, dir := newTestStore(t)
	sub := &model.Subscription{ID: "sub1", Name: "Sub", URL: "https://provider.example/sub?token=supersecrettoken", Enabled: true, AutoUpdate: true, UpdateInterval: 60}
	if err := store.SaveSubscription(sub); err != nil {
		t.Fatal(err)
	}
	got, err := store.GetSubscription("sub1")
	if err != nil {
		t.Fatal(err)
	}
	if got.URL != sub.URL {
		t.Fatalf("URL = %q, want %q", got.URL, sub.URL)
	}
	data, err := os.ReadFile(filepath.Join(dir, "e2ray.db"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "supersecrettoken") {
		t.Fatal("subscription URL token was stored in plaintext")
	}
	sealed, err := store.sealURL(sub.URL)
	if err != nil || !strings.HasPrefix(sealed, sealedURLPrefix) {
		t.Fatalf("sealURL = %q, %v", sealed, err)
	}
	plain, err := store.openURL(sealed)
	if err != nil || plain != sub.URL {
		t.Fatalf("openURL = %q, %v", plain, err)
	}
}

func TestSettingsAndHistory(t *testing.T) {
	store, _, _ := newTestStore(t)
	settings, err := store.GetSettings()
	if err != nil {
		t.Fatal(err)
	}
	if settings.Theme != "system" {
		t.Fatalf("default theme = %q", settings.Theme)
	}
	settings.Theme = "dark"
	settings.KillSwitch = true
	settings.ConnectionTimeout = 60
	if err := store.SaveSettings(settings); err != nil {
		t.Fatal(err)
	}
	got, err := store.GetSettings()
	if err != nil || got.Theme != "dark" || !got.KillSwitch || got.ConnectionTimeout != 60 {
		t.Fatalf("settings round trip = %+v, %v", got, err)
	}

	start := time.Now().UTC()
	id, err := store.AddHistory(&model.ConnectionRecord{ProfileID: "p", ProfileName: "P", Engine: model.EngineSingBox, Server: "example.com:443", StartedAt: start})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.FinishHistory(id, start.Add(time.Minute), 100, 200, "203.0.113.5", ""); err != nil {
		t.Fatal(err)
	}
	history, err := store.ListHistory(10)
	if err != nil || len(history) != 1 {
		t.Fatalf("history = %+v, %v", history, err)
	}
	if history[0].BytesUp != 100 || history[0].BytesDown != 200 || history[0].PublicIP != "203.0.113.5" {
		t.Fatalf("history record = %+v", history[0])
	}
	if err := store.ClearHistory(); err != nil {
		t.Fatal(err)
	}
	if history, _ := store.ListHistory(10); len(history) != 0 {
		t.Fatalf("history not cleared: %+v", history)
	}
}

func TestDeleteProfileAndSubscription(t *testing.T) {
	store, _, _ := newTestStore(t)
	sub := &model.Subscription{ID: "sub", Name: "Sub", URL: "https://example.com/sub", Enabled: true}
	if err := store.SaveSubscription(sub); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"a", "b"} {
		p := testProfile(id)
		p.SubscriptionID = "sub"
		if err := store.SaveProfile(p); err != nil {
			t.Fatal(err)
		}
	}
	ids, err := store.ListSubscriptionProfileIDs("sub")
	if err != nil || len(ids) != 2 {
		t.Fatalf("subscription profiles = %v, %v", ids, err)
	}
	if err := store.DeleteProfile("a"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetProfile("a"); err == nil {
		t.Fatal("profile was not deleted")
	}
	if err := store.DeleteSubscription("sub"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetSubscription("sub"); err == nil {
		t.Fatal("subscription was not deleted")
	}
	if _, err := store.GetProfile("b"); err == nil {
		t.Fatal("subscription profiles were not deleted with the subscription")
	}
}
