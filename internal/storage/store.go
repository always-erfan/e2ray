// Package storage implements the local SQLite database. Raw configurations are
// encrypted at rest with the credential vault; secrets never enter this
// database in plaintext.
package storage

import (
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/always-erfan/e2ray/internal/credentials"
	"github.com/always-erfan/e2ray/internal/model"
)

// Store owns the SQLite connection.
type Store struct {
	db    *sql.DB
	vault *credentials.Vault
	path  string
}

// Open creates or opens the database and applies migrations.
func Open(path string, vault *credentials.Vault) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create data directory: %w", err)
	}
	dsn := "file:" + path + "?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(2)
	db.SetConnMaxLifetime(0)
	if err := db.Ping(); err != nil {
		return nil, fmt.Errorf("ping database: %w", err)
	}
	s := &Store{db: db, vault: vault, path: path}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Path returns the database file path.
func (s *Store) Path() string { return s.path }

// Ping verifies database health.
func (s *Store) Ping() error { return s.db.Ping() }

var migrations = []string{
	`CREATE TABLE IF NOT EXISTS schema_migrations (
		version INTEGER PRIMARY KEY,
		applied_at TEXT NOT NULL
	);
	CREATE TABLE IF NOT EXISTS profiles (
		id TEXT PRIMARY KEY,
		name TEXT NOT NULL,
		description TEXT NOT NULL DEFAULT '',
		source TEXT NOT NULL,
		source_ref TEXT NOT NULL DEFAULT '',
		import_format TEXT NOT NULL,
		protocol TEXT NOT NULL,
		engine TEXT NOT NULL,
		server TEXT NOT NULL DEFAULT '',
		port INTEGER NOT NULL DEFAULT 0,
		username TEXT NOT NULL DEFAULT '',
		method TEXT NOT NULL DEFAULT '',
		uuid TEXT NOT NULL DEFAULT '',
		transport_json TEXT NOT NULL DEFAULT '{}',
		security TEXT NOT NULL DEFAULT '',
		tls_json TEXT NOT NULL DEFAULT '{}',
		dns_json TEXT NOT NULL DEFAULT '{}',
		routing_json TEXT NOT NULL DEFAULT '{}',
		local_port INTEGER NOT NULL DEFAULT 0,
		favorite INTEGER NOT NULL DEFAULT 0,
		group_name TEXT NOT NULL DEFAULT '',
		tags_json TEXT NOT NULL DEFAULT '[]',
		subscription_id TEXT NOT NULL DEFAULT '',
		metadata_json TEXT NOT NULL DEFAULT '{}',
		has_credentials INTEGER NOT NULL DEFAULT 0,
		credential_keys_json TEXT NOT NULL DEFAULT '[]',
		raw_format TEXT NOT NULL DEFAULT '',
		raw_enc BLOB,
		fingerprint TEXT NOT NULL DEFAULT '',
		user_edited INTEGER NOT NULL DEFAULT 0,
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_profiles_subscription ON profiles(subscription_id);
	CREATE INDEX IF NOT EXISTS idx_profiles_fingerprint ON profiles(fingerprint);
	CREATE TABLE IF NOT EXISTS subscriptions (
		id TEXT PRIMARY KEY,
		name TEXT NOT NULL,
		url TEXT NOT NULL,
		format TEXT NOT NULL DEFAULT '',
		enabled INTEGER NOT NULL DEFAULT 1,
		auto_update INTEGER NOT NULL DEFAULT 1,
		update_interval INTEGER NOT NULL DEFAULT 720,
		last_updated TEXT,
		last_error TEXT NOT NULL DEFAULT '',
		profile_count INTEGER NOT NULL DEFAULT 0,
		etag TEXT NOT NULL DEFAULT '',
		last_modified TEXT NOT NULL DEFAULT '',
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL
	);
	CREATE TABLE IF NOT EXISTS settings (
		key TEXT PRIMARY KEY,
		value TEXT NOT NULL
	);
	CREATE TABLE IF NOT EXISTS connection_history (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		profile_id TEXT NOT NULL,
		profile_name TEXT NOT NULL,
		engine TEXT NOT NULL,
		server TEXT NOT NULL,
		started_at TEXT NOT NULL,
		ended_at TEXT,
		bytes_up INTEGER NOT NULL DEFAULT 0,
		bytes_down INTEGER NOT NULL DEFAULT 0,
		public_ip TEXT NOT NULL DEFAULT '',
		error TEXT NOT NULL DEFAULT ''
	);
	CREATE INDEX IF NOT EXISTS idx_history_started ON connection_history(started_at DESC);
	`,
}

func (s *Store) migrate() error {
	if _, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		return fmt.Errorf("create migration table: %w", err)
	}
	var version int
	_ = s.db.QueryRow(`SELECT COALESCE(MAX(version),0) FROM schema_migrations`).Scan(&version)
	for i, m := range migrations {
		v := i + 1
		if v <= version {
			continue
		}
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(m); err != nil {
			tx.Rollback()
			return fmt.Errorf("apply migration %d: %w", v, err)
		}
		if _, err := tx.Exec(`INSERT INTO schema_migrations(version, applied_at) VALUES(?,?)`, v, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// Fingerprint computes a stable identity for duplicate detection.
func Fingerprint(p *model.Profile) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s|%s|%d|%s|%s|%s|%s", p.Protocol, strings.ToLower(p.Server), p.Port, p.UUID, p.Username, p.Method, p.Transport.Type)
	if p.Protocol == model.ProtocolOpenVPN || p.Protocol == model.ProtocolOpenConnect || p.Protocol == model.ProtocolSSH {
		raw := append([]byte(nil), p.Raw...)
		h.Write(raw)
	}
	return hex.EncodeToString(h.Sum(nil))[:32]
}

// SaveProfile inserts or updates a profile and its encrypted raw payload.
func (s *Store) SaveProfile(p *model.Profile) error {
	now := time.Now().UTC()
	if p.CreatedAt.IsZero() {
		p.CreatedAt = now
	}
	p.UpdatedAt = now
	var rawEnc []byte
	if len(p.Raw) > 0 {
		var err error
		rawEnc, err = s.vault.Encrypt(p.Raw)
		if err != nil {
			return fmt.Errorf("encrypt raw configuration: %w", err)
		}
	}
	transport, _ := json.Marshal(p.Transport)
	tlsJSON, _ := json.Marshal(p.TLS)
	dnsJSON, _ := json.Marshal(p.DNS)
	routingJSON, _ := json.Marshal(p.Routing)
	tags, _ := json.Marshal(p.Tags)
	meta, _ := json.Marshal(p.Metadata)
	credKeys, _ := json.Marshal(p.CredentialKeys)
	_, err := s.db.Exec(`INSERT INTO profiles (
		id,name,description,source,source_ref,import_format,protocol,engine,server,port,username,method,uuid,
		transport_json,security,tls_json,dns_json,routing_json,local_port,favorite,group_name,tags_json,
		subscription_id,metadata_json,has_credentials,credential_keys_json,raw_format,raw_enc,fingerprint,
		user_edited,created_at,updated_at
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
	ON CONFLICT(id) DO UPDATE SET
		name=excluded.name, description=excluded.description, source=excluded.source,
		source_ref=excluded.source_ref, import_format=excluded.import_format,
		protocol=excluded.protocol, engine=excluded.engine, server=excluded.server,
		port=excluded.port, username=excluded.username, method=excluded.method,
		uuid=excluded.uuid, transport_json=excluded.transport_json, security=excluded.security,
		tls_json=excluded.tls_json, dns_json=excluded.dns_json, routing_json=excluded.routing_json,
		local_port=excluded.local_port, favorite=excluded.favorite, group_name=excluded.group_name,
		tags_json=excluded.tags_json, subscription_id=excluded.subscription_id,
		metadata_json=excluded.metadata_json, has_credentials=excluded.has_credentials,
		credential_keys_json=excluded.credential_keys_json, raw_format=excluded.raw_format,
		raw_enc=excluded.raw_enc, fingerprint=excluded.fingerprint, user_edited=excluded.user_edited,
		updated_at=excluded.updated_at`,
		p.ID, p.Name, p.Description, p.Source, p.SourceRef, p.ImportFormat, p.Protocol, p.Engine,
		p.Server, p.Port, p.Username, p.Method, p.UUID, string(transport), p.Security, string(tlsJSON),
		string(dnsJSON), string(routingJSON), p.LocalPort, boolInt(p.Favorite), p.Group, string(tags),
		p.SubscriptionID, string(meta), boolInt(p.HasCredentials), string(credKeys), p.RawFormat,
		rawEnc, Fingerprint(p), 0, p.CreatedAt.Format(time.RFC3339Nano), p.UpdatedAt.Format(time.RFC3339Nano))
	if err != nil {
		return fmt.Errorf("save profile: %w", err)
	}
	return nil
}

// UpdateProfileEditable updates only user-editable fields.
func (s *Store) UpdateProfileEditable(p *model.Profile) error {
	now := time.Now().UTC()
	tags, _ := json.Marshal(p.Tags)
	_, err := s.db.Exec(`UPDATE profiles SET name=?, description=?, favorite=?, group_name=?, tags_json=?, user_edited=1, updated_at=? WHERE id=?`,
		p.Name, p.Description, boolInt(p.Favorite), p.Group, string(tags), now.Format(time.RFC3339Nano), p.ID)
	return err
}

// GetProfile loads one profile including decrypted raw data.
func (s *Store) GetProfile(id string) (*model.Profile, error) {
	row := s.db.QueryRow(`SELECT `+profileColumns+` FROM profiles WHERE id=?`, id)
	return s.scanProfile(row)
}

// FindByFingerprint returns an existing profile with the same fingerprint.
func (s *Store) FindByFingerprint(fp string) (*model.Profile, error) {
	row := s.db.QueryRow(`SELECT `+profileColumns+` FROM profiles WHERE fingerprint=? LIMIT 1`, fp)
	return s.scanProfile(row)
}

const profileColumns = `id,name,description,source,source_ref,import_format,protocol,engine,server,port,
	username,method,uuid,transport_json,security,tls_json,dns_json,routing_json,local_port,favorite,
	group_name,tags_json,subscription_id,metadata_json,has_credentials,credential_keys_json,raw_format,
	raw_enc,created_at,updated_at`

type scanner interface {
	Scan(dest ...any) error
}

func (s *Store) scanProfile(row scanner) (*model.Profile, error) {
	var p model.Profile
	var transport, tlsJSON, dnsJSON, routingJSON, tags, meta, credKeys string
	var rawEnc []byte
	var favorite, hasCreds int
	var created, updated string
	err := row.Scan(&p.ID, &p.Name, &p.Description, &p.Source, &p.SourceRef, &p.ImportFormat,
		&p.Protocol, &p.Engine, &p.Server, &p.Port, &p.Username, &p.Method, &p.UUID, &transport,
		&p.Security, &tlsJSON, &dnsJSON, &routingJSON, &p.LocalPort, &favorite, &p.Group, &tags,
		&p.SubscriptionID, &meta, &hasCreds, &credKeys, &p.RawFormat, &rawEnc, &created, &updated)
	if err != nil {
		return nil, err
	}
	p.Favorite = favorite == 1
	p.HasCredentials = hasCreds == 1
	_ = json.Unmarshal([]byte(transport), &p.Transport)
	_ = json.Unmarshal([]byte(tlsJSON), &p.TLS)
	_ = json.Unmarshal([]byte(dnsJSON), &p.DNS)
	_ = json.Unmarshal([]byte(routingJSON), &p.Routing)
	_ = json.Unmarshal([]byte(tags), &p.Tags)
	_ = json.Unmarshal([]byte(meta), &p.Metadata)
	_ = json.Unmarshal([]byte(credKeys), &p.CredentialKeys)
	p.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	p.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
	if len(rawEnc) > 0 {
		raw, derr := s.vault.Decrypt(rawEnc)
		if derr != nil {
			return nil, fmt.Errorf("decrypt raw configuration for %s: %w", p.ID, derr)
		}
		p.Raw = raw
	}
	return &p, nil
}

// ProfileFilter narrows profile listing.
type ProfileFilter struct {
	Query          string
	Group          string
	SubscriptionID string
	FavoritesOnly  bool
	Engine         string
	Sort           string
	Limit          int
}

// ListProfiles returns profiles matching the filter.
func (s *Store) ListProfiles(f ProfileFilter) ([]*model.Profile, error) {
	q := `SELECT ` + profileColumns + ` FROM profiles WHERE 1=1`
	var args []any
	if f.Query != "" {
		q += ` AND (LOWER(name) LIKE ? OR LOWER(server) LIKE ? OR LOWER(description) LIKE ?)`
		n := "%" + strings.ToLower(f.Query) + "%"
		args = append(args, n, n, n)
	}
	if f.Group != "" {
		q += ` AND group_name=?`
		args = append(args, f.Group)
	}
	if f.SubscriptionID != "" {
		q += ` AND subscription_id=?`
		args = append(args, f.SubscriptionID)
	}
	if f.FavoritesOnly {
		q += ` AND favorite=1`
	}
	if f.Engine != "" {
		q += ` AND engine=?`
		args = append(args, f.Engine)
	}
	switch f.Sort {
	case "name":
		q += ` ORDER BY LOWER(name) ASC`
	case "server":
		q += ` ORDER BY LOWER(server) ASC`
	case "created":
		q += ` ORDER BY created_at ASC`
	default:
		q += ` ORDER BY favorite DESC, updated_at DESC`
	}
	if f.Limit > 0 {
		q += fmt.Sprintf(` LIMIT %d`, f.Limit)
	}
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*model.Profile
	for rows.Next() {
		p, err := s.scanProfile(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// DeleteProfile removes a profile and its history references are kept.
func (s *Store) DeleteProfile(id string) error {
	_, err := s.db.Exec(`DELETE FROM profiles WHERE id=?`, id)
	return err
}

// DeleteSubscriptionProfiles removes all profiles belonging to a subscription.
func (s *Store) DeleteSubscriptionProfiles(subID string) error {
	_, err := s.db.Exec(`DELETE FROM profiles WHERE subscription_id=?`, subID)
	return err
}

// ListSubscriptionProfileIDs returns profile IDs for a subscription.
func (s *Store) ListSubscriptionProfileIDs(subID string) ([]string, error) {
	rows, err := s.db.Query(`SELECT id FROM profiles WHERE subscription_id=?`, subID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// Groups returns distinct non-empty profile groups.
func (s *Store) Groups() ([]string, error) {
	rows, err := s.db.Query(`SELECT DISTINCT group_name FROM profiles WHERE group_name<>'' ORDER BY group_name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var g string
		if err := rows.Scan(&g); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// CountProfiles returns the total number of profiles.
func (s *Store) CountProfiles() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM profiles`).Scan(&n)
	return n, err
}

const sealedURLPrefix = "enc:v1:"

// sealURL encrypts subscription URLs, which frequently embed access tokens,
// before they are written to SQLite.
func (s *Store) sealURL(raw string) (string, error) {
	if strings.HasPrefix(raw, sealedURLPrefix) {
		return raw, nil
	}
	sealed, err := s.vault.Encrypt([]byte(raw))
	if err != nil {
		return "", fmt.Errorf("encrypt subscription URL: %w", err)
	}
	return sealedURLPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

func (s *Store) openURL(stored string) (string, error) {
	if !strings.HasPrefix(stored, sealedURLPrefix) {
		return stored, nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, sealedURLPrefix))
	if err != nil {
		return "", fmt.Errorf("decode subscription URL: %w", err)
	}
	plain, err := s.vault.Decrypt(raw)
	if err != nil {
		return "", fmt.Errorf("decrypt subscription URL: %w", err)
	}
	return string(plain), nil
}

// SaveSubscription upserts a subscription.
func (s *Store) SaveSubscription(sub *model.Subscription) error {
	now := time.Now().UTC()
	if sub.CreatedAt.IsZero() {
		sub.CreatedAt = now
	}
	sub.UpdatedAt = now
	urlStored, err := s.sealURL(sub.URL)
	if err != nil {
		return err
	}
	var lastUpdated any
	if sub.LastUpdated != nil {
		lastUpdated = sub.LastUpdated.UTC().Format(time.RFC3339Nano)
	}
	_, err = s.db.Exec(`INSERT INTO subscriptions (id,name,url,format,enabled,auto_update,update_interval,
		last_updated,last_error,profile_count,etag,last_modified,created_at,updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET name=excluded.name,url=excluded.url,format=excluded.format,
		enabled=excluded.enabled,auto_update=excluded.auto_update,update_interval=excluded.update_interval,
		last_updated=excluded.last_updated,last_error=excluded.last_error,profile_count=excluded.profile_count,
		etag=excluded.etag,last_modified=excluded.last_modified,updated_at=excluded.updated_at`,
		sub.ID, sub.Name, urlStored, sub.Format, boolInt(sub.Enabled), boolInt(sub.AutoUpdate),
		sub.UpdateInterval, lastUpdated, sub.LastError, sub.ProfileCount, sub.ETag, sub.LastModified,
		sub.CreatedAt.Format(time.RFC3339Nano), sub.UpdatedAt.Format(time.RFC3339Nano))
	return err
}

// GetSubscription loads one subscription.
func (s *Store) GetSubscription(id string) (*model.Subscription, error) {
	row := s.db.QueryRow(`SELECT id,name,url,format,enabled,auto_update,update_interval,last_updated,
		last_error,profile_count,etag,last_modified,created_at,updated_at FROM subscriptions WHERE id=?`, id)
	return s.scanSubscription(row)
}

// ListSubscriptions returns all subscriptions.
func (s *Store) ListSubscriptions() ([]*model.Subscription, error) {
	rows, err := s.db.Query(`SELECT id,name,url,format,enabled,auto_update,update_interval,last_updated,
		last_error,profile_count,etag,last_modified,created_at,updated_at FROM subscriptions ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*model.Subscription
	for rows.Next() {
		sub, err := s.scanSubscription(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sub)
	}
	return out, rows.Err()
}

func (s *Store) scanSubscription(row scanner) (*model.Subscription, error) {
	var sub model.Subscription
	var enabled, auto int
	var lastUpdated sql.NullString
	var created, updated string
	err := row.Scan(&sub.ID, &sub.Name, &sub.URL, &sub.Format, &enabled, &auto, &sub.UpdateInterval,
		&lastUpdated, &sub.LastError, &sub.ProfileCount, &sub.ETag, &sub.LastModified, &created, &updated)
	if err != nil {
		return nil, err
	}
	plainURL, uerr := s.openURL(sub.URL)
	if uerr != nil {
		return nil, uerr
	}
	sub.URL = plainURL
	sub.Enabled = enabled == 1
	sub.AutoUpdate = auto == 1
	if lastUpdated.Valid {
		t, _ := time.Parse(time.RFC3339Nano, lastUpdated.String)
		sub.LastUpdated = &t
	}
	sub.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	sub.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
	return &sub, nil
}

// DeleteSubscription removes a subscription and its profiles.
func (s *Store) DeleteSubscription(id string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM profiles WHERE subscription_id=?`, id); err != nil {
		tx.Rollback()
		return err
	}
	if _, err := tx.Exec(`DELETE FROM subscriptions WHERE id=?`, id); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

// GetSettings loads settings, merging defaults.
func (s *Store) GetSettings() (model.Settings, error) {
	settings := model.DefaultSettings()
	rows, err := s.db.Query(`SELECT key,value FROM settings`)
	if err != nil {
		return settings, err
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return settings, err
		}
		_ = json.Unmarshal([]byte(v), &settings)
	}
	return settings, rows.Err()
}

// SaveSettings persists the settings document.
func (s *Store) SaveSettings(settings model.Settings) error {
	data, err := json.Marshal(settings)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO settings(key,value) VALUES('app',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, string(data))
	return err
}

// AddHistory records a connection attempt.
func (s *Store) AddHistory(rec *model.ConnectionRecord) (int64, error) {
	res, err := s.db.Exec(`INSERT INTO connection_history(profile_id,profile_name,engine,server,started_at,
		bytes_up,bytes_down,public_ip,error) VALUES (?,?,?,?,?,?,?,?,?)`,
		rec.ProfileID, rec.ProfileName, rec.Engine, rec.Server, rec.StartedAt.UTC().Format(time.RFC3339Nano),
		rec.BytesUp, rec.BytesDown, rec.PublicIP, rec.Error)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// FinishHistory updates a history record.
func (s *Store) FinishHistory(id int64, ended time.Time, up, down int64, publicIP, errMsg string) error {
	_, err := s.db.Exec(`UPDATE connection_history SET ended_at=?, bytes_up=?, bytes_down=?, public_ip=?, error=? WHERE id=?`,
		ended.UTC().Format(time.RFC3339Nano), up, down, publicIP, errMsg, id)
	return err
}

// ListHistory returns recent connection history.
func (s *Store) ListHistory(limit int) ([]*model.ConnectionRecord, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.Query(`SELECT id,profile_id,profile_name,engine,server,started_at,ended_at,
		bytes_up,bytes_down,public_ip,error FROM connection_history ORDER BY started_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*model.ConnectionRecord
	for rows.Next() {
		var rec model.ConnectionRecord
		var started string
		var ended sql.NullString
		if err := rows.Scan(&rec.ID, &rec.ProfileID, &rec.ProfileName, &rec.Engine, &rec.Server,
			&started, &ended, &rec.BytesUp, &rec.BytesDown, &rec.PublicIP, &rec.Error); err != nil {
			return nil, err
		}
		rec.StartedAt, _ = time.Parse(time.RFC3339Nano, started)
		if ended.Valid {
			t, _ := time.Parse(time.RFC3339Nano, ended.String)
			rec.EndedAt = &t
		}
		out = append(out, &rec)
	}
	return out, rows.Err()
}

// ClearHistory deletes all connection history.
func (s *Store) ClearHistory() error {
	_, err := s.db.Exec(`DELETE FROM connection_history`)
	return err
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
