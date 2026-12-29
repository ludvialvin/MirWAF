// Package store membungkus akses SQLite untuk seluruh data aplikasi WAF.
package store

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

// Store adalah handle database aplikasi.
type Store struct {
	db   *sql.DB
	mu   sync.RWMutex
	path string
	box  *SecretBox
}

// Open membuka (atau membuat) database SQLite di path yang diberikan.
func Open(path string) (*Store, error) {
	if err := applyPendingRestore(path); err != nil {
		return nil, fmt.Errorf("restore database: %w", err)
	}
	dsn := fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)", path)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db, path: path}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	// Master key untuk enkripsi at-rest berada di direktori data yang sama.
	master, err := LoadOrCreateMasterKey(path + ".master.key")
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("master key: %w", err)
	}
	box, err := NewSecretBox(master)
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("secret box: %w", err)
	}
	s.box = box
	return s, nil
}

// Close menutup koneksi database.
func (s *Store) Close() error { return s.db.Close() }

// DB mengembalikan handle SQL mentah (untuk query lanjutan).
func (s *Store) DB() *sql.DB { return s.db }

func (s *Store) migrate() error {
	schema := []string{
		`CREATE TABLE IF NOT EXISTS users (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username TEXT UNIQUE NOT NULL,
			password_hash TEXT NOT NULL,
			role TEXT NOT NULL DEFAULT 'admin',
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS settings (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL,
			updated_at DATETIME NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS sites (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL,
			domain TEXT NOT NULL,
			upstreams TEXT NOT NULL DEFAULT '[]',
			ssl_enabled INTEGER NOT NULL DEFAULT 0,
			ssl_cert_id INTEGER,
			force_https INTEGER NOT NULL DEFAULT 0,
			waf_mode TEXT NOT NULL DEFAULT 'block',
			cf_enabled INTEGER NOT NULL DEFAULT 0,
			cf_token TEXT NOT NULL DEFAULT '',
			cf_zone_id TEXT NOT NULL DEFAULT '',
			cf_zone_name TEXT NOT NULL DEFAULT '',
			cf_proxied INTEGER NOT NULL DEFAULT 1,
			cf_settings TEXT NOT NULL DEFAULT '{}',
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL
		)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_sites_domain ON sites(domain)`,
		`CREATE TABLE IF NOT EXISTS certificates (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL,
			domains TEXT NOT NULL,           -- comma separated
			cert_pem TEXT NOT NULL,
			key_pem TEXT NOT NULL,
			issuer TEXT NOT NULL DEFAULT 'custom',
			not_before DATETIME,
			not_after DATETIME,
			auto_renew INTEGER NOT NULL DEFAULT 0,
			acme_account_id INTEGER,
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS acme_accounts (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL,
			email TEXT NOT NULL,
			provider TEXT NOT NULL DEFAULT 'letsencrypt',
			directory_url TEXT NOT NULL,
			account_key TEXT NOT NULL DEFAULT '',
			registered INTEGER NOT NULL DEFAULT 0,
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS waf_rules (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			rule_id TEXT NOT NULL,
			name TEXT NOT NULL,
			category TEXT NOT NULL DEFAULT 'custom',
			cve_id TEXT NOT NULL DEFAULT '',
			description TEXT NOT NULL DEFAULT '',
			pattern TEXT NOT NULL,
			target TEXT NOT NULL DEFAULT 'all',   -- all|path|query|body|header|user-agent
			method TEXT NOT NULL DEFAULT '',
			action TEXT NOT NULL DEFAULT 'block',  -- block|log|challenge
			severity TEXT NOT NULL DEFAULT 'medium',
			enabled INTEGER NOT NULL DEFAULT 1,
			builtin INTEGER NOT NULL DEFAULT 0,
			updated_at DATETIME NOT NULL,
			created_at DATETIME NOT NULL
		)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_waf_rule_id ON waf_rules(rule_id)`,
		`CREATE TABLE IF NOT EXISTS ip_rules (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			ip TEXT NOT NULL,
			list_type TEXT NOT NULL DEFAULT 'block',  -- block|allow
			reason TEXT NOT NULL DEFAULT '',
			expires_at DATETIME,
			created_at DATETIME NOT NULL
		)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_ip_rules_ip ON ip_rules(ip, list_type)`,
		`CREATE TABLE IF NOT EXISTS requests_log (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			site_id INTEGER,
			domain TEXT NOT NULL DEFAULT '',
			ip TEXT NOT NULL DEFAULT '',
			method TEXT NOT NULL DEFAULT '',
			path TEXT NOT NULL DEFAULT '',
			status INTEGER NOT NULL DEFAULT 0,
			action TEXT NOT NULL DEFAULT 'allow',
			rule_id TEXT NOT NULL DEFAULT '',
			rule_name TEXT NOT NULL DEFAULT '',
			severity TEXT NOT NULL DEFAULT '',
			country TEXT NOT NULL DEFAULT '',
			user_agent TEXT NOT NULL DEFAULT '',
			latency_ms INTEGER NOT NULL DEFAULT 0,
			created_at DATETIME NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_requests_created ON requests_log(created_at)`,
		// Override aturan WAF per situs: baris ada berarti aturan dimatikan
		// khusus untuk situs tersebut.
		`CREATE TABLE IF NOT EXISTS site_rule_overrides (
			site_id INTEGER NOT NULL,
			rule_id TEXT NOT NULL,
			updated_at DATETIME NOT NULL,
			PRIMARY KEY (site_id, rule_id)
		)`,
		// Pengaturan keamanan tambahan per situs (security headers, CSP,
		// HSTS, maintenance mode).
		`CREATE TABLE IF NOT EXISTS site_settings (
			site_id INTEGER PRIMARY KEY,
			settings TEXT NOT NULL DEFAULT '{}',
			updated_at DATETIME NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS ai_providers (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL,
			base_url TEXT NOT NULL,
			api_key TEXT NOT NULL DEFAULT '',
			model TEXT NOT NULL DEFAULT '',
			is_default INTEGER NOT NULL DEFAULT 0,
			enabled INTEGER NOT NULL DEFAULT 1,
			extra_headers TEXT NOT NULL DEFAULT '{}',
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS ai_insights (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			provider_id INTEGER,
			model TEXT NOT NULL DEFAULT '',
			kind TEXT NOT NULL DEFAULT 'insight',
			severity TEXT NOT NULL DEFAULT 'info',
			title TEXT NOT NULL DEFAULT '',
			content TEXT NOT NULL DEFAULT '',
			confidence REAL NOT NULL DEFAULT 0,
			refs TEXT NOT NULL DEFAULT '',
			acknowledged INTEGER NOT NULL DEFAULT 0,
			created_at DATETIME NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS cve_feeds (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			cve_id TEXT NOT NULL,
			summary TEXT NOT NULL DEFAULT '',
			severity TEXT NOT NULL DEFAULT '',
			cvss REAL NOT NULL DEFAULT 0,
			published_at DATETIME,
			source TEXT NOT NULL DEFAULT 'nvd',
			applied_rule TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'new', -- new|ack|ignored|applied
			created_at DATETIME NOT NULL
		)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_cve_feed_id ON cve_feeds(cve_id)`,
		`CREATE TABLE IF NOT EXISTS ai_reports (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			kind TEXT NOT NULL DEFAULT 'interval',
			period_start DATETIME NOT NULL,
			period_end DATETIME NOT NULL,
			status TEXT NOT NULL DEFAULT 'ready',
			severity TEXT NOT NULL DEFAULT 'info',
			title TEXT NOT NULL DEFAULT '',
			summary TEXT NOT NULL DEFAULT '',
			content_json TEXT NOT NULL DEFAULT '{}',
			provider_id INTEGER NOT NULL DEFAULT 0,
			model TEXT NOT NULL DEFAULT '',
			created_at DATETIME NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_ai_reports_created ON ai_reports(created_at)`,
		`CREATE TABLE IF NOT EXISTS agent_actions (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			report_id INTEGER NOT NULL DEFAULT 0,
			site_id INTEGER NOT NULL DEFAULT 0,
			kind TEXT NOT NULL DEFAULT '',
			title TEXT NOT NULL DEFAULT '',
			detail TEXT NOT NULL DEFAULT '',
			params TEXT NOT NULL DEFAULT '{}',
			status TEXT NOT NULL DEFAULT 'pending', -- pending|approved|rejected|failed
			result TEXT NOT NULL DEFAULT '',
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_agent_actions_status ON agent_actions(status)`,
		`CREATE TABLE IF NOT EXISTS chat_history (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			site_id INTEGER NOT NULL DEFAULT 0,
			username TEXT NOT NULL DEFAULT '',
			role TEXT NOT NULL DEFAULT 'user', -- user|assistant
			content TEXT NOT NULL DEFAULT '',
			created_at DATETIME NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_chat_history_site ON chat_history(site_id, username, id)`,
	}
	for _, stmt := range schema {
		if _, err := s.db.Exec(stmt); err != nil {
			return fmt.Errorf("migrate: %w", err)
		}
	}
	return nil
}

// now mengembalikan waktu UTC untuk penyimpanan.
func now() time.Time { return time.Now().UTC() }

// EnsureDataDir memastikan direktori data ada (dipakai main).
func EnsureDataDir(dir string) string {
	if dir == "" {
		dir = "./data"
	}
	return filepath.Clean(dir)
}
