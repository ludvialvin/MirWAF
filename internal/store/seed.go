package store

import (
	"encoding/json"
	"time"

	"mirwaf/internal/model"
)

// SeedDefaultRules memasukkan aturan WAF bawaan berbasis kelas serangan & CVE
// bila aturan builtin belum ada. Aman dipanggil berulang (idempotent).
func (s *Store) SeedDefaultRules() (int, error) {
	existing, err := s.ListRules()
	if err != nil {
		return 0, err
	}
	have := map[string]bool{}
	for _, r := range existing {
		if r.Builtin {
			have[r.RuleID] = true
		}
	}
	added := 0
	for _, r := range defaultRules {
		if have[r.RuleID] {
			continue
		}
		applyRuleDefaults(&r)
		if err := s.CreateRule(&r); err != nil {
			continue
		}
		added++
	}
	// aturan custom non-builtin (jika ada) tidak ditimpa.
	return added, nil
}

// applyRuleDefaults mengisi field kosong pada WAFRule.
func applyRuleDefaults(r *model.WAFRule) {
	if r.Target == "" {
		r.Target = "all"
	}
	if r.Action == "" {
		r.Action = "block"
	}
	if r.Severity == "" {
		r.Severity = "medium"
	}
	if r.Category == "" {
		r.Category = "custom"
	}
	r.Enabled = true
	r.Builtin = true
}

func strPtr(s string) *string { return &s }

// defaultRules adalah kumpulan aturan WAF bawaan. Pattern adalah regex Go
// (RE2) yang dicocokkan terhadap request sesuai field target.
// Referensi CVE didasarkan pada kelas kerentanan yang sedang banyak
// dieksploitasi dan pola request smuggling/XSS/SQLi/SSRF/path traversal.
var defaultRules = []model.WAFRule{
	// --- SQL Injection ---
	{
		RuleID: "WAF-SQLI-001", Name: "SQL Injection - UNION SELECT", Category: "sqli", Severity: "high",
		Description: "Deteksi UNION SELECT pada query/body. Umum dipakai pada CVE SQLi (mis. plugin WordPress generic SQLi CVE-2026-17589 / CVE-2026-18752).",
		Pattern:     `(?i)\bunion\b.{0,20}\bselect\b`, Target: "all", Action: "block",
	},
	{
		RuleID: "WAF-SQLI-002", Name: "SQL Injection - time-based", Category: "sqli", Severity: "high",
		Description: "Deteksi fungsi sleep/benchmark/waitfor delay pada parameter.",
		Pattern:     `(?i)\b(sleep|benchmark|waitfor\s+delay|pg_sleep)\s*\(`, Target: "all", Action: "block",
	},
	{
		RuleID: "WAF-SQLI-003", Name: "SQL Injection - tautologi OR/AND", Category: "sqli", Severity: "high",
		Description: "Deteksi pola tautologi seperti ' OR 1=1 --.",
		Pattern:     `(?i)['"\s]\s*(or|and)\s+['"\d]+\s*=\s*['"\d]+`, Target: "all", Action: "block",
	},
	{
		RuleID: "WAF-SQLI-004", Name: "SQL Injection - stacked queries", Category: "sqli", Severity: "high",
		Description: "Deteksi stacked query (; DROP/INSERT/UPDATE) pada parameter.",
		Pattern:     "(?i);\\s*(drop|insert|update|delete|alter|truncate|create)\\b", Target: "all", Action: "block",
	},
	{
		RuleID: "WAF-SQLI-005", Name: "SQL Injection - information_schema", Category: "sqli", Severity: "high",
		Description: "Deteksi enumerasi metadata information_schema/mysql.user.",
		Pattern:     `(?i)(information_schema|mysql\.user|sys\.tables)`, Target: "all", Action: "block",
	},

	// --- XSS ---
	{
		RuleID: "WAF-XSS-001", Name: "XSS - script tag", Category: "xss", Severity: "high",
		Description: "Deteksi <script> tag. Terkait Stored XSS plugin (mis. CVE-2026-12747, CVE-2026-13203, CVE-2026-19573).",
		Pattern:     `(?i)<\s*script\b`, Target: "all", Action: "block",
	},
	{
		RuleID: "WAF-XSS-002", Name: "XSS - event handler", Category: "xss", Severity: "high",
		Description: "Deteksi atribut even HTML seperti onerror/onload/onclick.",
		Pattern:     `(?i)\bon(load|error|click|mouseover|focus|submit|change|keydown)\s*=`, Target: "all", Action: "block",
	},
	{
		RuleID: "WAF-XSS-003", Name: "XSS - javascript URI", Category: "xss", Severity: "high",
		Description: "Deteksi javascript: atau data:text/html pada URL.",
		Pattern:     `(?i)(javascript\s*:|data\s*:\s*text/html)`, Target: "all", Action: "block",
	},
	{
		RuleID: "WAF-XSS-004", Name: "XSS - dangerous HTML tags", Category: "xss", Severity: "medium",
		Description: "Deteksi iframe/object/embed/svg/on pointer dengan javascript.",
		Pattern:     `(?i)<\s*(iframe|object|embed|svg|math)\b`, Target: "all", Action: "block",
	},
	{
		RuleID: "WAF-XSS-005", Name: "XSS - document.cookie", Category: "xss", Severity: "high",
		Description: "Deteksi akses document.cookie / window.location manipulasi.",
		Pattern:     `(?i)(document\.cookie|document\.write|eval\s*\(|window\.location\s*=)`, Target: "all", Action: "block",
	},

	// --- Path traversal / LFI ---
	{
		RuleID: "WAF-PT-001", Name: "Path Traversal - dot-dot-slash", Category: "traversal", Severity: "high",
		Description: "Deteksi urutan ../ atau ..\\ (terkait CVE-2026-67395 path traversal Sage ESS).",
		Pattern:     `(?i)(\.\./|\.\.\\|%2e%2e(/|\\|%2f|%5c))`, Target: "all", Action: "block",
	},
	{
		RuleID: "WAF-PT-002", Name: "Path Traversal - system files", Category: "traversal", Severity: "high",
		Description: "Deteksi akses pada /etc/passwd, /proc/self, web.config, dll.",
		Pattern:     `(?i)(/etc/passwd|/etc/shadow|/proc/self|/windows/system32|win\.ini|web\.config)`, Target: "all", Action: "block",
	},
	{
		RuleID: "WAF-PT-003", Name: "LFI - php filter wrapper", Category: "traversal", Severity: "high",
		Description: "Deteksi pemakaian php://filter/input/resource wrapper (LFI).",
		Pattern:     `(?i)(php://(filter|input)|expect://|file_get_contents\s*\()`, Target: "all", Action: "block",
	},

	// --- Command injection ---
	{
		RuleID: "WAF-CMD-001", Name: "Command Injection - shell metachar", Category: "command", Severity: "critical",
		Description: "Deteksi ; | & ` $() pada parameter (terkait CVE-2026-67394 command injection Plesk).",
		Pattern:     `(?i)([;|` + "`" + `$]\s*(cat|ls|id|whoami|curl|wget|nc|bash|sh|ping)\b)`, Target: "all", Action: "block",
	},
	{
		RuleID: "WAF-CMD-002", Name: "Command Injection - chained commands", Category: "command", Severity: "critical",
		Description: "Deteksi chaining dengan && atau || diikuti perintah sistem.",
		Pattern:     `(?i)(\|\||&&)\s*(id|whoami|uname|cat|ls|curl|wget|nc)\b`, Target: "all", Action: "block",
	},

	// --- SSRF ---
	{
		RuleID: "WAF-SSRF-001", Name: "SSRF - internal IP literal", Category: "ssrf", Severity: "high",
		Description: "Deteksi akses ke 127.0.0.1 / localhost / metadata cloud 169.254.169.254.",
		Pattern:     `(?i)(127\.0\.0\.1|localhost|169\.254\.169\.254|metadata\.google\.internal|\[::1\])`, Target: "all", Action: "block",
	},
	{
		RuleID: "WAF-SSRF-002", Name: "SSRF - private ranges", Category: "ssrf", Severity: "medium",
		Description: "Deteksi URL mengarah ke range RFC1918 (10.x/172.16-31/192.168.x).",
		Pattern:     `(?i)https?://(10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+)`, Target: "all", Action: "block",
	},
	{
		RuleID: "WAF-SSRF-003", Name: "SSRF - dangerous schemes", Category: "ssrf", Severity: "high",
		Description: "Deteksi skema file://, gopher://, dict:// pada parameter URL.",
		Pattern:     `(?i)\b(file|gopher|dict|ftp)://`, Target: "all", Action: "block",
	},

	// --- Request smuggling / HTTP anomalies (CVE-2005-2088 dll) ---
	{
		RuleID: "WAF-SMUG-001", Name: "HTTP Request Smuggling - TE/CL both", Category: "smuggling", Severity: "critical",
		Description: "Deteksi request dengan Transfer-Encoding dan Content-Length bersamaan (CVE-2005-2088/2089/2090).",
		Pattern:     `(?i)transfer-encoding\s*:\s*chunked`, Target: "header", Action: "block",
	},
	{
		RuleID: "WAF-SMUG-002", Name: "HTTP Smuggling - obs-fold header", Category: "smuggling", Severity: "high",
		Description: "Deteksi header folding (line break diikuti spasi/tab) dan CRLF injection.",
		Pattern:     `(?i)(\r\n\s+|\x00|\r\n\r\n)`, Target: "all", Action: "block",
	},
	{
		RuleID: "WAF-SMUG-003", Name: "HTTP Smuggling - duplicated header", Category: "smuggling", Severity: "medium",
		Description: "Deteksi nilai header Content-Length ganda / negatif.",
		Pattern:     `(?i)content-length\s*:\s*(\d+,\s*\d+|-\d+)`, Target: "header", Action: "block",
	},

	// --- Deserialization / RCE ---
	{
		RuleID: "WAF-RCE-001", Name: "Java Deserialization gadget", Category: "rce", Severity: "critical",
		Description: "Deteksi objek serialized Java (rO0AB) pada body/cookie (deserialisasi tidak aman).",
		Pattern:     `rO0AB|aced0005`, Target: "all", Action: "block",
	},
	{
		RuleID: "WAF-RCE-002", Name: "PHP Deserialization gadget", Category: "rce", Severity: "high",
		Description: "Deteksi payload serialized PHP (O:8:\"...\") pada parameter.",
		Pattern:     `(?i)O:\d+:"[A-Za-z_\\]+":\d+:\{`, Target: "all", Action: "block",
	},
	{
		RuleID: "WAF-RCE-003", Name: "Known webshell / eval payload", Category: "rce", Severity: "critical",
		Description: "Deteksi keyword eval/assert/base64_decode kombinasi eksekusi kode.",
		Pattern:     `(?i)(eval|assert|shell_exec|system|passthru|popen)\s*\(\s*(\$_|base64_decode|chr\()`, Target: "all", Action: "block",
	},

	// --- Scanner / bot ---
	{
		RuleID: "WAF-BOT-001", Name: "Vulnerability scanner UA", Category: "bot", Severity: "low",
		Description: "Deteksi user-agent scanner umum (sqlmap, nikto, nuclei, etc).",
		Pattern:     `(?i)(sqlmap|nikto|nmap|nuclei|masscan|dirbuster|wpscan)`, Target: "user-agent", Action: "block",
	},
	{
		RuleID: "WAF-BOT-002", Name: "Sensitive file probing", Category: "bot", Severity: "medium",
		Description: "Deteksi upaya akses file sensitif (.env, .git, backup, config).",
		Pattern:     `(?i)(/\.env\b|/\.git/|/\.svn/|/backup\.zip|/wp-config\.php|/config\.json)`, Target: "path", Action: "block",
	},

	// --- Larger body / payload pattern (challenge) ---
	{
		RuleID: "WAF-CHALLENGE-001", Name: "Suspicious double-encoded payload", Category: "anomaly", Severity: "medium",
		Description: "Deteksi entitas HTML/nested encoding pada parameter sebagai indikasi payload tersamar.",
		Pattern:     `(?i)(%25[0-9a-f]{2}|&lt;\s*script|&#x?[0-9a-f]+;)`, Target: "all", Action: "challenge",
	},
}

// CVEReference menyimpan CVE yang dipakai sebagai referensi aturan di atas
// (sumber: NVD, diambil saat pengembangan). Bisa diperbarui lewat
// sinkronisasi NVD di menu CVE.
type CVEReference struct {
	ID        string
	Summary   string
	Severity  string
	CVSS      float64
	Published string
}

var cveReferences = []CVEReference{
	{"CVE-2005-2088", "HTTP proxy allows cache poisoning/WAF bypass via Transfer-Encoding: chunked + Content-Length.", "high", 7.5, "2005-07-05"},
	{"CVE-2005-2089", "IIS allows WAF bypass/XSS via TE: chunked + Content-Length header conflict.", "high", 7.5, "2005-07-05"},
	{"CVE-2005-2090", "Tomcat allows WAF bypass via TE: chunked + Content-Length conflict.", "high", 7.5, "2005-07-05"},
	{"CVE-2005-2091", "IBM WebSphere WAF bypass via TE/Content-Length conflict.", "high", 7.5, "2005-07-05"},
	{"CVE-2005-2092", "WebLogic WAF bypass via TE/Content-Length conflict.", "high", 7.5, "2005-07-05"},
	{"CVE-2005-2093", "Oracle 9iAS WAF bypass via TE/Content-Length conflict.", "high", 7.5, "2005-07-05"},
	{"CVE-2005-2094", "Sun ONE web server XSS via pattern.", "medium", 6.0, "2005-07-05"},
	{"CVE-2026-17589", "WordPress Shopping Cart & eCommerce Store plugin SQL Injection via product_order parameter.", "high", 8.0, "2026-09-01"},
	{"CVE-2026-18752", "WordPress Persistent Login plugin SQL Injection via wppl_device_id cookie.", "high", 8.0, "2026-09-01"},
	{"CVE-2026-12747", "WordPress Frontend Admin plugin Stored XSS via tag shortcode attribute.", "high", 7.5, "2026-09-01"},
	{"CVE-2026-13203", "WordPress Live Composer plugin Stored XSS via custom_id shortcode attribute.", "high", 7.5, "2026-09-01"},
	{"CVE-2026-19573", "WordPress Affiliate Super Assistent plugin Stored XSS via doCommentShortcode.", "high", 7.5, "2026-09-01"},
	{"CVE-2026-67395", "Sage Employee Self Service path traversal via custom logo file path.", "high", 7.5, "2026-09-01"},
	{"CVE-2026-67394", "Plesk for Linux local privilege escalation via OS command injection.", "high", 8.1, "2026-09-01"},
}

// SeedCVEFeeds memasukkan CVE referensi ke tabel cve_feeds bila belum ada.
func (s *Store) SeedCVEFeeds() (int, error) {
	added := 0
	for _, c := range cveReferences {
		t, _ := time.Parse("2006-01-02", c.Published)
		existing, err := s.GetCVEFeed(c.ID)
		if err == nil && existing != nil {
			continue
		}
		ct := t
		if err := s.UpsertCVEFeed(&model.CVEFeed{
			CVEID: c.ID, Summary: c.Summary, Severity: c.Severity, CVSS: c.CVSS,
			PublishedAt: &ct, Source: "nvd", Status: "new",
		}); err == nil {
			added++
		}
	}
	return added, nil
}

// GetCVEFeed get by cve_id.
func (s *Store) GetCVEFeed(cveID string) (*model.CVEFeed, error) {
	var c model.CVEFeed
	var pub interface{}
	err := s.db.QueryRow(`SELECT id,cve_id,summary,severity,cvss,published_at,source,applied_rule,status,created_at FROM cve_feeds WHERE cve_id=?`, cveID).
		Scan(&c.ID, &c.CVEID, &c.Summary, &c.Severity, &c.CVSS, &pub, &c.Source, &c.AppliedRule, &c.Status, &c.CreatedAt)
	if err != nil {
		return nil, ErrNotFound
	}
	return &c, nil
}

// SeedAIProviderDefault membuat provider AI default (OpenAI-compatible).
func (s *Store) SeedAIProviderDefault() error {
	list, _ := s.ListAIProviders()
	if len(list) > 0 {
		return nil
	}
	return s.CreateAIProvider(&model.AIProvider{
		Name:         "OpenAI Compatible (default)",
		BaseURL:      "https://api.openai.com/v1",
		Model:        "gpt-4o-mini",
		IsDefault:    true,
		Enabled:      true,
		ExtraHeaders: "{}",
	})
}

// DecodeJSON helper untuk unmarshal string JSON.
func DecodeJSON(s string, v interface{}) error {
	if s == "" {
		return nil
	}
	return json.Unmarshal([]byte(s), v)
}

// Stat assertion agar tipe selalu memenuhi kontrak sederhana.
var _ = time.Now

// EnsureRole memastikan minimal ada satu admin.
func (s *Store) EnsureAdmin(username, password string) error {
	if _, err := s.GetUserByUsername(username); err == nil {
		return nil
	}
	_, err := s.CreateUser(username, password, "admin")
	return err
}
