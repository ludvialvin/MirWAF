package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"mirwaf/internal/model"
	"mirwaf/internal/store"
)

// SettingAIMonitorEnabled adalah key settings untuk status on/off AI monitoring.
const SettingAIMonitorEnabled = "ai_monitor_enabled"

// Monitor menjalankan monitoring aktif AI secara berkala.
type Monitor struct {
	store    *store.Store
	interval time.Duration
	mu       sync.Mutex
	running  bool
	enabled  bool
	gen      int
	cancel   context.CancelFunc
	baseCtx  context.Context
	logf     func(string, ...interface{})
	lastRun  time.Time
	lastErr  string
}

// NewMonitor membuat monitor AI.
func NewMonitor(st *store.Store, interval time.Duration) *Monitor {
	if interval <= 0 {
		interval = 5 * time.Minute
	}
	return &Monitor{store: st, interval: interval, logf: log.Printf}
}

// SetBaseContext menyimpan context induk agar monitoring dapat dinyalakan/
// dimatikan berulang kali dari API tanpa bergantung pada context request.
func (m *Monitor) SetBaseContext(ctx context.Context) {
	m.mu.Lock()
	m.baseCtx = ctx
	m.mu.Unlock()
}

// Start menjalankan loop monitoring di goroutine. Bila ctx nil, memakai base
// context yang disimpan sebelumnya.
func (m *Monitor) Start(ctx context.Context) {
	m.mu.Lock()
	if m.running {
		m.mu.Unlock()
		return
	}
	if ctx == nil {
		ctx = m.baseCtx
	}
	if ctx == nil {
		ctx = context.Background()
	}
	m.baseCtx = ctx
	m.gen++
	gen := m.gen
	runCtx, cancel := context.WithCancel(ctx)
	m.cancel = cancel
	m.running = true
	m.enabled = true
	m.mu.Unlock()

	go m.loop(runCtx, gen)
}

// loop menjalankan ticker monitoring sampai context dibatalkan.
func (m *Monitor) loop(ctx context.Context, gen int) {
	ticker := time.NewTicker(m.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			m.mu.Lock()
			// Hanya reset bila belum ada sesi baru yang dimulai.
			if m.gen == gen {
				m.running = false
			}
			m.mu.Unlock()
			return
		case <-ticker.C:
			if _, err := m.RunOnce(context.Background()); err != nil {
				m.logf("[ai-monitor] error: %v", err)
			}
		}
	}
}

// Stop menghentikan loop monitoring.
func (m *Monitor) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cancel != nil {
		m.cancel()
		m.cancel = nil
	}
	// Naikkan generasi agar goroutine lama tidak menimpa status sesi baru.
	m.gen++
	m.running = false
	m.enabled = false
}

// SetEnabled menyalakan atau mematikan monitoring AI dan menyimpan
// preferensinya agar bertahan setelah restart.
func (m *Monitor) SetEnabled(enabled bool) error {
	if enabled {
		m.Start(nil)
	} else {
		m.Stop()
	}
	return m.store.SetSetting(SettingAIMonitorEnabled, strconv.FormatBool(enabled))
}

// Status mengembalikan status monitor untuk API.
func (m *Monitor) Status() map[string]interface{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	return map[string]interface{}{
		"running":    m.running,
		"enabled":    m.enabled,
		"interval":   int(m.interval.Seconds()),
		"last_run":   m.lastRun,
		"last_error": m.lastErr,
	}
}

// RunOnce melakukan satu siklus analisis: kumpulkan statistik, rujuk rule/CVE,
// minta insight dari provider AI bila tersedia, plus heuristik anomali lokal.
func (m *Monitor) RunOnce(ctx context.Context) (int, error) {
	m.mu.Lock()
	m.lastRun = time.Now()
	m.mu.Unlock()

	insights, err := m.analyze(ctx)
	if err != nil {
		m.mu.Lock()
		m.lastErr = err.Error()
		m.mu.Unlock()
		return 0, err
	}
	count := 0
	for _, in := range insights {
		if err := m.store.CreateInsight(&in); err == nil {
			count++
		}
	}
	m.mu.Lock()
	m.lastErr = ""
	m.mu.Unlock()
	return count, nil
}

// analyze menghasilkan daftar insight dari data log + provider AI.
func (m *Monitor) analyze(ctx context.Context) ([]model.AIInsight, error) {
	var out []model.AIInsight

	// 1) Heuristik lokal: lonjakan blokir per IP, rule paling sering kena.
	logs, err := m.store.QueryRequestLogs(500, "", time.Now().UTC().Add(-24*time.Hour))
	if err != nil {
		return nil, err
	}
	blockedByIP := map[string]int{}
	blockedByRule := map[string]int{}
	var total, blocked int
	for _, l := range logs {
		total++
		if l.Action == "block" || l.Action == "challenge" {
			blocked++
			blockedByIP[l.IP]++
			blockedByRule[l.RuleName]++
		}
	}
	// Anomali: IP dengan >= 20 blokir dalam 24 jam
	for ip, c := range blockedByIP {
		if c >= 20 {
			sev := "high"
			if c >= 100 {
				sev = "critical"
			}
			out = append(out, model.AIInsight{
				Kind: "anomaly", Severity: sev,
				Title:      fmt.Sprintf("Lonjakan blokir dari IP %s (%d kali/24j)", ip, c),
				Content:    fmt.Sprintf("IP %s memicu %d blokir dalam 24 jam terakhir. Pertimbangkan menambahkan ke daftar blokir permanen atau meninjau ulang aturan yang terpicu.", ip, c),
				Confidence: 0.9, Refs: ip,
			})
		}
	}
	// Rule paling sering terpicu
	type kv struct {
		k string
		v int
	}
	var kvs []kv
	for k, v := range blockedByRule {
		kvs = append(kvs, kv{k, v})
	}
	sort.Slice(kvs, func(i, j int) bool { return kvs[i].v > kvs[j].v })
	for i := 0; i < len(kvs) && i < 3; i++ {
		if kvs[i].v >= 10 {
			out = append(out, model.AIInsight{
				Kind: "rule", Severity: "medium",
				Title:      fmt.Sprintf("Aturan %s sering terpicu (%d kali)", kvs[i].k, kvs[i].v),
				Content:    fmt.Sprintf("Aturan %q terpicu %d kali dalam 24 jam. Tinjau apakah perlu tuning threshold atau penambahan aturan turunan.", kvs[i].k, kvs[i].v),
				Confidence: 0.8, Refs: kvs[i].k,
			})
		}
	}

	// 2) Bila ada provider AI, minta analisis naratif.
	provider, err := m.store.GetDefaultAIProvider()
	if err == nil && provider != nil {
		summary := buildSummary(total, blocked, blockedByIP, blockedByRule)
		client := NewClient(*provider)
		resp, err := client.Chat(ctx,
			"Kamu adalah analis keamanan WAF. Berikan analisis ringkas dalam Bahasa Indonesia: temuan utama, risiko, dan rekomendasi aksi. Format bagian: RINGKASAN, RISIKO, REKOMENDASI. Maksimal 250 kata.",
			summary)
		if err == nil && resp != "" {
			sev := "info"
			low := strings.ToLower(resp)
			if strings.Contains(low, "kritis") || strings.Contains(low, "critical") {
				sev = "high"
			}
			out = append(out, model.AIInsight{
				ProviderID: provider.ID, Model: provider.Model, Kind: "analysis", Severity: sev,
				Title: "Analisis AI atas trafik 24 jam terakhir", Content: resp,
				Confidence: 0.75, Refs: "ai-analysis",
			})
		} else if err != nil {
			m.logf("[ai-monitor] provider gagal: %v", err)
		}
	}
	return out, nil
}

func buildSummary(total, blocked int, byIP, byRule map[string]int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Statistik WAF 24 jam terakhir:\n- Total request: %d\n- Diblokir: %d\n", total, blocked)
	if total > 0 {
		fmt.Fprintf(&b, "- Persentase blokir: %.1f%%\n", float64(blocked)*100/float64(total))
	}
	fmt.Fprintf(&b, "\nTop IP pemblokir:\n")
	type kv struct {
		k string
		v int
	}
	var ips []kv
	for k, v := range byIP {
		ips = append(ips, kv{k, v})
	}
	sort.Slice(ips, func(i, j int) bool { return ips[i].v > ips[j].v })
	for i := 0; i < len(ips) && i < 5; i++ {
		fmt.Fprintf(&b, "- %s: %d blokir\n", ips[i].k, ips[i].v)
	}
	fmt.Fprintf(&b, "\nAturan paling sering terpicu:\n")
	var rs []kv
	for k, v := range byRule {
		rs = append(rs, kv{k, v})
	}
	sort.Slice(rs, func(i, j int) bool { return rs[i].v > rs[j].v })
	for i := 0; i < len(rs) && i < 5; i++ {
		fmt.Fprintf(&b, "- %s: %d\n", rs[i].k, rs[i].v)
	}
	return b.String()
}

// ---------- NVD CVE sync ----------

// SyncNVD mengambil CVE terkait kelas serangan web dari NVD API 2.0 dan
// menyimpannya ke cve_feeds. Query dibatasi agar tidak membanjiri database.
func SyncNVD(ctx context.Context, st *store.Store, keyword string, maxResults int) (int, error) {
	if maxResults <= 0 {
		maxResults = 20
	}
	u := "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=" + fmt.Sprint(maxResults)
	if keyword != "" {
		u += "&keywordSearch=" + url.QueryEscape(keyword)
	} else {
		// default: CVE terbaru yang relevan dengan serangan web (30 hari terakhir)
		end := time.Now().UTC()
		start := end.AddDate(0, 0, -30)
		u += "&pubStartDate=" + start.Format("2006-01-02T15:04:05.000") + "&pubEndDate=" + end.Format("2006-01-02T15:04:05.000")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", "MirWAF/1.0")
	client := &http.Client{Timeout: 45 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("gagal mengambil NVD: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return 0, fmt.Errorf("NVD HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return 0, err
	}
	var parsed struct {
		Vulnerabilities []struct {
			CVE struct {
				ID           string `json:"id"`
				Published    string `json:"published"`
				Descriptions []struct {
					Lang  string `json:"lang"`
					Value string `json:"value"`
				} `json:"descriptions"`
				Metrics struct {
					CVSSMetricV31 []struct {
						CVSSData struct {
							BaseScore    float64 `json:"baseScore"`
							BaseSeverity string  `json:"baseSeverity"`
						} `json:"cvssData"`
					} `json:"cvssMetricV31"`
				} `json:"metrics"`
			} `json:"cve"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return 0, fmt.Errorf("respons NVD tidak valid: %w", err)
	}
	added := 0
	for _, v := range parsed.Vulnerabilities {
		c := v.CVE
		desc := ""
		for _, d := range c.Descriptions {
			if d.Lang == "en" {
				desc = d.Value
				break
			}
		}
		sev, cvss := "unknown", 0.0
		if len(c.Metrics.CVSSMetricV31) > 0 {
			sev = strings.ToLower(c.Metrics.CVSSMetricV31[0].CVSSData.BaseSeverity)
			cvss = c.Metrics.CVSSMetricV31[0].CVSSData.BaseScore
		}
		var pub *time.Time
		if t, err := time.Parse(time.RFC3339, c.Published); err == nil {
			pub = &t
		}
		if err := st.UpsertCVEFeed(&model.CVEFeed{
			CVEID: c.ID, Summary: desc, Severity: sev, CVSS: cvss, PublishedAt: pub,
			Source: "nvd", Status: "new",
		}); err == nil {
			added++
		}
	}
	return added, nil
}
