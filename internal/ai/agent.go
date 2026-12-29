package ai

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"time"

	"mirwaf/internal/model"
	"mirwaf/internal/store"
)

// Setting values untuk konfigurasi agen (disimpan di tabel settings).
const (
	SettingAgentRetentionDays = "ai_agent_retention_days"
	SettingAgentAutoActions   = "ai_agent_auto_actions"
	SettingAgentEnabled       = "ai_agent_enabled"
	SettingAgentInterval      = "ai_agent_interval"
	// SettingAgentAutoBlockIP mengaktifkan pemblokiran IP sementara otomatis
	// (default nonaktif) untuk IP yang memicu blokir berulang.
	SettingAgentAutoBlockIP = "ai_agent_auto_block_ip"
	// SettingAgentAutoBlockMinutes mengatur masa berlaku blokir IP (menit).
	SettingAgentAutoBlockMinutes = "ai_agent_auto_block_minutes"
	// SettingAgentReportSchedule mengatur jadwal laporan berkala:
	// "" / "off" (tidak ada), "daily", "weekly", atau "monthly".
	SettingAgentReportSchedule = "ai_agent_report_schedule"
	// SettingAgentScheduleLast menyimpan waktu laporan berkala terakhir.
	SettingAgentScheduleLast = "ai_agent_schedule_last"
)

// ApplyAgentSettings membaca override interval/retensi/auto-action dari tabel
// settings dan menimpakan nilainya ke cfg bila valid.
func ApplyAgentSettings(st *store.Store, cfg *AgentConfig) {
	if st == nil || cfg == nil {
		return
	}
	if v, err := st.GetSetting(SettingAgentInterval); err == nil {
		if n, perr := strconv.Atoi(strings.TrimSpace(v)); perr == nil && n > 0 {
			cfg.Interval = time.Duration(n) * time.Second
		}
	}
	if v, err := st.GetSetting(SettingAgentRetentionDays); err == nil {
		if n, perr := strconv.Atoi(strings.TrimSpace(v)); perr == nil && n > 0 {
			cfg.RetentionDays = n
		}
	}
	if v, err := st.GetSetting(SettingAgentAutoActions); err == nil {
		if b, perr := strconv.ParseBool(strings.TrimSpace(v)); perr == nil {
			cfg.AutoActions = b
		}
	}
	if v, err := st.GetSetting(SettingAgentAutoBlockIP); err == nil {
		if b, perr := strconv.ParseBool(strings.TrimSpace(v)); perr == nil {
			cfg.AutoBlockIP = b
		}
	}
	if v, err := st.GetSetting(SettingAgentAutoBlockMinutes); err == nil {
		if n, perr := strconv.Atoi(strings.TrimSpace(v)); perr == nil && n > 0 {
			cfg.AutoBlockMinutes = n
		}
	}
	if v, err := st.GetSetting(SettingAgentReportSchedule); err == nil {
		cfg.ReportSchedule = normalizeSchedule(v)
	}
}

// normalizeSchedule menormalkan nama jadwal laporan yang dikenal.
func normalizeSchedule(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "daily", "harian":
		return "daily"
	case "weekly", "mingguan":
		return "weekly"
	case "monthly", "bulanan":
		return "monthly"
	default:
		return ""
	}
}

// scheduleDuration mengembalikan jeda antar laporan terjadwal.
func scheduleDuration(schedule string) time.Duration {
	switch normalizeSchedule(schedule) {
	case "daily":
		return 24 * time.Hour
	case "weekly":
		return 7 * 24 * time.Hour
	case "monthly":
		return 30 * 24 * time.Hour
	}
	return 0
}

const (
	defaultAgentRetentionDays = 90
	agentMaxActionsPerReport  = 5
	// blockedIPProposalThreshold adalah jumlah blokir minimal sebelum agen
	// mengusulkan pemblokiran IP.
	blockedIPProposalThreshold = 20
)

// AgentConfig mengatur perilaku agen.
type AgentConfig struct {
	Interval      time.Duration
	RetentionDays int
	// AutoActions=true berarti agen boleh menjalankan aksi yang aman tanpa
	// persetujuan. Default false: semua aksi hanya usulan (pending).
	AutoActions bool
	// AutoBlockIP=true memblokir IP sementara secara otomatis saat ambang
	// terlampaui. Default false (hanya usulan).
	AutoBlockIP bool
	// AutoBlockMinutes adalah masa berlaku blokir IP otomatis (menit).
	AutoBlockMinutes int
	// ReportSchedule adalah jadwal laporan berkala (daily/weekly/monthly).
	ReportSchedule string
	Analyzer       AnalyzerConfig
}

// OperationsAgent menjalankan siklus pemantauan: collector → analyzer → AI →
// laporan → usulan aksi. Aksi tidak pernah dijalankan otomatis kecuali
// AutoActions diaktifkan secara eksplisit.
type OperationsAgent struct {
	store     *store.Store
	collector *MetricsCollector
	cfg       AgentConfig
	logf      func(string, ...interface{})
	// executor menjalankan aksi yang disetujui (disetel oleh API server).
	// Bila nil, aksi hanya tersimpan sebagai usulan pending.
	executor func(*model.AgentAction) (string, error)

	mu         sync.Mutex
	running    bool
	enabled    bool
	lastRun    time.Time
	lastErr    string
	lastReport int64
	nextRun    time.Time
	gen        int
	cancel     context.CancelFunc
	baseCtx    context.Context
	triggerNow chan struct{}
}

// SetExecutor memasang fungsi eksekusi aksi. Dipanggil API server agar agen
// dapat menjalankan aksi secara otomatis hanya ketika AutoActions=true.
func (a *OperationsAgent) SetExecutor(fn func(*model.AgentAction) (string, error)) {
	a.mu.Lock()
	a.executor = fn
	a.mu.Unlock()
}

// NewOperationsAgent membuat agen operasional.
func NewOperationsAgent(st *store.Store, cfg AgentConfig) *OperationsAgent {
	if cfg.Interval <= 0 {
		cfg.Interval = 5 * time.Minute
	}
	if cfg.RetentionDays <= 0 {
		cfg.RetentionDays = defaultAgentRetentionDays
	}
	return &OperationsAgent{
		store:      st,
		collector:  NewMetricsCollector(),
		cfg:        cfg,
		logf:       log.Printf,
		triggerNow: make(chan struct{}, 1),
	}
}

// Collector mengembalikan kolektor metrik untuk dipasang ke proxy.
func (a *OperationsAgent) Collector() *MetricsCollector { return a.collector }

// Config mengembalikan konfigurasi agen saat ini.
func (a *OperationsAgent) Config() AgentConfig {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cfg
}

// SetConfig memperbarui konfigurasi agen (mis. interval dari settings).
func (a *OperationsAgent) SetConfig(cfg AgentConfig) {
	if cfg.Interval <= 0 {
		cfg.Interval = 5 * time.Minute
	}
	if cfg.RetentionDays <= 0 {
		cfg.RetentionDays = defaultAgentRetentionDays
	}
	a.mu.Lock()
	a.cfg = cfg
	a.mu.Unlock()
}

// ReloadSettings membaca ulang setting agen dari database dan menerapkannya
// ke konfigurasi aktif (tanpa restart).
func (a *OperationsAgent) ReloadSettings() {
	if a == nil || a.store == nil {
		return
	}
	a.mu.Lock()
	cfg := a.cfg
	a.mu.Unlock()
	ApplyAgentSettings(a.store, &cfg)
	a.SetConfig(cfg)
}

// SetBaseContext menyimpan context induk.
func (a *OperationsAgent) SetBaseContext(ctx context.Context) {
	a.mu.Lock()
	a.baseCtx = ctx
	a.mu.Unlock()
}

// Start menjalankan loop agen.
func (a *OperationsAgent) Start(ctx context.Context) {
	a.mu.Lock()
	if a.running {
		a.mu.Unlock()
		return
	}
	if ctx == nil {
		ctx = a.baseCtx
	}
	if ctx == nil {
		ctx = context.Background()
	}
	a.baseCtx = ctx
	a.gen++
	gen := a.gen
	runCtx, cancel := context.WithCancel(ctx)
	a.cancel = cancel
	a.running = true
	a.enabled = true
	a.mu.Unlock()

	go a.loop(runCtx, gen)
}

func (a *OperationsAgent) loop(ctx context.Context, gen int) {
	for {
		a.mu.Lock()
		interval := a.cfg.Interval
		a.nextRun = time.Now().Add(interval)
		a.mu.Unlock()
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			a.mu.Lock()
			if a.gen == gen {
				a.running = false
				a.enabled = false
			}
			a.mu.Unlock()
			return
		case <-a.triggerNow:
			timer.Stop()
		case <-timer.C:
			if _, err := a.RunOnce(context.Background(), "interval"); err != nil {
				a.logf("[ai-agent] error: %v", err)
			}
			a.maybeRunScheduledReport()
		}
	}
}

// maybeRunScheduledReport menjalankan laporan berkala (harian/mingguan/
// bulanan) bila jadwal diatur dan jedanya sudah lewat. Dipanggil setelah
// siklus interval selesai.
func (a *OperationsAgent) maybeRunScheduledReport() {
	a.mu.Lock()
	schedule := a.cfg.ReportSchedule
	a.mu.Unlock()
	every := scheduleDuration(schedule)
	if every <= 0 {
		return
	}
	last := time.Time{}
	if v, err := a.store.GetSetting(SettingAgentScheduleLast); err == nil && strings.TrimSpace(v) != "" {
		if t, perr := time.Parse(time.RFC3339, strings.TrimSpace(v)); perr == nil {
			last = t
		}
	}
	now := time.Now().UTC()
	if !last.IsZero() && now.Sub(last) < every {
		return
	}
	if _, err := a.RunOnce(context.Background(), schedule); err != nil {
		a.logf("[ai-agent] laporan %s gagal: %v", schedule, err)
		return
	}
	if err := a.store.SetSetting(SettingAgentScheduleLast, now.Format(time.RFC3339)); err != nil {
		a.logf("[ai-agent] gagal menyimpan jadwal laporan: %v", err)
	}
}

// Stop menghentikan loop agen.
func (a *OperationsAgent) Stop() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cancel != nil {
		a.cancel()
		a.cancel = nil
	}
	a.gen++
	a.running = false
	a.enabled = false
}

// SetEnabled menyalakan/mematikan agen dan menyimpan preferensinya.
func (a *OperationsAgent) SetEnabled(enabled bool) error {
	if enabled {
		a.Start(nil)
	} else {
		a.Stop()
	}
	return a.store.SetSetting(SettingAgentEnabled, fmt.Sprintf("%t", enabled))
}

// TriggerNow meminta loop segera menjalankan siklus (bila agen aktif).
func (a *OperationsAgent) TriggerNow() {
	select {
	case a.triggerNow <- struct{}{}:
	default:
	}
}

// Status mengembalikan status agen untuk API.
func (a *OperationsAgent) Status() map[string]interface{} {
	a.mu.Lock()
	defer a.mu.Unlock()
	return map[string]interface{}{
		"running":            a.running,
		"enabled":            a.enabled,
		"interval":           int(a.cfg.Interval.Seconds()),
		"retention_days":     a.cfg.RetentionDays,
		"auto_actions":       a.cfg.AutoActions,
		"auto_block_ip":      a.cfg.AutoBlockIP,
		"auto_block_minutes": a.cfg.AutoBlockMinutes,
		"report_schedule":    a.cfg.ReportSchedule,
		"last_run":           a.lastRun,
		"last_error":         a.lastErr,
		"last_report_id":     a.lastReport,
		"next_run":           a.nextRun,
	}
}

// ReportContent adalah struktur JSON yang disimpan di laporan.
type ReportContent struct {
	Metrics   MetricsSnapshot  `json:"metrics"`
	Findings  []Finding        `json:"findings"`
	Narrative string           `json:"narrative"`
	Actions   []ActionProposal `json:"actions"`
	Language  string           `json:"language,omitempty"`
}

// ActionProposal adalah usulan tindakan yang dibuat agen.
type ActionProposal struct {
	Kind   string                 `json:"kind"` // ip_block|waf_mode|rule_disable
	SiteID int64                  `json:"site_id,omitempty"`
	Title  string                 `json:"title"`
	Detail string                 `json:"detail"`
	Params map[string]interface{} `json:"params"`
}

// RunOnce menjalankan satu siklus agen dan menyimpan laporan.
func (a *OperationsAgent) RunOnce(ctx context.Context, kind string) (int64, error) {
	started := time.Now().UTC()
	a.mu.Lock()
	a.lastRun = started
	cfg := a.cfg
	a.mu.Unlock()

	snap := a.collector.Snapshot(false)
	snap.GeneratedAt = started
	if snap.WindowStart.IsZero() || snap.WindowStart.After(started) {
		snap.WindowStart = started
	}
	sites, siteCtxs, err := a.loadSiteContexts()
	if err != nil {
		a.mu.Lock()
		a.lastErr = err.Error()
		a.mu.Unlock()
		return 0, err
	}
	_ = sites
	findings := RunAnalyzer(snap, siteCtxs, cfg.Analyzer)

	content := ReportContent{
		Metrics:  snap,
		Findings: findings,
		Language: "id",
	}
	severity := worstSeverity(findings)
	title := buildReportTitle(started, severity, len(findings))
	summary := buildReportSummary(snap, findings)

	provider, _ := a.store.GetDefaultAIProvider()
	var providerID int64
	var modelName string
	if provider != nil && strings.TrimSpace(provider.APIKey) == "" {
		// Provider tanpa API key dilewati agar tidak memicu panggilan jaringan
		// yang pasti gagal; laporan memakai narasi heuristik lokal.
		a.logf("[ai-agent] provider %q belum memiliki API key, narasi AI dilewati", provider.Name)
		providerID = provider.ID
		modelName = provider.Model
		content.Narrative = heuristicNarrative(snap, findings)
		summary = heuristicNarrative(snap, findings)
	} else if provider != nil {
		providerID = provider.ID
		modelName = provider.Model
		narrative, err := a.narrate(ctx, *provider, snap, findings)
		if err != nil {
			a.logf("[ai-agent] narasi AI gagal: %v", err)
			content.Narrative = heuristicNarrative(snap, findings)
			if summary == "" {
				summary = heuristicNarrative(snap, findings)
			}
		} else if strings.TrimSpace(narrative) != "" {
			content.Narrative = strings.TrimSpace(narrative)
			summary = firstLines(content.Narrative, 2)
		}
	} else {
		content.Narrative = heuristicNarrative(snap, findings)
		summary = heuristicNarrative(snap, findings)
	}

	proposals := buildActionProposals(snap, findings, siteCtxs)
	content.Actions = proposals
	raw, _ := json.Marshal(content)

	report := &model.AIReport{
		Kind:        kind,
		PeriodStart: snap.WindowStart,
		PeriodEnd:   started,
		Status:      "ready",
		Severity:    severity,
		Title:       title,
		Summary:     truncateIntro(summary, 1200),
		ContentJSON: string(raw),
		ProviderID:  providerID,
		Model:       modelName,
		CreatedAt:   started,
	}
	if err := a.store.CreateReport(report); err != nil {
		a.mu.Lock()
		a.lastErr = err.Error()
		a.mu.Unlock()
		return 0, err
	}

	// Simpan usulan aksi. Aksi hanya dieksekusi otomatis bila AutoActions
	// diaktifkan eksplisit; default semua tetap pending menunggu admin.
	a.mu.Lock()
	executor := a.executor
	a.mu.Unlock()
	for _, p := range proposals {
		params, _ := json.Marshal(p.Params)
		act := &model.AgentAction{
			ReportID: report.ID,
			SiteID:   p.SiteID,
			Kind:     p.Kind,
			Title:    p.Title,
			Detail:   p.Detail,
			Params:   string(params),
			Status:   "pending",
		}
		if err := a.store.CreateAgentAction(act); err != nil {
			a.logf("[ai-agent] gagal menyimpan aksi: %v", err)
			continue
		}
		// Auto-block IP sementara: hanya berjalan bila AutoBlockIP diaktifkan
		// eksplisit. Default false → tetap sebagai usulan pending.
		if cfg.AutoBlockIP && executor != nil && p.Kind == "ip_block" {
			minutes := cfg.AutoBlockMinutes
			if minutes <= 0 {
				minutes = 60
			}
			// Suntikkan masa berlaku ke params agar executor membuat IP rule
			// sementara (bukan permanen).
			var merged map[string]interface{}
			_ = json.Unmarshal([]byte(act.Params), &merged)
			if merged == nil {
				merged = map[string]interface{}{}
			}
			merged["expires_in_minutes"] = minutes
			if rawParams, err := json.Marshal(merged); err == nil {
				act.Params = string(rawParams)
			}
			result, execErr := executor(act)
			status, text := "approved", result
			if execErr != nil {
				status, text = "failed", execErr.Error()
			}
			_ = a.store.UpdateAgentActionStatus(act.ID, status, text)
			a.logf("[ai-agent] auto-block %s #%d -> %s: %s", act.Kind, act.ID, status, text)
			continue
		}
		if cfg.AutoActions && executor != nil && p.Kind != "backend_check" {
			// Percobaan aksi otomatis: admin telah mengaktifkannya dengan sadar.
			result, execErr := executor(act)
			status, text := "approved", result
			if execErr != nil {
				status, text = "failed", execErr.Error()
			}
			_ = a.store.UpdateAgentActionStatus(act.ID, status, text)
			a.logf("[ai-agent] auto-action %s #%d -> %s: %s", act.Kind, act.ID, status, text)
		}
	}
	// Retensi laporan.
	cutoff := started.AddDate(0, 0, -cfg.RetentionDays)
	if _, err := a.store.PruneReports(cutoff); err != nil {
		a.logf("[ai-agent] prune laporan gagal: %v", err)
	}
	a.mu.Lock()
	a.lastErr = ""
	a.lastReport = report.ID
	a.nextRun = started.Add(cfg.Interval)
	a.mu.Unlock()

	// Insight ringkas agar tampil di halaman AI Monitoring.
	_ = a.store.CreateInsight(&model.AIInsight{
		ProviderID: providerID,
		Model:      modelName,
		Kind:       "report",
		Severity:   severity,
		Title:      title,
		Content:    truncateIntro(summary, 1500),
		Confidence: 0.8,
		Refs:       fmt.Sprintf("report:%d", report.ID),
	})
	return report.ID, nil
}

func (a *OperationsAgent) loadSiteContexts() ([]model.Site, []SiteContext, error) {
	sites, err := a.store.ListSites()
	if err != nil {
		return nil, nil, err
	}
	out := make([]SiteContext, 0, len(sites))
	for _, s := range sites {
		sec, _ := a.store.GetSiteSecurity(s.ID)
		var cert *model.Certificate
		if s.SSLCertID != nil {
			cert, _ = a.store.GetCertificate(*s.SSLCertID)
		}
		out = append(out, SiteContext{Site: s, Security: sec, Cert: cert})
	}
	return sites, out, nil
}

func (a *OperationsAgent) narrate(ctx context.Context, provider model.AIProvider, snap MetricsSnapshot, findings []Finding) (string, error) {
	payload, _ := json.Marshal(map[string]interface{}{
		"metrics":  snap,
		"findings": findings,
	})
	system := `Kamu adalah agen operasional keamanan WAF. Berdasarkan snapshot metrik dan temuan heuristik, tulis laporan singkat dalam Bahasa Indonesia dengan bagian:
1. RINGKASAN: kondisi trafik keamanan jendela ini.
2. TEMUAN PENTING: ancaman/insiden yang perlu perhatian, urut berdasarkan severity.
3. REKOMENDASI: tindakan konkret yang bisa dilakukan admin di dashboard (sebut menu/ kontrolnya).
Jangan mengarang angka di luar data. Jika data tidak cukup, katakan terus terang. Maksimal 300 kata.`
	resp, err := NewClient(provider).Chat(ctx, system, string(payload))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(resp), nil
}

func buildReportTitle(at time.Time, severity string, n int) string {
	if n == 0 {
		return fmt.Sprintf("Laporan pemantauan %s — tidak ada temuan", at.Format("2006-01-02 15:04"))
	}
	return fmt.Sprintf("Laporan pemantauan %s — %d temuan (%s)", at.Format("2006-01-02 15:04"), n, severity)
}

func buildReportSummary(snap MetricsSnapshot, findings []Finding) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Total request %d, diblokir %d, error 5xx %d.", snap.Total, snap.Blocked, snap.ByClass["5xx"])
	if len(findings) > 0 {
		b.WriteString(" Temuan utama: ")
		for i, f := range findings {
			if i >= 3 {
				break
			}
			if i > 0 {
				b.WriteString("; ")
			}
			b.WriteString(f.Title)
		}
		b.WriteString(".")
	}
	return b.String()
}

func heuristicNarrative(snap MetricsSnapshot, findings []Finding) string {
	var b strings.Builder
	fmt.Fprintf(&b, "RINGKASAN\nTotal request %d, diblokir %d, error 5xx %d, latensi p95 %dms.\n",
		snap.Total, snap.Blocked, snap.ByClass["5xx"], snap.Latency.P95)
	b.WriteString("\nTEMUAN PENTING\n")
	if len(findings) == 0 {
		b.WriteString("- Tidak ada temuan heuristik pada jendela ini.\n")
	}
	for i, f := range findings {
		if i >= 5 {
			break
		}
		fmt.Fprintf(&b, "- [%s] %s: %s\n", f.Severity, f.Title, f.Evidence)
	}
	b.WriteString("\nREKOMENDASI\n")
	if len(findings) == 0 {
		b.WriteString("- Lanjutkan pemantauan rutin.\n")
	}
	for i, f := range findings {
		if i >= 5 || f.Action == "" {
			continue
		}
		fmt.Fprintf(&b, "- %s\n", f.Action)
	}
	return b.String()
}

func worstSeverity(findings []Finding) string {
	worst := "info"
	for _, f := range findings {
		if severityRank(f.Severity) > severityRank(worst) {
			worst = f.Severity
		}
	}
	return worst
}

func firstLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	var out []string
	for _, l := range lines {
		if strings.TrimSpace(l) == "" {
			continue
		}
		out = append(out, strings.TrimSpace(l))
		if len(out) >= n {
			break
		}
	}
	return strings.Join(out, " ")
}

func truncateIntro(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}

// buildActionProposals membuat usulan aksi yang aman dan dapat diterapkan
// manual oleh admin. Usulan tidak pernah langsung dieksekusi di sini.
func buildActionProposals(snap MetricsSnapshot, findings []Finding, siteCtxs []SiteContext) []ActionProposal {
	var out []ActionProposal
	seen := map[string]bool{}
	add := func(p ActionProposal) {
		key := fmt.Sprintf("%s:%d:%v", p.Kind, p.SiteID, p.Params["ip"])
		if seen[key] || len(out) >= agentMaxActionsPerReport {
			return
		}
		seen[key] = true
		out = append(out, p)
	}
	for _, f := range findings {
		switch f.Code {
		case "site_backend_errors":
			add(ActionProposal{
				Kind: "backend_check", SiteID: f.SiteID, Title: "Periksa backend yang tidak sehat",
				Detail: f.Evidence,
			})
		case "site_block_spike":
			label := "Pertimbangkan mode monitor untuk situs"
			if f.Site != "" {
				label = fmt.Sprintf("Pertimbangkan mode monitor untuk %s", f.Site)
			}
			add(ActionProposal{
				Kind: "waf_mode_monitor", SiteID: f.SiteID, Title: label,
				Detail: f.Evidence,
				Params: map[string]interface{}{"waf_mode": "monitor"},
			})
		}
		if f.Code == "rule_aggressive" || f.Code == "site_rule_aggressive" {
			ruleID := extractRuleID(f.Title)
			if ruleID != "" && f.SiteID > 0 {
				add(ActionProposal{
					Kind: "rule_disable", SiteID: f.SiteID, Title: "Nonaktifkan aturan agresif untuk situs",
					Detail: f.Evidence,
					Params: map[string]interface{}{"rule_id": ruleID},
				})
			}
		}
	}
	// Blokir IP yang paling sering memicu WAF. Hanya usulan; admin yang
	// memutuskan lewat tombol persetujuan.
	for _, hit := range snap.BlockedByIP {
		if hit.Count < blockedIPProposalThreshold {
			continue
		}
		add(ActionProposal{
			Kind:   "ip_block",
			Title:  "Blokir IP " + hit.IP + " yang sering diblokir WAF",
			Detail: fmt.Sprintf("IP %s memicu %d blokir/challenge dalam jendela %s.", hit.IP, hit.Count, snap.WindowStart.Format(time.RFC3339)),
			Params: map[string]interface{}{"ip": hit.IP, "count": hit.Count},
		})
	}
	return out
}

func extractRuleID(title string) string {
	for _, part := range strings.Fields(title) {
		part = strings.Trim(part, ",.;:()")
		if strings.HasPrefix(part, "WAF-") {
			return part
		}
	}
	return ""
}
