package ai

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"mirwaf/internal/model"
	"mirwaf/internal/store"
)

func newAgentStore(t *testing.T) (*store.Store, *OperationsAgent) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	// Tanpa provider: narasi memakai heuristik lokal sehingga test tidak
	// melakukan panggilan jaringan dan tetap deterministik.
	if err := st.SeedAIProviderDefault(); err != nil {
		t.Fatalf("seed provider: %v", err)
	}
	if provs, err := st.ListAIProviders(); err == nil {
		for _, p := range provs {
			_ = st.DeleteAIProvider(p.ID)
		}
	}
	site := &model.Site{
		Name: "Agent Test", Domain: "agent.test", WAFMode: "block",
		Upstreams: []model.Upstream{{URL: "http://127.0.0.1:9", Weight: 1}},
	}
	if err := st.CreateSite(site); err != nil {
		t.Fatalf("create site: %v", err)
	}
	agent := NewOperationsAgent(st, AgentConfig{Interval: time.Minute, RetentionDays: 90})
	return st, agent
}

func TestAgentRunOnceCreatesReportAndPendingActions(t *testing.T) {
	st, agent := newAgentStore(t)
	sites, _ := st.ListSites()
	siteID := sites[0].ID

	// Trafik dengan blokir tinggi + rule agresif + error backend.
	for i := 0; i < 40; i++ {
		agent.Collector().Record(RequestSample{SiteID: siteID, Domain: "agent.test", IP: "198.51.100.7", Status: 403, Action: "block", RuleID: "WAF-XSS-001", RuleName: "XSS", LatencyMS: 20})
	}
	for i := 0; i < 10; i++ {
		agent.Collector().Record(RequestSample{SiteID: siteID, Domain: "agent.test", IP: "198.51.100.8", Status: 502, Action: "allow", BackendErr: true, LatencyMS: 400})
	}

	id, err := agent.RunOnce(context.Background(), "on_demand")
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	report, err := st.GetReport(id)
	if err != nil {
		t.Fatalf("GetReport: %v", err)
	}
	if report.Kind != "on_demand" || report.Status != "ready" {
		t.Fatalf("report = %+v", report)
	}
	if report.ContentJSON == "" || report.Severity == "" {
		t.Fatalf("report harus punya konten dan severity: %+v", report)
	}
	if report.PeriodStart.After(report.PeriodEnd) {
		t.Fatalf("periode tidak valid")
	}

	actions, err := st.ListAgentActions(50, "pending")
	if err != nil {
		t.Fatalf("ListAgentActions: %v", err)
	}
	if len(actions) == 0 {
		t.Fatalf("agen harus menghasilkan minimal satu usulan aksi")
	}
	for _, a := range actions {
		if a.ReportID != id || a.Status != "pending" {
			t.Fatalf("aksi harus pending dan terhubung laporan: %+v", a)
		}
	}

	// Insight ringkas juga dibuat untuk halaman AI Monitoring.
	insights, _ := st.ListInsights(10)
	var found bool
	for _, in := range insights {
		if in.Kind == "report" {
			found = true
		}
	}
	if !found {
		t.Fatalf("harus ada insight kind=report: %+v", insights)
	}

	// Buffer kembali kosong setelah siklus.
	if snap := agent.Collector().Snapshot(true); snap.Total != 0 {
		t.Fatalf("collector harus reset setelah siklus, dapat %d", snap.Total)
	}
}

func TestAgentActionsRequireApprovalByDefault(t *testing.T) {
	st, agent := newAgentStore(t)
	sites, _ := st.ListSites()
	for i := 0; i < 30; i++ {
		agent.Collector().Record(RequestSample{SiteID: sites[0].ID, Domain: "agent.test", Status: 403, Action: "block", RuleID: "WAF-XSS-001"})
	}
	if _, err := agent.RunOnce(context.Background(), "interval"); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	actions, _ := st.ListAgentActions(50, "")
	if len(actions) == 0 {
		t.Fatalf("harus ada aksi")
	}
	for _, a := range actions {
		if a.Status != "pending" {
			t.Fatalf("default tidak boleh mengeksekusi aksi otomatis: %+v", a)
		}
	}
}

func TestAgentPrunesOldReports(t *testing.T) {
	st, agent := newAgentStore(t)
	old := &model.AIReport{
		Kind: "interval", Status: "ready", Severity: "info", Title: "old",
		CreatedAt: time.Now().UTC().AddDate(0, 0, -120),
	}
	if err := st.CreateReport(old); err != nil {
		t.Fatalf("CreateReport: %v", err)
	}
	keep := &model.AIReport{
		Kind: "interval", Status: "ready", Severity: "info", Title: "recent",
		CreatedAt: time.Now().UTC().AddDate(0, 0, -10),
	}
	if err := st.CreateReport(keep); err != nil {
		t.Fatalf("CreateReport: %v", err)
	}
	if _, err := agent.RunOnce(context.Background(), "interval"); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	reports, _ := st.ListReports(100, "")
	for _, r := range reports {
		if r.Title == "old" {
			t.Fatalf("laporan lebih tua dari retensi harus dihapus")
		}
	}
	var hasRecent bool
	for _, r := range reports {
		if r.Title == "recent" {
			hasRecent = true
		}
	}
	if !hasRecent {
		t.Fatalf("laporan dalam retensi harus dipertahankan")
	}
}

func TestApplyAgentSettings(t *testing.T) {
	st, _ := newAgentStore(t)
	_ = st.SetSetting(SettingAgentInterval, "900")
	_ = st.SetSetting(SettingAgentRetentionDays, "30")
	_ = st.SetSetting(SettingAgentAutoActions, "true")
	cfg := AgentConfig{Interval: time.Minute, RetentionDays: 90}
	ApplyAgentSettings(st, &cfg)
	if cfg.Interval != 15*time.Minute {
		t.Fatalf("interval = %v", cfg.Interval)
	}
	if cfg.RetentionDays != 30 {
		t.Fatalf("retention = %d", cfg.RetentionDays)
	}
	if !cfg.AutoActions {
		t.Fatalf("auto_actions harus true")
	}
}

func TestAgentAutoActionsUsesExecutor(t *testing.T) {
	st, agent := newAgentStore(t)
	agent.SetConfig(AgentConfig{Interval: time.Minute, RetentionDays: 90, AutoActions: true})
	var executed int
	agent.SetExecutor(func(a *model.AgentAction) (string, error) {
		executed++
		return "applied: " + a.Kind, nil
	})
	sites, _ := st.ListSites()
	for i := 0; i < 30; i++ {
		agent.Collector().Record(RequestSample{SiteID: sites[0].ID, Domain: "agent.test", Status: 403, Action: "block", RuleID: "WAF-XSS-001"})
	}
	if _, err := agent.RunOnce(context.Background(), "interval"); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if executed == 0 {
		t.Fatalf("auto_actions=true harus memanggil executor")
	}
	actions, _ := st.ListAgentActions(50, "")
	var approved int
	for _, a := range actions {
		if a.Status == "approved" {
			approved++
		}
	}
	if approved == 0 {
		t.Fatalf("aksi otomatis harus berstatus approved: %+v", actions)
	}
}

func TestAgentProposalsAreSiteScopedAndBlockIP(t *testing.T) {
	st, agent := newAgentStore(t)
	sites, _ := st.ListSites()
	siteID := sites[0].ID
	for i := 0; i < 40; i++ {
		agent.Collector().Record(RequestSample{
			SiteID: siteID, Domain: "agent.test", IP: "203.0.113.9",
			Status: 403, Action: "block", RuleID: "WAF-XSS-001", RuleName: "XSS",
		})
	}
	id, err := agent.RunOnce(context.Background(), "on_demand")
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	report, _ := st.GetReport(id)
	var content ReportContent
	if err := json.Unmarshal([]byte(report.ContentJSON), &content); err != nil {
		t.Fatalf("unmarshal content: %v", err)
	}
	var monitor, blockIP bool
	for _, a := range content.Actions {
		switch a.Kind {
		case "waf_mode_monitor":
			if a.SiteID != siteID {
				t.Fatalf("usulan waf_mode_monitor harus punya site_id, dapat %d", a.SiteID)
			}
			monitor = true
		case "ip_block":
			if a.Params["ip"] != "203.0.113.9" {
				t.Fatalf("usulan ip_block salah ip: %+v", a.Params)
			}
			blockIP = true
		}
	}
	if !monitor || !blockIP {
		t.Fatalf("harus ada usulan waf_mode_monitor (site) dan ip_block: %+v", content.Actions)
	}
}

func TestAgentAutoBlockIPCreatesTemporaryRule(t *testing.T) {
	st, agent := newAgentStore(t)
	agent.SetConfig(AgentConfig{Interval: time.Minute, RetentionDays: 90, AutoBlockIP: true, AutoBlockMinutes: 30})
	var gotExpires bool
	agent.SetExecutor(func(a *model.AgentAction) (string, error) {
		var params map[string]interface{}
		_ = json.Unmarshal([]byte(a.Params), &params)
		if v, ok := params["expires_in_minutes"].(float64); ok && v == 30 {
			gotExpires = true
		}
		return "blocked", nil
	})
	sites, _ := st.ListSites()
	for i := 0; i < 30; i++ {
		agent.Collector().Record(RequestSample{SiteID: sites[0].ID, Domain: "agent.test", IP: "198.51.100.55", Status: 403, Action: "block", RuleID: "WAF-XSS-001"})
	}
	if _, err := agent.RunOnce(context.Background(), "interval"); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if !gotExpires {
		t.Fatalf("auto-block harus menyuntikkan expires_in_minutes=30")
	}
	actions, _ := st.ListAgentActions(50, "")
	var autoBlocked bool
	for _, a := range actions {
		if a.Kind == "ip_block" && a.Status == "approved" {
			autoBlocked = true
		}
	}
	if !autoBlocked {
		t.Fatalf("auto-block IP harus berstatus approved: %+v", actions)
	}
}

func TestReportScheduleHelpers(t *testing.T) {
	if scheduleDuration("daily") != 24*time.Hour {
		t.Fatalf("daily salah")
	}
	if scheduleDuration("monthly") != 30*24*time.Hour {
		t.Fatalf("monthly salah")
	}
	if scheduleDuration("nonsense") != 0 {
		t.Fatalf("jadwal tak dikenal harus 0")
	}
	if normalizeSchedule("Harian") != "daily" {
		t.Fatalf("normalize harian gagal")
	}
}

func TestMaybeRunScheduledReportRunsOncePerPeriod(t *testing.T) {
	st, agent := newAgentStore(t)
	agent.SetConfig(AgentConfig{Interval: time.Minute, RetentionDays: 90, ReportSchedule: "daily"})
	agent.maybeRunScheduledReport()
	first, _ := st.ListReports(10, "daily")
	if len(first) != 1 {
		t.Fatalf("laporan daily pertama harus dibuat: %d", len(first))
	}
	// Panggilan kedua dalam periode yang sama tidak membuat laporan baru.
	agent.maybeRunScheduledReport()
	second, _ := st.ListReports(10, "daily")
	if len(second) != 1 {
		t.Fatalf("laporan tidak boleh dibuat ulang dalam periode sama: %d", len(second))
	}
}
