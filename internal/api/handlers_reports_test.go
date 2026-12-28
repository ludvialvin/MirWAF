package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"mirwaf/internal/config"
	"mirwaf/internal/model"
	"mirwaf/internal/store"
	"mirwaf/internal/waf"
)

func newAgentAPI(t *testing.T) (*Server, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "api.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	if _, err := st.SeedDefaultRules(); err != nil {
		t.Fatalf("seed rules: %v", err)
	}
	eng, err := waf.NewEngine(st, "block")
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	srv := New(Deps{Cfg: &config.Config{}, Store: st, Engine: eng})
	return srv, st
}

func approveReq(id int64) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/api/agent/actions/x/approve", nil)
	r.SetPathValue("id", strconv.FormatInt(id, 10))
	return r
}

func TestApproveAgentActionAppliesAndRejectsTwice(t *testing.T) {
	srv, st := newAgentAPI(t)
	site := &model.Site{
		Name: "Agent API", Domain: "agentapi.test", WAFMode: "block",
		Upstreams: []model.Upstream{{URL: "http://127.0.0.1:9", Weight: 1}},
	}
	if err := st.CreateSite(site); err != nil {
		t.Fatalf("create site: %v", err)
	}
	rule, err := st.GetRuleByRuleID("WAF-XSS-001")
	if err != nil {
		t.Fatalf("rule: %v", err)
	}
	if _, err := st.ListSiteDisabledRules(site.ID); err != nil {
		t.Fatalf("ListSiteDisabledRules: %v", err)
	}

	action := &model.AgentAction{
		SiteID: site.ID, Kind: "rule_disable", Title: "Nonaktifkan rule agresif",
		Params: `{"rule_id":"WAF-XSS-001"}`, Status: "pending",
	}
	if err := st.CreateAgentAction(action); err != nil {
		t.Fatalf("create action: %v", err)
	}

	rec := httptest.NewRecorder()
	srv.handleApproveAgentAction(rec, approveReq(action.ID))
	if rec.Code != http.StatusOK {
		t.Fatalf("approve status = %d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Action model.AgentAction `json:"action"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Action.Status != "approved" {
		t.Fatalf("status = %q result=%q", resp.Action.Status, resp.Action.Result)
	}
	disabled, err := st.ListSiteDisabledRules(site.ID)
	if err != nil {
		t.Fatalf("ListSiteDisabledRules: %v", err)
	}
	if !disabled[rule.RuleID] {
		t.Fatalf("rule harus nonaktif untuk situs: %+v", disabled)
	}

	// Aksi yang sama tidak dapat diproses dua kali.
	rec2 := httptest.NewRecorder()
	srv.handleApproveAgentAction(rec2, approveReq(action.ID))
	if rec2.Code != http.StatusConflict {
		t.Fatalf("approve ulang status = %d, ingin 409", rec2.Code)
	}
}

func TestApproveAgentActionValidationErrors(t *testing.T) {
	srv, st := newAgentAPI(t)

	cases := []struct {
		name   string
		action model.AgentAction
		want   string
	}{
		{
			name:   "waf_mode tanpa site",
			action: model.AgentAction{Kind: "waf_mode_monitor", Params: `{"waf_mode":"monitor"}`, Status: "pending"},
			want:   "site_id kosong",
		},
		{
			name:   "ip_block tanpa ip",
			action: model.AgentAction{Kind: "ip_block", Params: `{}`, Status: "pending"},
			want:   "parameter ip kosong",
		},
		{
			name:   "rule_disable tanpa rule",
			action: model.AgentAction{SiteID: 1, Kind: "rule_disable", Params: `{}`, Status: "pending"},
			want:   "rule_id/site_id kosong",
		},
	}
	for _, tc := range cases {
		act := tc.action
		if err := st.CreateAgentAction(&act); err != nil {
			t.Fatalf("create action: %v", err)
		}
		if _, err := srv.executeAgentAction(&act); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: error = %v, ingin memuat %q", tc.name, err, tc.want)
		}
	}
}

func TestRejectAgentAction(t *testing.T) {
	srv, st := newAgentAPI(t)
	action := &model.AgentAction{Kind: "backend_check", Status: "pending"}
	if err := st.CreateAgentAction(action); err != nil {
		t.Fatalf("create action: %v", err)
	}
	r := httptest.NewRequest(http.MethodPost, "/api/agent/actions/x/reject", nil)
	r.SetPathValue("id", strconv.FormatInt(action.ID, 10))
	rec := httptest.NewRecorder()
	srv.handleRejectAgentAction(rec, r)
	if rec.Code != http.StatusOK {
		t.Fatalf("reject status = %d body=%s", rec.Code, rec.Body.String())
	}
	got, _ := st.GetAgentAction(action.ID)
	if got.Status != "rejected" {
		t.Fatalf("status = %q", got.Status)
	}
}

func TestListReportsHandler(t *testing.T) {
	srv, st := newAgentAPI(t)
	rep := &model.AIReport{
		Kind: "on_demand", Status: "ready", Severity: "low", Title: "Laporan uji",
		ContentJSON: `{"metrics":{"total":1}}`, PeriodStart: time.Now().UTC().Add(-time.Minute),
	}
	if err := st.CreateReport(rep); err != nil {
		t.Fatalf("create report: %v", err)
	}
	rec := httptest.NewRecorder()
	srv.handleListReports(rec, httptest.NewRequest(http.MethodGet, "/api/reports", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("list status = %d", rec.Code)
	}
	var resp struct {
		Reports []model.AIReport `json:"reports"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(resp.Reports) != 1 || resp.Reports[0].Title != "Laporan uji" {
		t.Fatalf("reports = %+v", resp.Reports)
	}
}
