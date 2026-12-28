package store

import (
	"path/filepath"
	"testing"
	"time"

	"mirwaf/internal/model"
)

func TestRequestLogsSeparateAppLogsAndRegisteredSites(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	site := &model.Site{
		Name:      "One",
		Domain:    "one.test",
		Upstreams: []model.Upstream{{URL: "http://127.0.0.1:9000", Weight: 1}},
		WAFMode:   "block",
	}
	if err := st.CreateSite(site); err != nil {
		t.Fatalf("CreateSite: %v", err)
	}

	now := time.Now().UTC()
	entries := []*model.RequestLog{
		// Trafik untuk situs terdaftar.
		{SiteID: site.ID, Domain: site.Domain, IP: "1.2.3.4", Method: "GET", Path: "/", Status: 200, Action: "allow", CreatedAt: now},
		// Log milik situs yang sudah tidak terdaftar.
		{SiteID: 9999, Domain: "deleted.test", IP: "1.2.3.5", Method: "GET", Path: "/", Status: 200, Action: "allow", CreatedAt: now},
		// Jejak audit aplikasi.
		{Domain: "_dashboard", IP: "-", Method: "AUDIT", Path: "site.create: one.test", Action: "audit", CreatedAt: now},
	}
	for _, e := range entries {
		if err := st.InsertRequestLog(e); err != nil {
			t.Fatalf("InsertRequestLog: %v", err)
		}
	}

	traffic, err := st.QueryRequestLogs(10, "", time.Time{})
	if err != nil {
		t.Fatalf("QueryRequestLogs: %v", err)
	}
	if len(traffic) != 1 || traffic[0].Domain != "one.test" {
		t.Fatalf("log trafik harus hanya situs terdaftar, dapat=%+v", traffic)
	}

	siteLogs, err := st.QueryRequestLogsFiltered(RequestLogFilter{Limit: 10, SiteID: site.ID})
	if err != nil {
		t.Fatalf("QueryRequestLogsFiltered(site): %v", err)
	}
	if len(siteLogs) != 1 || siteLogs[0].SiteID != site.ID {
		t.Fatalf("filter site_id=%d dapat=%+v", site.ID, siteLogs)
	}

	otherSite, err := st.QueryRequestLogsFiltered(RequestLogFilter{Limit: 10, SiteID: site.ID + 1})
	if err != nil {
		t.Fatalf("QueryRequestLogsFiltered(other site): %v", err)
	}
	if len(otherSite) != 0 {
		t.Fatalf("situs lain harus kosong, dapat=%+v", otherSite)
	}

	appLogs, err := st.QueryRequestLogsFiltered(RequestLogFilter{Limit: 10, AppLogs: true})
	if err != nil {
		t.Fatalf("QueryRequestLogsFiltered(app): %v", err)
	}
	if len(appLogs) != 1 || appLogs[0].Action != "audit" || appLogs[0].Path != "site.create: one.test" {
		t.Fatalf("log aplikasi harus hanya audit, dapat=%+v", appLogs)
	}
}
