package ai

import (
	"testing"
)

func TestMetricsCollectorAggregatesAndResets(t *testing.T) {
	c := NewMetricsCollector()
	c.Record(RequestSample{SiteID: 1, Domain: "a.test", IP: "1.1.1.1", Status: 200, Action: "allow", LatencyMS: 10})
	c.Record(RequestSample{SiteID: 1, Domain: "a.test", IP: "2.2.2.2", Status: 403, Action: "block", RuleID: "WAF-XSS-001", RuleName: "XSS", LatencyMS: 30})
	c.Record(RequestSample{SiteID: 2, Domain: "b.test", IP: "1.1.1.1", Status: 502, Action: "allow", BackendErr: true, LatencyMS: 90})
	snap := c.Snapshot(false)
	if snap.Total != 3 || snap.Blocked != 1 {
		t.Fatalf("total/blocked = %d/%d", snap.Total, snap.Blocked)
	}
	if snap.ByClass["2xx"] != 1 || snap.ByClass["4xx"] != 1 || snap.ByClass["5xx"] != 1 {
		t.Fatalf("by_class = %+v", snap.ByClass)
	}
	if snap.Latency.P95 == 0 || snap.Latency.SampleCount != 3 {
		t.Fatalf("latency = %+v", snap.Latency)
	}
	if len(snap.Sites) != 2 || snap.Sites[0].Total != 2 {
		t.Fatalf("sites = %+v", snap.Sites)
	}
	if len(snap.TopRules) != 1 || snap.TopRules[0].RuleID != "WAF-XSS-001" {
		t.Fatalf("top_rules = %+v", snap.TopRules)
	}
	if len(snap.TopIPs) != 2 || snap.TopIPs[0].IP != "1.1.1.1" {
		t.Fatalf("top_ips = %+v", snap.TopIPs)
	}
	// Snapshot berikutnya kosong karena buffer direset.
	next := c.Snapshot(false)
	if next.Total != 0 {
		t.Fatalf("buffer harus reset, dapat total %d", next.Total)
	}
}

func TestMetricsSnapshotKeepBuffer(t *testing.T) {
	c := NewMetricsCollector()
	c.Record(RequestSample{SiteID: 1, Status: 200, Action: "allow"})
	first := c.Snapshot(true)
	second := c.Snapshot(true)
	if first.Total != 1 || second.Total != 1 {
		t.Fatalf("keepBuffer harus mempertahankan data: %d/%d", first.Total, second.Total)
	}
}

func TestMetricsBackendHealth(t *testing.T) {
	c := NewMetricsCollector()
	c.RecordBackendHealth([]BackendHealthSample{{SiteID: 1, Domain: "a.test", URL: "http://a", Healthy: false}})
	snap := c.Snapshot(true)
	if len(snap.Backends) != 1 || snap.Backends[0].Healthy {
		t.Fatalf("backends = %+v", snap.Backends)
	}
}
