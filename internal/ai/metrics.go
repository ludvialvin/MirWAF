package ai

import (
	"sort"
	"sync"
	"time"
)

// RequestSample adalah satu request yang diamati proxy untuk metrik agen.
type RequestSample struct {
	SiteID     int64
	Domain     string
	IP         string
	Status     int
	Action     string // allow|block|challenge|log|redirect
	RuleID     string
	RuleName   string
	LatencyMS  int
	BackendErr bool // true bila request gagal karena backend/upstream
}

// BackendHealthSample melaporkan status health satu backend.
type BackendHealthSample struct {
	SiteID  int64
	Domain  string
	URL     string
	Healthy bool
}

// MetricsCollector menyimpan agregat request di memori untuk satu siklus
// agen. Aman dipanggil dari goroutine proxy.
type MetricsCollector struct {
	mu        sync.Mutex
	started   time.Time
	total     int
	byClass   map[int]int // 2xx,3xx,4xx,5xx
	blocked   int
	latency   []int
	byRule    map[string]int
	byRuleNm  map[string]string
	byIP      map[string]int
	blockByIP map[string]int
	bySite    map[int64]*siteMetric
	backends  []BackendHealthSample
}

type siteMetric struct {
	Domain    string
	Total     int
	Blocked   int
	ByClass   map[int]int
	Latency   []int
	Rules     map[string]int
	RuleNames map[string]string
	Backend   int // jumlah 5xx/backend error
	LastAt    time.Time
}

// NewMetricsCollector membuat collector baru.
func NewMetricsCollector() *MetricsCollector {
	return &MetricsCollector{
		started:   time.Now(),
		byClass:   map[int]int{},
		byRule:    map[string]int{},
		byRuleNm:  map[string]string{},
		byIP:      map[string]int{},
		blockByIP: map[string]int{},
		bySite:    map[int64]*siteMetric{},
	}
}

// Record mencatat satu sample request.
func (c *MetricsCollector) Record(s RequestSample) {
	if c == nil {
		return
	}
	class := statusClass(s.Status)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.total++
	c.byClass[class]++
	if s.Action == "block" || s.Action == "challenge" {
		c.blocked++
	}
	if s.LatencyMS > 0 {
		c.latency = append(c.latency, s.LatencyMS)
	}
	if s.RuleID != "" {
		c.byRule[s.RuleID]++
		if s.RuleName != "" {
			c.byRuleNm[s.RuleID] = s.RuleName
		}
	}
	if s.IP != "" {
		c.byIP[s.IP]++
		if s.Action == "block" || s.Action == "challenge" {
			c.blockByIP[s.IP]++
		}
	}
	if s.SiteID > 0 {
		sm := c.bySite[s.SiteID]
		if sm == nil {
			sm = &siteMetric{
				Domain:    s.Domain,
				ByClass:   map[int]int{},
				Rules:     map[string]int{},
				RuleNames: map[string]string{},
			}
			c.bySite[s.SiteID] = sm
		}
		if sm.Domain == "" {
			sm.Domain = s.Domain
		}
		sm.Total++
		sm.LastAt = time.Now()
		if s.Action == "block" || s.Action == "challenge" {
			sm.Blocked++
		}
		sm.ByClass[class]++
		if s.LatencyMS > 0 {
			sm.Latency = append(sm.Latency, s.LatencyMS)
		}
		if s.RuleID != "" {
			sm.Rules[s.RuleID]++
			if s.RuleName != "" {
				sm.RuleNames[s.RuleID] = s.RuleName
			}
		}
		if s.BackendErr || (s.Status >= 500 && s.Action == "allow") {
			sm.Backend++
		}
	}
}

// RecordBackendHealth menyimpan status health backend terakhir.
func (c *MetricsCollector) RecordBackendHealth(samples []BackendHealthSample) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.backends = append([]BackendHealthSample(nil), samples...)
	c.mu.Unlock()
}

// MetricsSnapshot adalah ringkasan satu siklus agen.
type MetricsSnapshot struct {
	GeneratedAt time.Time           `json:"generated_at"`
	WindowStart time.Time           `json:"window_start"`
	Total       int                 `json:"total"`
	Blocked     int                 `json:"blocked"`
	ByClass     map[string]int      `json:"by_class"`
	Latency     LatencyStats        `json:"latency_ms"`
	TopRules    []RuleHit           `json:"top_rules"`
	TopIPs      []IPHit             `json:"top_ips"`
	BlockedByIP []IPHit             `json:"blocked_by_ip"`
	Sites       []SiteMetrics       `json:"sites"`
	Backends    []BackendHealthInfo `json:"backends"`
}

type LatencyStats struct {
	Avg         float64 `json:"avg"`
	P50         int     `json:"p50"`
	P95         int     `json:"p95"`
	Max         int     `json:"max"`
	SampleCount int     `json:"sample_count"`
}

type RuleHit struct {
	RuleID string `json:"rule_id"`
	Name   string `json:"name"`
	Count  int    `json:"count"`
}

type IPHit struct {
	IP    string `json:"ip"`
	Count int    `json:"count"`
}

type SiteMetrics struct {
	SiteID     int64          `json:"site_id"`
	Domain     string         `json:"domain"`
	Total      int            `json:"total"`
	Blocked    int            `json:"blocked"`
	ByClass    map[string]int `json:"by_class"`
	Latency    LatencyStats   `json:"latency_ms"`
	TopRules   []RuleHit      `json:"top_rules"`
	BackendErr int            `json:"backend_errors"`
}

type BackendHealthInfo struct {
	SiteID  int64  `json:"site_id"`
	Domain  string `json:"domain"`
	URL     string `json:"url"`
	Healthy bool   `json:"healthy"`
}

// Snapshot mengambil agregat dan mereset buffer per-request (started tetap).
func (c *MetricsCollector) Snapshot(keepBuffer bool) MetricsSnapshot {
	if c == nil {
		return MetricsSnapshot{GeneratedAt: time.Now().UTC()}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now().UTC()
	snap := MetricsSnapshot{
		GeneratedAt: now,
		WindowStart: c.started.UTC(),
		Total:       c.total,
		Blocked:     c.blocked,
		ByClass:     map[string]int{},
		TopIPs:      buildIPHits(c.byIP, 10),
		BlockedByIP: buildIPHits(c.blockByIP, 10),
		TopRules:    buildRuleHits(c.byRule, c.byRuleNm, 10),
		Backends:    backendInfos(c.backends),
	}
	for k, v := range c.byClass {
		snap.ByClass[statusClassName(k)] = v
	}
	snap.Latency = statsOf(c.latency)
	for id, sm := range c.bySite {
		classes := map[string]int{}
		for k, v := range sm.ByClass {
			classes[statusClassName(k)] = v
		}
		snap.Sites = append(snap.Sites, SiteMetrics{
			SiteID:     id,
			Domain:     sm.Domain,
			Total:      sm.Total,
			Blocked:    sm.Blocked,
			ByClass:    classes,
			Latency:    statsOf(sm.Latency),
			TopRules:   buildRuleHits(sm.Rules, sm.RuleNames, 5),
			BackendErr: sm.Backend,
		})
	}
	sort.Slice(snap.Sites, func(i, j int) bool { return snap.Sites[i].Total > snap.Sites[j].Total })

	if !keepBuffer {
		c.resetLocked()
	}
	return snap
}

// Reset mengosongkan seluruh buffer dan memulai jendela baru.
func (c *MetricsCollector) Reset() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.resetLocked()
	c.mu.Unlock()
}

func (c *MetricsCollector) resetLocked() {
	c.started = time.Now()
	c.total = 0
	c.blocked = 0
	c.byClass = map[int]int{}
	c.latency = nil
	c.byRule = map[string]int{}
	c.byRuleNm = map[string]string{}
	c.byIP = map[string]int{}
	c.blockByIP = map[string]int{}
	c.bySite = map[int64]*siteMetric{}
}

func statusClass(code int) int {
	switch {
	case code >= 200 && code < 300:
		return 2
	case code >= 300 && code < 400:
		return 3
	case code >= 400 && code < 500:
		return 4
	case code >= 500:
		return 5
	}
	return 0
}

func statusClassName(class int) string {
	switch class {
	case 2:
		return "2xx"
	case 3:
		return "3xx"
	case 4:
		return "4xx"
	case 5:
		return "5xx"
	}
	return "other"
}

func statsOf(v []int) LatencyStats {
	if len(v) == 0 {
		return LatencyStats{}
	}
	cp := append([]int(nil), v...)
	sort.Ints(cp)
	sum := 0
	for _, n := range cp {
		sum += n
	}
	pct := func(p float64) int {
		if len(cp) == 0 {
			return 0
		}
		idx := int(float64(len(cp)-1) * p)
		if idx < 0 {
			idx = 0
		}
		if idx >= len(cp) {
			idx = len(cp) - 1
		}
		return cp[idx]
	}
	return LatencyStats{
		Avg:         float64(sum) / float64(len(cp)),
		P50:         pct(0.5),
		P95:         pct(0.95),
		Max:         cp[len(cp)-1],
		SampleCount: len(cp),
	}
}

func buildRuleHits(m map[string]int, names map[string]string, limit int) []RuleHit {
	out := make([]RuleHit, 0, len(m))
	for id, n := range m {
		out = append(out, RuleHit{RuleID: id, Name: names[id], Count: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].RuleID < out[j].RuleID
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func buildIPHits(m map[string]int, limit int) []IPHit {
	out := make([]IPHit, 0, len(m))
	for ip, n := range m {
		out = append(out, IPHit{IP: ip, Count: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].IP < out[j].IP
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func backendInfos(in []BackendHealthSample) []BackendHealthInfo {
	out := make([]BackendHealthInfo, 0, len(in))
	for _, b := range in {
		out = append(out, BackendHealthInfo{SiteID: b.SiteID, Domain: b.Domain, URL: b.URL, Healthy: b.Healthy})
	}
	return out
}
