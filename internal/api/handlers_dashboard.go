package api

import (
	"log"
	"net/http"
	"sort"
	"strconv"
	"time"
)

// handleDashboardSummary mengembalikan ringkasan statistik untuk dashboard.
func (s *Server) handleDashboardSummary(w http.ResponseWriter, r *http.Request) {
	total24, blocked24, allowed24, _ := s.store.RecentStats(24)
	total7, blocked7, _, _ := s.store.RecentStats(24 * 7)

	sites, _ := s.store.ListSites()
	rules, _ := s.store.ListRules()
	enabledRules := 0
	for _, rl := range rules {
		if rl.Enabled {
			enabledRules++
		}
	}
	certs, _ := s.store.ListCertificates()
	expiring := 0
	var minDays = 9999
	for _, c := range certs {
		if c.NotAfter != nil {
			if c.DaysLeft < minDays {
				minDays = c.DaysLeft
			}
			if c.DaysLeft < 30 {
				expiring++
			}
		}
	}
	if minDays == 9999 {
		minDays = 0
	}
	insights, _ := s.store.ListInsights(20)
	unack := 0
	for _, in := range insights {
		if !in.Acknowledged {
			unack++
		}
	}
	totalAttackers := 0
	if atk, err := s.store.TopAttackers(5); err == nil {
		totalAttackers = len(atk)
	}
	providers, _ := s.store.ListAIProviders()
	aiEnabled := 0
	for _, p := range providers {
		if p.Enabled {
			aiEnabled++
		}
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"requests_24h":         total24,
		"blocked_24h":          blocked24,
		"allowed_24h":          allowed24,
		"requests_7d":          total7,
		"blocked_7d":           blocked7,
		"block_rate":           blockRate(blocked24, total24),
		"sites_total":          len(sites),
		"rules_total":          len(rules),
		"rules_active":         enabledRules,
		"certs_total":          len(certs),
		"certs_expiring_soon":  expiring,
		"cert_min_days_left":   minDays,
		"ai_insights_unacked":  unack,
		"ai_providers_enabled": aiEnabled,
		"top_attackers":        lenAttackersCount(totalAttackers),
		"waf_mode":             s.cfg.DefaultMode,
		"generated_at":         time.Now().UTC(),
	})
}

func blockRate(blocked, total int) float64 {
	if total == 0 {
		return 0
	}
	return float64(blocked) * 100 / float64(total)
}

func lenAttackersCount(n int) int { return n }

// handleDashboardTimeseries mengembalikan data grafik 24 jam.
func (s *Server) handleDashboardTimeseries(w http.ResponseWriter, r *http.Request) {
	stats, err := s.store.HourlyRequestStats(24)
	if err != nil {
		log.Printf("[dashboard] gagal memuat timeseries: %v", err)
		writeError(w, http.StatusInternalServerError, "gagal memuat timeseries")
		return
	}
	type point struct {
		Hour    string `json:"hour"`
		Total   int    `json:"total"`
		Blocked int    `json:"blocked"`
	}
	now := time.Now().UTC().Truncate(time.Hour)
	points := make([]point, 0, 24)
	for i := 23; i >= 0; i-- {
		t := now.Add(-time.Duration(i) * time.Hour)
		key := t.Format("2006-01-02T15:00:00")
		p := point{Hour: key}
		if v, ok := stats[key]; ok {
			p.Total, p.Blocked = v[0], v[1]
		}
		points = append(points, p)
	}
	sort.Slice(points, func(i, j int) bool { return points[i].Hour < points[j].Hour })
	attackers, _ := s.store.TopAttackers(8)
	writeJSON(w, http.StatusOK, map[string]interface{}{"points": points, "top_attackers": attackers})
}

// parseID membaca path parameter {id}.
func parseID(r *http.Request, name string) (int64, bool) {
	v := r.PathValue(name)
	id, err := strconv.ParseInt(v, 10, 64)
	return id, err == nil && id > 0
}
