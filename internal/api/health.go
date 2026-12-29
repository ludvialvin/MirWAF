package api

import (
	"net/http"
	"strconv"
)

// handleHealthz mengembalikan status kesehatan layanan (liveness/readiness)
// untuk dipakai Docker healthcheck atau load balancer.
func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":  "ok",
		"service": "mirwaf",
	})
}

// handleMetrics menyajikan metrik Prometheus dalam format teks sederhana.
// Metrik berasal dari store (agregat 24 jam).
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	total, blocked, allowed, _ := s.store.RecentStats(24)
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	var b []byte
	appendf := func(line string) {
		b = append(b, line...)
		b = append(b, '\n')
	}
	appendf("# HELP mirwaf_requests_24h_total Total request dalam 24 jam terakhir.")
	appendf("# TYPE mirwaf_requests_24h_total gauge")
	appendf("mirwaf_requests_24h_total " + strconv.Itoa(total))
	appendf("# HELP mirwaf_requests_24h_blocked Jumlah request diblokir dalam 24 jam terakhir.")
	appendf("# TYPE mirwaf_requests_24h_blocked gauge")
	appendf("mirwaf_requests_24h_blocked " + strconv.Itoa(blocked))
	appendf("# HELP mirwaf_requests_24h_allowed Jumlah request diizinkan dalam 24 jam terakhir.")
	appendf("# TYPE mirwaf_requests_24h_allowed gauge")
	appendf("mirwaf_requests_24h_allowed " + strconv.Itoa(allowed))
	appendf("# HELP mirwaf_up Status layanan (1 = aktif).")
	appendf("# TYPE mirwaf_up gauge")
	appendf("mirwaf_up 1")
	_, _ = w.Write(b)
}
