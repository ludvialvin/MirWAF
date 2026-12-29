package ai

import (
	"context"
	"log"
	"time"

	"mirwaf/internal/model"
	"mirwaf/internal/store"
)

// cveWatchKey menyimpan waktu sinkronisasi CVE terakhir.
const cveWatchKey = "cve_last_sync"

// RunCVEWatchOnce menyinkronkan feed CVE baru dan membuat insight untuk CVE
// berisiko tinggi (severity high/critical) yang baru muncul. Mengembalikan
// jumlah CVE baru.
func RunCVEWatchOnce(ctx context.Context, st *store.Store) (int, error) {
	before, _ := st.ListCVEFeeds(500)
	known := make(map[string]bool, len(before))
	for _, c := range before {
		known[c.CVEID] = true
	}
	if _, err := SyncNVD(ctx, st, "", 20); err != nil {
		return 0, err
	}
	after, _ := st.ListCVEFeeds(500)
	var created int
	for _, c := range after {
		if known[c.CVEID] {
			continue
		}
		if c.Severity != "HIGH" && c.Severity != "CRITICAL" && c.CVSS < 7.0 {
			continue
		}
		_ = st.CreateInsight(&model.AIInsight{
			Kind:       "cve",
			Severity:   "high",
			Title:      "CVE baru: " + c.CVEID,
			Content:    c.Summary,
			Confidence: 0.9,
			Refs:       "cve:" + c.CVEID,
		})
		created++
	}
	_ = st.SetSetting(cveWatchKey, time.Now().UTC().Format(time.RFC3339))
	return created, nil
}

// StartCVEWatch menjalankan evaluasi CVE berkala (default tiap 6 jam).
func StartCVEWatch(ctx context.Context, st *store.Store, interval time.Duration) {
	if interval <= 0 {
		interval = 6 * time.Hour
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if _, err := RunCVEWatchOnce(ctx, st); err != nil {
					log.Printf("[cve-watch] sinkronisasi gagal: %v", err)
				}
			}
		}
	}()
}
