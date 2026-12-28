package store

import (
	"path/filepath"
	"testing"
	"time"

	"mirwaf/internal/model"
)

// Pastikan log dengan created_at berpecahan detik (RFC3339Nano) tetap
// terhitung di HourlyRequestStats. Sebelumnya strftime() mengembalikan NULL
// untuk format tersebut sehingga scan gagal dan endpoint timeseries 500.
func TestHourlyRequestStatsFractionalTimestamp(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	base := time.Now().UTC().Truncate(time.Hour).Add(5 * time.Minute)
	entries := []*model.RequestLog{
		{Domain: "example.test", IP: "127.0.0.1", Method: "GET", Path: "/", Status: 200, Action: "allow", CreatedAt: base.Add(123456789 * time.Nanosecond)},
		{Domain: "example.test", IP: "127.0.0.1", Method: "GET", Path: "/admin", Status: 403, Action: "block", CreatedAt: base.Add(time.Minute)},
	}
	for _, e := range entries {
		if err := st.InsertRequestLog(e); err != nil {
			t.Fatalf("InsertRequestLog: %v", err)
		}
	}

	stats, err := st.HourlyRequestStats(24)
	if err != nil {
		t.Fatalf("HourlyRequestStats: %v", err)
	}
	key := base.Truncate(time.Hour).Format("2006-01-02T15:00:00")
	got, ok := stats[key]
	if !ok {
		t.Fatalf("bucket %s tidak ditemukan; stats=%v", key, stats)
	}
	if got[0] != 2 || got[1] != 1 {
		t.Fatalf("bucket %s: total=%d blocked=%d, ingin total=2 blocked=1", key, got[0], got[1])
	}
}
