package proxy

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"mirwaf/internal/model"
)

func TestInIPList(t *testing.T) {
	cases := []struct {
		ip   string
		list string
		want bool
	}{
		{"203.0.113.7", "203.0.113.0/24", true},
		{"203.0.114.7", "203.0.113.0/24", false},
		{"198.51.100.7", "198.51.100.7, 203.0.113.0/24", true},
		{"198.51.100.8", "", false},
		{"10.1.2.3", "10.0.0.0/8\n192.168.0.0/16", true},
	}
	for _, tc := range cases {
		if got := inIPList(tc.ip, tc.list); got != tc.want {
			t.Fatalf("inIPList(%q, %q) = %v, ingin %v", tc.ip, tc.list, got, tc.want)
		}
	}
}

func TestMethodAllowed(t *testing.T) {
	if !methodAllowed("GET", "GET, POST") {
		t.Fatalf("GET harus diizinkan")
	}
	if methodAllowed("DELETE", "GET,POST") {
		t.Fatalf("DELETE tidak boleh diizinkan")
	}
}

func TestWriteCustomErrorUsesPage(t *testing.T) {
	rec := &recorder{header: map[string][]string{}}
	writeCustomError(rec, "<h1>Nope</h1>", 403, `{"error":"x"}`)
	if rec.status != 403 {
		t.Fatalf("status = %d", rec.status)
	}
	if ct := rec.header.Get("Content-Type"); ct != "text/html; charset=utf-8" {
		t.Fatalf("content-type = %q", ct)
	}
}

func TestWriteCustomErrorFallbackJSON(t *testing.T) {
	rec := &recorder{header: map[string][]string{}}
	writeCustomError(rec, "", 429, `{"error":"slow down"}`)
	if rec.status != 429 {
		t.Fatalf("status = %d", rec.status)
	}
	if ct := rec.header.Get("Content-Type"); ct != "application/json" {
		t.Fatalf("content-type = %q", ct)
	}
}

// recorder adalah ResponseWriter minimal untuk test.
type recorder struct {
	header http.Header
	status int
	body   []byte
}

func (r *recorder) Header() http.Header {
	if r.header == nil {
		r.header = http.Header{}
	}
	return r.header
}
func (r *recorder) Write(b []byte) (int, error) { r.body = append(r.body, b...); return len(b), nil }
func (r *recorder) WriteHeader(code int)        { r.status = code }

var _ = model.SiteSecurity{}

func TestPickBackendLeastConn(t *testing.T) {
	r := &siteRouter{}
	b1 := &backend{url: "http://a", weight: 1}
	b2 := &backend{url: "http://b", weight: 1}
	b1.healthy.Store(true)
	b2.healthy.Store(true)
	r.backends = []*backend{b1, b2}
	r.security.UpstreamLBMode = "least_conn"
	b1.active.Store(5)
	got, _ := r.pickBackendFor(nil)
	if got != b2 {
		t.Fatalf("least_conn harus memilih backend dengan beban lebih rendah")
	}
}

func TestPickBackendStickyUsesCookie(t *testing.T) {
	r := &siteRouter{}
	b1 := &backend{url: "http://a", weight: 1}
	b2 := &backend{url: "http://b", weight: 1}
	b1.healthy.Store(true)
	b2.healthy.Store(true)
	r.backends = []*backend{b1, b2}
	r.security.UpstreamLBMode = "sticky"
	req := httptest.NewRequest("GET", "/", nil)
	req.AddCookie(&http.Cookie{Name: "waf_backend", Value: "http://b"})
	got, _ := r.pickBackendFor(req)
	if got != b2 {
		t.Fatalf("sticky harus mengikuti cookie")
	}
}
