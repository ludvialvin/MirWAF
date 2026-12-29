package waf

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestExtractMultipartPayload(t *testing.T) {
	body := "--X\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n<script>alert(1)</script>\r\n--X--\r\n"
	got := extractMultipartPayload(body)
	if !strings.Contains(got, "q") || !strings.Contains(got, "<script>alert(1)</script>") {
		t.Fatalf("multipart payload tidak terekstrak: %q", got)
	}
}

func TestFlattenJSONPayload(t *testing.T) {
	body := `{"user":{"name":"admin","bio":"<script>alert(1)</script>"},"n":1}`
	got := flattenJSONPayload(body)
	if !strings.Contains(got, "<script>alert(1)</script>") || !strings.Contains(got, "bio") {
		t.Fatalf("json nested tidak terflatkan: %q", got)
	}
	if flattenJSONPayload("not json") != "" {
		t.Fatalf("bukan JSON harus kosong")
	}
}

func TestInspectDetectsNestedJSONAndMultipart(t *testing.T) {
	eng := newTestEngine(t)
	jsonBody := `{"a":{"b":"<script>alert(1)</script>"}}`
	req := httptest.NewRequest(http.MethodPost, "/api", strings.NewReader(jsonBody))
	req.Header.Set("Content-Type", "application/json")
	if m := eng.Inspect(req, "block"); !m.Blocked {
		t.Fatalf("payload JSON nested harus terdeteksi: %+v", m)
	}

	mp := "--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x.txt\"\r\n\r\n<script>alert(1)</script>\r\n--B--\r\n"
	req2 := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(mp))
	req2.Header.Set("Content-Type", "multipart/form-data; boundary=B")
	if m := eng.Inspect(req2, "block"); !m.Blocked {
		t.Fatalf("payload multipart harus terdeteksi: %+v", m)
	}
}
