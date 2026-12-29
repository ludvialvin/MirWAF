package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestLoginLimiterBlocksAfterMaxFailures(t *testing.T) {
	lim := newLoginLimiter(3, time.Minute)
	for i := 0; i < 3; i++ {
		if !lim.allow("1.2.3.4") {
			t.Fatalf("percobaan ke-%d harus diizinkan", i+1)
		}
		lim.fail("1.2.3.4")
	}
	if lim.allow("1.2.3.4") {
		t.Fatalf("setelah 3 kegagalan harus ditolak")
	}
	// IP lain tidak terpengaruh.
	if !lim.allow("5.6.7.8") {
		t.Fatalf("IP lain tidak boleh terblokir")
	}
	lim.reset("1.2.3.4")
	if !lim.allow("1.2.3.4") {
		t.Fatalf("reset harus memulihkan izin")
	}
}

func TestCSRFForCookieAuth(t *testing.T) {
	srv, st := newAgentAPI(t)
	if _, err := st.CreateUser("admin", "admin123", "admin"); err != nil {
		t.Fatalf("create user: %v", err)
	}

	// Login sukses → respons memuat token CSRF dan cookie.
	loginBody := `{"username":"admin","password":"admin123"}`
	rec := httptest.NewRecorder()
	srv.handleLogin(rec, httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewReader([]byte(loginBody))))
	if rec.Code != http.StatusOK {
		t.Fatalf("login status = %d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Token string `json:"token"`
		CSRF  string `json:"csrf"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Token == "" || resp.CSRF == "" {
		t.Fatalf("token/csrf kosong: %+v", resp)
	}

	cookie := &http.Cookie{Name: csrfCookieName, Value: resp.CSRF}
	protected := srv.requireCSRFForCookie(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"ok": "1"})
	}))

	// Cookie-only mutation tanpa header CSRF → 403.
	req := httptest.NewRequest(http.MethodPut, "/api/settings", nil)
	req.AddCookie(cookie)
	w := httptest.NewRecorder()
	protected.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("tanpa CSRF harus 403, dapat %d", w.Code)
	}

	// Dengan header CSRF yang cocok → lolos.
	req2 := httptest.NewRequest(http.MethodPut, "/api/settings", nil)
	req2.AddCookie(cookie)
	req2.Header.Set(csrfHeaderName, resp.CSRF)
	w2 := httptest.NewRecorder()
	protected.ServeHTTP(w2, req2)
	if w2.Code != http.StatusOK {
		t.Fatalf("dengan CSRF harus 200, dapat %d", w2.Code)
	}

	// Header Bearer dikecualikan dari CSRF.
	req3 := httptest.NewRequest(http.MethodPut, "/api/settings", nil)
	req3.Header.Set("Authorization", "Bearer x")
	w3 := httptest.NewRecorder()
	protected.ServeHTTP(w3, req3)
	if w3.Code != http.StatusOK {
		t.Fatalf("Bearer harus dikecualikan dari CSRF, dapat %d", w3.Code)
	}
}

func TestTOTPCodeAndVerify(t *testing.T) {
	secret, err := generateTOTPSecret()
	if err != nil {
		t.Fatalf("secret: %v", err)
	}
	if len(secret) < 16 {
		t.Fatalf("secret terlalu pendek: %q", secret)
	}
	code := totpCode(secret, time.Now())
	if len(code) != 6 {
		t.Fatalf("kode = %q", code)
	}
	if !verifyTOTP(secret, code) {
		t.Fatalf("kode benar harus lolos")
	}
	if verifyTOTP(secret, "000000") && code != "000000" {
		t.Fatalf("kode salah tidak boleh lolos")
	}
	if verifyTOTP("bukan-secret-valid", "123456") {
		t.Fatalf("secret invalid tidak boleh lolos")
	}
}

func TestRBACViewerReadOnly(t *testing.T) {
	srv, st := newAgentAPI(t)
	if _, err := st.CreateUser("admin", "admin123", "admin"); err != nil {
		t.Fatalf("create admin: %v", err)
	}
	if _, err := st.CreateUser("viewer", "viewer123", "viewer"); err != nil {
		t.Fatalf("create viewer: %v", err)
	}
	users, err := st.ListUsers()
	if err != nil || len(users) != 2 {
		t.Fatalf("list users: %v (%d)", err, len(users))
	}
	// Simulasikan context viewer.
	viewerReq := httptest.NewRequest(http.MethodPost, "/api/sites", nil)
	viewerReq = viewerReq.WithContext(context.WithValue(viewerReq.Context(), userCtxKey, &Claims{Username: "viewer", Role: "viewer"}))
	if !isViewer(viewerReq) {
		t.Fatalf("viewer harus terdeteksi")
	}
	handler := srv.requireAdmin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"ok": "1"})
	}))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, viewerReq)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer POST harus 403, dapat %d", rec.Code)
	}
	// GET tetap diizinkan.
	getReq := httptest.NewRequest(http.MethodGet, "/api/sites", nil)
	getReq = getReq.WithContext(context.WithValue(getReq.Context(), userCtxKey, &Claims{Username: "viewer", Role: "viewer"}))
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, getReq)
	if rec2.Code != http.StatusOK {
		t.Fatalf("viewer GET harus 200, dapat %d", rec2.Code)
	}
}
