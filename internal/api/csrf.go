package api

import (
	"crypto/subtle"
	"net/http"
)

// csrfCookieName menyimpan token CSRF acak untuk sesi berbasis cookie.
const csrfCookieName = "waf_csrf"

// csrfHeaderName adalah header yang wajib dikirim untuk request mutasi yang
// autentikasinya berasal dari cookie (bukan Authorization Bearer).
const csrfHeaderName = "X-CSRF-Token"

// requireCSRFForCookie menolak request mutasi berbasis cookie yang tidak
// menyertakan token CSRF yang cocok. Request dengan header Authorization
// (API key/token Bearer) dikecualikan karena tidak rentan CSRF.
func (s *Server) requireCSRFForCookie(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
			next.ServeHTTP(w, r)
			return
		}
		// Autentikasi via header Bearer tidak memerlukan CSRF.
		if r.Header.Get("Authorization") != "" {
			next.ServeHTTP(w, r)
			return
		}
		c, err := r.Cookie(csrfCookieName)
		if err != nil || c.Value == "" {
			writeError(w, http.StatusForbidden, "token CSRF tidak ditemukan")
			return
		}
		got := r.Header.Get(csrfHeaderName)
		if got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(c.Value)) != 1 {
			writeError(w, http.StatusForbidden, "token CSRF tidak valid")
			return
		}
		next.ServeHTTP(w, r)
	})
}
