package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"

	"mirwaf/internal/model"
	"mirwaf/internal/store"
)

type ctxKey string

const userCtxKey ctxKey = "user"

// Claims adalah klaim JWT untuk sesi pengguna.
type Claims struct {
	UserID   int64  `json:"uid"`
	Username string `json:"username"`
	Role     string `json:"role"`
	jwt.RegisteredClaims
}

// signToken membuat JWT untuk pengguna.
func signToken(secret []byte, u *model.User, ttl time.Duration) (string, error) {
	claims := Claims{
		UserID: u.ID, Username: u.Username, Role: u.Role,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   u.Username,
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(ttl)),
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString(secret)
}

// parseToken memvalidasi JWT dan mengembalikan klaim.
func parseToken(secret []byte, tokenStr string) (*Claims, error) {
	claims := &Claims{}
	token, err := jwt.ParseWithClaims(tokenStr, claims, func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, errors.New("metode tanda tangan tidak didukung")
		}
		return secret, nil
	})
	if err != nil || !token.Valid {
		return nil, errors.New("token tidak valid")
	}
	return claims, nil
}

// AuthMiddleware memeriksa header Authorization: Bearer <token>.
func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if auth == "" {
			if c, err := r.Cookie("waf_token"); err == nil {
				auth = "Bearer " + c.Value
			}
		}
		if !strings.HasPrefix(auth, "Bearer ") {
			writeError(w, http.StatusUnauthorized, "token tidak ditemukan")
			return
		}
		claims, err := parseToken(s.cfg.JWTSecret, strings.TrimPrefix(auth, "Bearer "))
		if err != nil {
			writeError(w, http.StatusUnauthorized, "token tidak valid")
			return
		}
		ctx := context.WithValue(r.Context(), userCtxKey, claims)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func currentUser(r *http.Request) *Claims {
	c, _ := r.Context().Value(userCtxKey).(*Claims)
	return c
}

// randomToken menghasilkan token acak hex dengan jumlah byte tertentu.
func randomToken(n int) string {
	if n <= 0 {
		n = 16
	}
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return ""
	}
	return hex.EncodeToString(buf)
}

// handleLogin memproses POST /api/login.
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Code     string `json:"code"` // kode TOTP bila 2FA aktif
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "payload tidak valid")
		return
	}
	ip := clientIPFromRequest(r)
	if s.loginLimiter != nil && !s.loginLimiter.allow(ip) {
		writeError(w, http.StatusTooManyRequests, "terlalu banyak percobaan login, coba lagi nanti")
		return
	}
	u, err := s.store.GetUserByUsername(strings.TrimSpace(req.Username))
	if err != nil {
		if s.loginLimiter != nil {
			s.loginLimiter.fail(ip)
		}
		writeError(w, http.StatusUnauthorized, "username atau password salah")
		return
	}
	if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(req.Password)) != nil {
		if s.loginLimiter != nil {
			s.loginLimiter.fail(ip)
		}
		writeError(w, http.StatusUnauthorized, "username atau password salah")
		return
	}
	// Verifikasi 2FA bila diaktifkan untuk pengguna ini.
	if enabled, _ := s.store.GetSetting(totpEnabledKey(u.Username)); enabled == "true" {
		secret, _ := s.store.GetSetting(totpSettingKey(u.Username))
		if secret == "" || !verifyTOTP(secret, req.Code) {
			if s.loginLimiter != nil {
				s.loginLimiter.fail(ip)
			}
			writeError(w, http.StatusUnauthorized, "kode 2FA diperlukan atau salah")
			return
		}
	}
	if s.loginLimiter != nil {
		s.loginLimiter.reset(ip)
	}
	token, err := signToken(s.cfg.JWTSecret, u, 24*time.Hour)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "gagal membuat token")
		return
	}
	// Set cookie httpOnly juga agar dashboard SPA bisa memuat token.
	http.SetCookie(w, &http.Cookie{
		Name: "waf_token", Value: token, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode,
		MaxAge: 86400,
	})
	// Cookie CSRF non-HttpOnly agar SPA bisa mengirimnya lewat header.
	csrf := randomToken(24)
	http.SetCookie(w, &http.Cookie{
		Name: csrfCookieName, Value: csrf, Path: "/", HttpOnly: false, SameSite: http.SameSiteLaxMode,
		MaxAge: 86400,
	})
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"token": token,
		"csrf":  csrf,
		"user":  map[string]interface{}{"id": u.ID, "username": u.Username, "role": u.Role},
	})
}

// handleLogout menghapus cookie sesi.
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: "waf_token", Value: "", Path: "/", MaxAge: -1, HttpOnly: true})
	http.SetCookie(w, &http.Cookie{Name: csrfCookieName, Value: "", Path: "/", MaxAge: -1})
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// handleCSRFToken mengembalikan token CSRF sesi (dibuat bila belum ada).
func (s *Server) handleCSRFToken(w http.ResponseWriter, r *http.Request) {
	csrf := ""
	if c, err := r.Cookie(csrfCookieName); err == nil {
		csrf = c.Value
	}
	if csrf == "" {
		csrf = randomToken(24)
		http.SetCookie(w, &http.Cookie{
			Name: csrfCookieName, Value: csrf, Path: "/", HttpOnly: false, SameSite: http.SameSiteLaxMode,
			MaxAge: 86400,
		})
	}
	writeJSON(w, http.StatusOK, map[string]string{"csrf": csrf})
}

// handleMe mengembalikan profil pengguna login.
func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	c := currentUser(r)
	if c == nil {
		writeError(w, http.StatusUnauthorized, "belum login")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"id": c.UserID, "username": c.Username, "role": c.Role})
}

// handleChangePassword mengganti password pengguna login.
func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	c := currentUser(r)
	if c == nil {
		writeError(w, http.StatusUnauthorized, "belum login")
		return
	}
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := readJSON(r, &req); err != nil || len(req.NewPassword) < 6 {
		writeError(w, http.StatusBadRequest, "password baru minimal 6 karakter")
		return
	}
	u, err := s.store.GetUserByUsername(c.Username)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "pengguna tidak ditemukan")
		return
	}
	if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(req.CurrentPassword)) != nil {
		writeError(w, http.StatusBadRequest, "password lama salah")
		return
	}
	if err := s.store.UpdateUserPassword(u.ID, req.NewPassword); err != nil {
		writeError(w, http.StatusInternalServerError, "gagal mengubah password")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

var _ = store.ErrNotFound
