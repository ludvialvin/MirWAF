package api

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// totpSecretKey adalah key setting untuk secret TOTP per pengguna.
func totpSettingKey(username string) string { return "totp_secret_" + username }
func totpEnabledKey(username string) string { return "totp_enabled_" + username }

// generateTOTPSecret membuat secret base32 acak (160 bit).
func generateTOTPSecret() (string, error) {
	buf := make([]byte, 20)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(buf), nil
}

// totpCode menghitung kode TOTP 6 digit pada waktu t (RFC 6238, SHA-1).
func totpCode(secret string, t time.Time) string {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimSpace(secret)))
	if err != nil {
		return ""
	}
	counter := uint64(t.Unix() / 30)
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	bin := (uint32(sum[offset])&0x7f)<<24 | uint32(sum[offset+1])<<16 | uint32(sum[offset+2])<<8 | uint32(sum[offset+3])
	return fmt.Sprintf("%06d", bin%1000000)
}

// verifyTOTP memeriksa kode dengan toleransi ±1 jendela (30 detik).
func verifyTOTP(secret, code string) bool {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return false
	}
	now := time.Now()
	for i := -1; i <= 1; i++ {
		if totpCode(secret, now.Add(time.Duration(i)*30*time.Second)) == code {
			return true
		}
	}
	return false
}

// handleSetupTOTP membuat secret 2FA baru dan mengembalikan URI otpauth.
func (s *Server) handleSetupTOTP(w http.ResponseWriter, r *http.Request) {
	c := currentUser(r)
	if c == nil {
		writeError(w, http.StatusUnauthorized, "belum login")
		return
	}
	secret, err := generateTOTPSecret()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "gagal membuat secret")
		return
	}
	if err := s.store.SetSetting(totpSettingKey(c.Username), secret); err != nil {
		writeError(w, http.StatusInternalServerError, "gagal menyimpan secret")
		return
	}
	uri := fmt.Sprintf("otpauth://totp/MirWAF:%s?secret=%s&issuer=MirWAF", c.Username, secret)
	writeJSON(w, http.StatusOK, map[string]interface{}{"secret": secret, "otpauth_uri": uri})
}

// handleEnableTOTP memverifikasi kode dan mengaktifkan 2FA untuk pengguna.
func (s *Server) handleEnableTOTP(w http.ResponseWriter, r *http.Request) {
	c := currentUser(r)
	if c == nil {
		writeError(w, http.StatusUnauthorized, "belum login")
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "payload tidak valid")
		return
	}
	secret, err := s.store.GetSetting(totpSettingKey(c.Username))
	if err != nil || secret == "" {
		writeError(w, http.StatusBadRequest, "secret 2FA belum disiapkan")
		return
	}
	if !verifyTOTP(secret, req.Code) {
		writeError(w, http.StatusUnauthorized, "kode 2FA salah")
		return
	}
	if err := s.store.SetSetting(totpEnabledKey(c.Username), "true"); err != nil {
		writeError(w, http.StatusInternalServerError, "gagal mengaktifkan 2FA")
		return
	}
	s.audit("user.totp.enable", c.Username)
	writeJSON(w, http.StatusOK, map[string]string{"status": "enabled"})
}

// handleDisableTOTP mematikan 2FA untuk pengguna login.
func (s *Server) handleDisableTOTP(w http.ResponseWriter, r *http.Request) {
	c := currentUser(r)
	if c == nil {
		writeError(w, http.StatusUnauthorized, "belum login")
		return
	}
	_ = s.store.SetSetting(totpEnabledKey(c.Username), "false")
	s.audit("user.totp.disable", c.Username)
	writeJSON(w, http.StatusOK, map[string]string{"status": "disabled"})
}
