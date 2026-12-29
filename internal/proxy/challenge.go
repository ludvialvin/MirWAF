package proxy

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"html"
	"net/http"
	"strconv"
	"strings"
	"time"

	"mirwaf/internal/model"
	"mirwaf/internal/waf"
)

// challengeCookieName menyimpan tanda lolos challenge (HMAC + kedaluwarsa).
const challengeCookieName = "waf_challenge"

// challengeSecret mengembalikan kunci HMAC challenge.
func (m *Manager) challengeSecret() []byte {
	m.mu.RLock()
	key := m.challengeKey
	m.mu.RUnlock()
	if len(key) > 0 {
		return key
	}
	sum := sha256.Sum256([]byte("mirwaf-challenge-key"))
	return sum[:]
}

// signChallenge membuat token challenge untuk IP yang berlaku selama ttl.
func (m *Manager) signChallenge(ip string, exp time.Time) string {
	msg := ip + "|" + strconv.FormatInt(exp.Unix(), 10)
	mac := hmac.New(sha256.New, m.challengeSecret())
	mac.Write([]byte(msg))
	return strconv.FormatInt(exp.Unix(), 10) + "." + hex.EncodeToString(mac.Sum(nil))
}

// verifyChallenge memeriksa cookie challenge milik IP dan belum kedaluwarsa.
func (m *Manager) verifyChallenge(r *http.Request, ip string) bool {
	c, err := r.Cookie(challengeCookieName)
	if err != nil || c.Value == "" {
		return false
	}
	parts := strings.SplitN(c.Value, ".", 2)
	if len(parts) != 2 {
		return false
	}
	expUnix, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return false
	}
	exp := time.Unix(expUnix, 0)
	if time.Now().After(exp) {
		return false
	}
	expected := m.signChallenge(ip, exp)
	return hmac.Equal([]byte(c.Value), []byte(expected))
}

// serveChallenge mengirim halaman challenge berbasis JS yang menyetel cookie
// lolos lalu memuat ulang. Request tanpa JS tetap mendapat 429.
func (m *Manager) serveChallenge(w http.ResponseWriter, r *http.Request, match waf.Match, sec model.SiteSecurity) {
	ip := waf.ClientIP(r)
	if r.URL.Query().Get("waf_challenge_pass") == "1" {
		exp := time.Now().Add(30 * time.Minute)
		http.SetCookie(w, &http.Cookie{
			Name: challengeCookieName, Value: m.signChallenge(ip, exp), Path: "/",
			HttpOnly: true, SameSite: http.SameSiteLaxMode, Expires: exp,
		})
		http.Redirect(w, r, r.URL.Path, http.StatusSeeOther)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-WAF-Challenge", "1")
	w.WriteHeader(http.StatusTooManyRequests)
	link := r.URL.Path + "?waf_challenge_pass=1"
	tmpl := `<!DOCTYPE html><html><head><meta charset="utf-8"><title>Verifying your browser</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;display:flex;align-items:center;justify-content:center;height:100vh;margin:0}
.card{max-width:420px;padding:28px;border:1px solid #334155;border-radius:14px;background:#1e293b;text-align:center}
h1{font-size:18px;margin:0 0 10px}p{font-size:13px;color:#94a3b8;margin:0 0 18px}
a.btn{display:inline-block;background:#6366f1;color:#fff;text-decoration:none;padding:10px 18px;border-radius:8px;font-size:13px}</style>
</head><body><div class="card"><h1>Verifying your browser</h1>
<p>This page confirms that your request comes from a real browser. Click to continue.</p>
<a class="btn" id="go" href="` + html.EscapeString(link) + `">Continue</a></div>
<script>setTimeout(function(){location.href=document.getElementById("go").href;},300);</script>
</body></html>`
	_, _ = w.Write([]byte(tmpl))
}
