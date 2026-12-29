# MirWAF

Web Application Firewall (WAF) berbasis **Go** dengan dashboard **Tailwind CSS**, reverse proxy multi-backend, terminasi SSL + Let's Encrypt otomatis, integrasi Cloudflare API, dan **AI aktif monitoring** dengan provider kustom (OpenAI-compatible).

---

## ✨ Fitur

### Keamanan (WAF)
- **27 aturan bawaan** berbasis kelas serangan terkini & referensi CVE:
  - SQL Injection (`UNION SELECT`, time-based, tautologi `OR 1=1`, stacked query, `information_schema`)
  - XSS (`<script>`, event handler, `javascript:`, tag berbahaya, `document.cookie`)
  - Path Traversal / LFI (raw & URL-encoded `../`, file sistem, `php://filter`)
  - Command Injection (shell metachar, chained command)
  - SSRF (IP internal, metadata cloud `169.254.169.254`, range privat, skema berbahaya)
  - HTTP Request Smuggling (`Transfer-Encoding` + `Content-Length`, obs-fold/CRLF, duplicated header)
  - Deserialization / RCE (gadget Java/PHP, webshell `eval`/`assert`)
  - Scanner/bot (sqlmap, nikto, nuclei, dll) & probing file sensitif (`.env`, `.git`, `wp-config.php`)
- Deteksi payload **ter-URL-encode** — query/body di-decode sebelum pencocokan, plus normalisasi komentar SQL (`/**/`).
- Mode **block** (tolak 403) dan **monitor** (catat saja) per situs.
- **Rate limiting** sliding window per IP, **IP block/allow list** dengan masa kedaluwarsa opsional.
- Aturan **custom** (regex RE2, target `all/path/query/body/header/user-agent`, aksi `block/challenge/log`).
- **CVE Feed**: referensi CVE tertanam + sinkronisasi live dari **NVD API 2.0**; satu klik "Terapkan" membuat aturan mitigasi dengan pola sesuai kelas kerentanan (SQLi/XSS/traversal/command/SSRF/deserialization).
- Embed rules & database **SQLite** (modernc, tanpa CGO).
- **Challenge page (JS)**: aksi `challenge` menyajikan halaman verifikasi yang menyetel cookie HMAC lolos (30 menit) lalu memuat ulang; klien tanpa JS tetap menerima 429.
- **Body inspection**: payload di multipart/form-data dan JSON bersarang ikut diperiksa.
- **CIDR & IP rules**: entri blokir/allow berbentuk prefiks CIDR; allow spesifik diutamakan.
- **Enkripsi at-rest**: token Cloudflare dan API key provider AI dienkripsi AES-GCM memakai master key di direktori data.
- **2FA/TOTP** untuk akun admin (setup/enable/disable + kode wajib saat login).
- **Multi-user + RBAC**: peran `admin` (penuh) dan `viewer` (read-only).
- **Import aturan ModSecurity/CRS (subset)** via `POST /api/rules/import/modsecurity` dan **import GeoIP** (`POST /api/geoip/import`).

### Proxy & Multi-Backend
- Satu situs dapat memiliki **banyak backend upstream** dengan **weighted round-robin**.
- **Mode load balancing** per situs: `round_robin` (default), `least_conn`, atau `sticky` (cookie `waf_backend`).
- **HTTP/2 (ALPN `h2`)** pada HTTPS dan **h2c** pada listener HTTP.
- **Health check TCP** berkala (30 detik) — backend tidak sehat dilewati otomatis.
- Rotasi domain sesuai `Host` (termasuk `www.` otomatis), pencatatan log per request (IP, method, path, status, aksi, aturan, latensi).
- Dukungan `CF-Connecting-IP`, `X-Forwarded-For`, `X-Real-IP`.

### SSL & Let's Encrypt
- **Multiple sertifikat** custom (upload PEM cert + private key, validasi pasangan kunci).
- **Multiple akun ACME** (email, provider, directory URL) — Let's Encrypt produksi/staging/custom.
- Terbitkan sertifikat via **HTTP-01 challenge** (path `/.well-known/acme-challenge/` dilayani data plane).
- **Auto-renew**: loop 12 jam, memperpanjang sertifikat yang habis < 30 hari bila `auto_renew` aktif.
- Pemilihan sertifikat berdasarkan **SNI** (+ dukungan wildcard & fallback).
- Terminasi **HTTPS** dinamis pada listener data plane (`WAF_ENABLE_TLS=true`).

### Cloudflare
- Verifikasi token API & daftar zona.
- Hubungkan situs ke zona otomatis (cari berdasarkan domain/apex).
- Baca **zone settings** & **DNS records**, ubah setting zona (mis. `ssl`, `min_tls_version`), **purge cache**.
- Token disimpan per situs dan tidak pernah dikirim ke frontend (`has_cf_token` boolean).
- **Semua konfigurasi Cloudflare berada di menu Cloudflare**: daftar seluruh situs terdaftar beserta status koneksi, tombol **Connect**/**Update Token**, **View Settings** (sync DNS & zone settings), dan **Purge Cache**. Form tambah situs hanya mengatur nama, domain, backend, SSL, dan mode WAF — tidak ada input Cloudflare; perubahan situs lainnya dilakukan lewat halaman **Config**.

### Konfigurasi per Situs (tombol Config)
Tombol **Config** pada daftar situs di menu **Sites & Proxy** membuka halaman detail `#/sites/{id}`:
- **Proxy Configuration**: ubah nama, domain, daftar backend upstream beserta weight (weighted round-robin).
- **SSL & Certificate**: aktifkan SSL dan redirect HTTP → HTTPS, pilih sertifikat yang sudah terdaftar, unggah custom PEM cert + private key, atau terbitkan **Let's Encrypt** langsung (memakai akun ACME yang tersedia). Sertifikat yang dipilih untuk situs diprioritaskan saat pemilihan SNI.
- **WAF & Rules**: ubah mode **block**/**monitor** dan lihat seluruh aturan WAF beserta status globalnya. Setiap aturan dapat dimatikan khusus untuk situs tersebut melalui switch per situs; aturan yang nonaktif secara global tetap tidak aktif.
- **Logs for This Domain**: 20 log trafik terbaru untuk domain tersebut, dengan tautan ke **Request Logs** yang sudah terfilter `site_id`.
- **Security** (kontrol tambahan): **Security Headers** (X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy, X-Permitted-Cross-Domain-Policies), **HSTS**, **Content-Security-Policy** kustom, dan **Maintenance Mode** (semua trafik situs dijawab 503 tanpa diteruskan ke backend).
- **AI Assistant** (section paling bawah halaman Config, setelah Proxy, SSL, WAF & Rules, Logs, dan Security): chat kontekstual dengan provider AI default. Tersedia preset pertanyaan konfigurasi/keamanan dan riwayat chat per situs (disimpan di browser). Konteks yang dikirim ke AI mencakup mode WAF, status aturan global dan per situs beserta pattern-nya, pengaturan keamanan, SSL, serta 30 log terbaru; server juga mengelompokkan request terblokir per method dan rule. Untuk kasus false block (misalnya GET yang sah ikut diblokir), AI diminta mengidentifikasi Rule ID penyebab dari log, menjelaskan sebabnya, dan merekomendasikan langkah paling aman (memperbaiki aplikasi, menonaktifkan rule tertentu untuk situs ini, atau sementara memakai mode monitor). AI hanya memberi saran dan tidak mengubah pengaturan. Memerlukan provider AI yang aktif di menu **AI Monitoring**.

### AI Aktif Monitoring
- **Provider non-OpenAI**: adapter **Anthropic** (Messages API) dan **Google Gemini** (generateContent) dideteksi otomatis dari base URL.
- **Streaming** jawaban chat situs (SSE) dan **riwayat percakapan server-side** per situs/pengguna.
- **Ekspor laporan PDF** (`GET /api/reports/{id}/pdf`) dan **CVE watch berkala** (insight untuk CVE high/critical baru).
- **Provider kustom OpenAI-compatible** (OpenAI, OpenRouter, Ollama, LM Studio, dsb): nama, base URL, API key, model, extra headers, provider default.
- **Monitoring berkala** (default 300 detik) menganalisis log WAF 24 jam. **Default nonaktif** — nyalakan lewat toggle di kartu "Monitoring Aktif" (atau set `WAF_AI_MONITOR=true` sebelum start pertama):
  - Heuristik lokal untuk lonjakan blokir per IP (≥20/24j) dan aturan yang sering terpicu.
  - Ringkasan naratif (RINGKASAN/RISIKO/REKOMENDASI) dari provider AI default.
- Insight tersimpan dengan severity, confidence, tombol acknowledge/hapus, dan tombol **Jalankan Analisis Sekarang**.
- **Toggle on/off AI monitoring** di kartu "Monitoring Aktif": status tersimpan di database (`ai_monitor_enabled`), tetap berlaku setelah restart, dan dapat diubah kapan saja tanpa memulai ulang server.
- Uji koneksi provider langsung dari menu.

### Agen Operasional (AI Operations Agent)
- **Agen pemantauan aktif**: setiap interval mengumpulkan metrik request dari proxy (total, blokir, kelas status 2xx–5xx, latensi p50/p95/max, top rule, top IP, error backend) dan status health check backend, lalu menjalankannya melalui analyzer heuristik.
- **Analyzer deterministik** mendeteksi: lonjakan error 5xx/backend, rasio blokir tinggi (global dan per situs), latensi p95 tinggi, aturan agresif, backend tidak sehat, tidak ada trafik, serta masalah SSL (`ssl_without_cert`, `force_https_without_ssl`, sertifikat kedaluwarsa/hampir kedaluwarsa, `cert_selected_ssl_off`) dan maintenance mode.
- **Laporan JSON** (`ai_reports`): periode jendela, severity, ringkasan, metrik lengkap, daftar temuan, narasi AI (atau heuristik lokal bila provider belum punya API key), dan usulan aksi. Tersedia dari menu **AI Monitoring** (lihat/unduh, hapus, **Jalankan Laporan Sekarang**) atau API `GET /api/reports`.
- **Retensi 90 hari** (dapat diubah lewat `WAF_AGENT_RETENTION_DAYS` atau setting `ai_agent_retention_days`); laporan lama dipangkas otomatis setiap siklus.
- **Usulan aksi dengan persetujuan**: aksi tidak pernah dijalankan otomatis secara default (`AutoActions=false`). Usulan menunggu tombol **Setujui & Terapkan** / **Tolak** di UI:
  - `ip_block` — blokir IP yang paling sering memicu WAF (dari metrik blokir per IP).
  - `waf_mode_monitor` — ubah situs tertentu ke mode monitor.
  - `rule_disable` — nonaktifkan rule tertentu hanya untuk satu situs.
  - `backend_check` — rekomendasi pemeriksaan backend.
- Aksi otomatis opsional dapat diaktifkan eksplisit lewat setting `ai_agent_auto_actions=true` (default off).
- Status agen (`running`, `enabled`, interval, retensi, `last_run`, `last_error`) tersedia di `GET /api/agent/status`; toggle di UI memakai setting `ai_agent_enabled` yang terpisah dari `ai_monitor_enabled`.

### Dashboard
- UI dark modern Tailwind CSS (SPA tanpa framework), menu:
  **Dashboard • Log Request • Situs & Proxy • Aturan WAF • IP Rules • CVE Feed • SSL & Sertifikat • Let's Encrypt • Cloudflare • AI Monitoring • App Log • Pengaturan**.
- **Request Logs** menampilkan log trafik request untuk **situs yang terdaftar** (domain, IP, method, path, aksi WAF, rule, status, latensi) dengan filter per situs, aksi, dan rentang waktu.
- **App Log** (menu System) menampilkan jejak audit aplikasi — aksi administratif seperti pembuatan situs/aturan, perubahan provider AI, dan toggle monitoring — terpisah dari trafik situs.
- Grafik trafik 24 jam, kartu statistik, top penyerang, log terbaru.
- **Pilihan tema** di menu Pengaturan: **Ikuti Sistem** (default), **Gelap**, atau **Terang**. Preferensi disimpan di browser (`localStorage`), langsung diterapkan tanpa reload, dan saat "Ikuti Sistem" aktif tema mengikuti perubahan preferensi sistem operasi secara real-time. Tema terang memakai CSS variable sehingga seluruh halaman tetap kontras.
- **Multi-bahasa (i18n)** di menu Pengaturan: **English (default)** dan **Bahasa Indonesia**. Preferensi disimpan di `localStorage` (`waf_lang`) dan seluruh UI (sidebar, halaman, modal, toast, tabel) langsung berganti tanpa reload. Format tanggal/angka mengikuti locale, dan pesan error dari API diterjemahkan otomatis saat bahasa Inggris aktif.
- **Logo & favicon SVG** (`/static/logo.svg`): logo perisai dengan huruf M dan pulse line, dipakai di halaman login, sidebar, dan sebagai favicon browser.
- Login JWT (localStorage + cookie HttpOnly), ganti password.

---

## 🧱 Arsitektur

```
mirwaf/
├── cmd/mirwaf/main.go            # entrypoint: API/dashboard, data plane, AI monitor, auto-renew
├── internal/
│   ├── config/                # konfigurasi dari env
│   ├── store/                 # SQLite: migrations, repo, seed (rules/CVE/AI provider), admin
│   ├── model/                 # struct data
│   ├── waf/                   # engine deteksi, rate limit, IP list, client IP
│   ├── proxy/                 # reverse proxy multi-backend, health check, TLS, logging
│   ├── ssl/                   # manager sertifikat, SNI, decode info sertifikat
│   ├── acme/                  # integrasi ACME (lego) + HTTP-01 challenge store
│   ├── cloudflare/            # wrapper Cloudflare API (zones, DNS, settings, purge)
│   ├── ai/                    # klien OpenAI-compatible, monitor aktif, sinkron NVD
│   ├── api/                   # REST API + JWT auth + handlers
│   └── web/                   # embed templates + static (Tailwind CSS & JS SPA)
├── package.json / tailwind.config.js
├── TODO.md / CHANGELOG.md
└── README.md
```

**Port default**:
| Service | Addr | Env |
|---|---|---|
| Dashboard & API | `:8080` | `WAF_DASHBOARD_ADDR` |
| Data plane HTTP (WAF + ACME challenge) | `:8081` | `WAF_HTTP_ADDR` |
| Data plane HTTPS (opsional) | `:8443` | `WAF_HTTPS_ADDR`, aktifkan `WAF_ENABLE_TLS=true` |

Data tersimpan di `./data` (`WAF_DATA_DIR`): `waf.db`, `jwt.secret`.

---

## 🚀 Menjalankan

### Prasyarat
- Go **1.26+** (lihat `go.mod`)
- Node.js 18+ (hanya untuk build ulang CSS Tailwind; CSS hasil build sudah di-embed)

### Langkah
```bash
# 1. Dependensi Go
go mod download

# 2. (Opsional) build ulang CSS Tailwind
npm install
npm run build:css

# 3. Jalankan
export WAF_ADMIN_PASS=admin123        # password awal admin (wajib diganti setelah login)
go run ./cmd/mirwaf

# atau build binary
go build -o mirwaf ./cmd/mirwaf && ./mirwaf
```

Buka **http://localhost:8080**, login:
- username: `admin`
- password: sesuai `WAF_ADMIN_PASS` (default `admin123`)

> **Penting**: ganti password lewat menu **Pengaturan**, dan set `WAF_JWT_SECRET` untuk produksi.

### Menjalankan sebagai proxy
1. Tambah situs di menu **Situs & Proxy** → isi domain, satu atau lebih backend (`http://127.0.0.1:3000`, dst.), pilih mode WAF.
2. Arahkan DNS domain ke server WAF. Untuk TLS, terbitkan sertifikat via **Let's Encrypt** atau upload sertifikat custom lalu aktifkan SSL pada situs.
3. Jalankan dengan `WAF_ENABLE_TLS=true` agar listener HTTPS (:8443 atau `WAF_HTTPS_ADDR=:443`) aktif.

### Mode Pengembangan (Watch)
Agar perubahan saat develop otomatis terlihat tanpa rebuild/restart manual:

```bash
# 1) Sekali saja: pasang dependensi
npm install
go install github.com/air-verse/air@latest   # pastikan $(go env GOPATH)/bin ada di PATH

# 2) Terminal 1 — Tailwind watch: CSS dibuild ulang saat HTML/JS berubah
npm run watch:css          # atau: make watch-css

# 3) Terminal 2 — server Go auto-reload saat file .go berubah
WAF_DEV_STATIC=true air    # atau: make watch-go

# Atau jalankan keduanya sekaligus (butuh air)
make watch
```

Cara kerjanya:
- `WAF_DEV_STATIC=true` membuat server membaca `internal/web/templates/index.html` dan `internal/web/static/*` langsung dari disk (tanpa cache), jadi perubahan HTML/CSS/JS cukup **refresh browser** — server tidak perlu restart. Jalankan dari root proyek.
- `air` memantau file `.go`, membangun ulang, lalu me-restart server otomatis (konfigurasi di `.air.toml`; perubahan HTML/CSS/JS tidak memicu restart karena sudah dilayani dari disk).
- Tanpa `air` tetap bisa: `WAF_DEV_STATIC=true go run ./cmd/mirwaf`, lalu restart manual (Ctrl+C, jalankan lagi) setiap mengubah kode Go; Tailwind watch tetap di terminal terpisah.
- Mode ini **hanya untuk pengembangan**. Untuk produksi biarkan `WAF_DEV_STATIC=false` dan build binary dengan aset ter-embed:

```bash
npm run build:css
go build -o mirwaf ./cmd/mirwaf
```

### Konfigurasi Environment
| Env | Default | Keterangan |
|---|---|---|
| `WAF_DATA_DIR` | `./data` | Lokasi database & kunci |
| `WAF_DASHBOARD_ADDR` | `:8080` | Listener dashboard/API |
| `WAF_HTTP_ADDR` | `:8081` | Listener HTTP data plane (WAF + ACME HTTP-01) |
| `WAF_HTTPS_ADDR` | `:8443` | Listener HTTPS data plane |
| `WAF_ENABLE_TLS` | `false` | Aktifkan listener HTTPS |
| `WAF_JWT_SECRET` | acak (file `data/jwt.secret`) | Secret penandatangan JWT |
| `WAF_ADMIN_USER` / `WAF_ADMIN_PASS` | `admin` / `admin123` | Akun admin awal |
| `WAF_MODE` | `block` | Mode WAF default (`block`/`monitor`) |
| `WAF_ACME_DIRECTORY` | Let's Encrypt produksi | Directory URL ACME default |
| `WAF_AUTO_RENEW` | `true` | Loop auto-renew sertifikat |
| `WAF_AI_MONITOR` | `false` | Aktifkan monitoring AI berkala saat start (default nonaktif; tetap bisa dinyalakan dari UI) |
| `WAF_AI_INTERVAL` | `300` | Interval monitoring AI (detik) |
| `WAF_AGENT_INTERVAL` | `0` | Interval agen operasional (detik); `0` = ikut `WAF_AI_INTERVAL` |
| `WAF_AGENT_RETENTION_DAYS` | `90` | Lama laporan agen disimpan sebelum dipangkas otomatis (hari) |
| `WAF_AI_PROVIDER` / `WAF_AI_MODEL` | `openai` / `gpt-4o-mini` | Nilai awal provider (provider dikelola dari menu AI) |
| `WAF_DEV_STATIC` | `false` | Mode pengembangan: sajikan template & aset statis langsung dari disk (tanpa rebuild). Jangan aktifkan di produksi |

---

## 🧪 Testing

```bash
go test ./...
```

Test yang tersedia:
- `internal/waf`: deteksi SQLi/XSS/traversal/command/SSRF/bot (termasuk payload ter-encode), request normal tidak diblokir, mode monitor, IP block/allow, rate limit.
- `internal/proxy`: weighted round-robin multi-backend, serangan diblokir sebelum backend, logging status/aksi, host tak dikenal → 421.
- `internal/ai`: konteks chat situs (aturan aktif/nonaktif, log GET terblokir, rahasia tidak ikut terkirim) dan klien chat multi-giliran.
- `internal/api`: sanitasi riwayat chat (peran system dari klien ditolak, batas panjang riwayat, penggabungan giliran).

---

## 📡 Referensi API (butuh login, kecuali login)

Semua endpoint mengembalikan JSON. Autentikasi: `Authorization: Bearer <token>` (atau cookie `waf_token`).

| Method & Path | Fungsi |
|---|---|
| `POST /api/login` | Login, mengembalikan token JWT |
| `POST /api/logout` | Hapus cookie sesi |
| `GET /api/me` | Profil pengguna |
| `POST /api/me/password` | Ganti password |
| `GET /api/dashboard/summary` | Statistik dashboard |
| `GET /api/dashboard/timeseries` | Data grafik 24 jam + top penyerang |
| `GET/POST /api/sites` | Daftar / tambah situs (multi-backend) |
| `GET/PUT/DELETE /api/sites/{id}` | Detail / ubah / hapus situs |
| `GET /api/sites/{id}/rules` | Daftar aturan WAF + status efektif untuk situs |
| `PUT /api/sites/{id}/rules/{ruleId}` | Aktif/nonaktifkan aturan khusus situs (`{"enabled": true|false}`) |
| `GET/PUT /api/sites/{id}/security` | Baca / ubah security headers, HSTS, CSP, maintenance mode situs |
| `POST /api/sites/{id}/ai/chat` | Chat AI kontekstual untuk situs (`{"message":"...","history":[...],"lang":"id"}` → `{"reply":"...","provider":"...","model":"..."}`) |
| `POST /api/sites/{id}/cloudflare` | Hubungkan situs ke Cloudflare (token) |
| `POST /api/sites/{id}/cloudflare/sync` | Ambil zone settings + DNS records |
| `GET/POST /api/sites/{id}/cloudflare/settings` | Baca / ubah zone setting |
| `POST /api/sites/{id}/cloudflare/purge` | Purge cache zona |
| `GET/POST /api/rules` | Daftar / tambah aturan WAF |
| `PUT/DELETE /api/rules/{id}` | Ubah / hapus aturan |
| `POST /api/rules/reload` | Reload engine WAF |
| `GET/POST /api/ip-rules` | Daftar / tambah IP rule |
| `DELETE /api/ip-rules/{id}` | Hapus IP rule |
| `GET /api/logs` | Log trafik situs terdaftar (`limit`, `action`, `site_id`, `since` RFC3339); log audit aplikasi tidak disertakan |
| `GET /api/app-logs` | Jejak audit aplikasi (`limit`, `since` RFC3339; default 7 hari terakhir) |
| `GET/POST /api/certificates` | Daftar / unggah sertifikat custom |
| `DELETE /api/certificates/{id}` | Hapus sertifikat |
| `POST /api/certificates/{id}/renew` | Perpanjang sertifikat ACME |
| `GET/POST /api/acme/accounts` | Daftar / tambah akun Let's Encrypt/ACME |
| `DELETE /api/acme/accounts/{id}` | Hapus akun ACME |
| `POST /api/acme/issue` | Terbitkan sertifikat via HTTP-01 |
| `GET /api/acme/renewals` | Sertifikat yang jatuh tempo (<30 hari) |
| `POST /api/cloudflare/verify` | Verifikasi token Cloudflare |
| `GET /api/cloudflare/zones?token=...` | Daftar zona untuk token |
| `GET/POST /api/ai/providers` | Daftar / tambah provider AI |
| `PUT/DELETE /api/ai/providers/{id}` | Ubah / hapus provider |
| `POST /api/ai/providers/{id}/test` | Tes koneksi provider |
| `GET /api/ai/insights` | Daftar insight AI |
| `POST /api/ai/insights/{id}/ack` | Tandai insight dibaca |
| `DELETE /api/ai/insights/{id}` | Hapus insight |
| `POST /api/ai/monitor/run` | Jalankan analisis sekarang |
| `GET /api/ai/monitor/status` | Status monitor AI (`running`, `enabled`, interval, dll) |
| `POST /api/ai/monitor/toggle` | Nyalakan/matikan monitoring AI (`{"enabled": true|false}`), tersimpan permanen |
| `GET /api/reports` | Daftar laporan agen (`limit`, `kind`) |
| `GET /api/reports/{id}` | Detail laporan + aksi usulan terkait |
| `DELETE /api/reports/{id}` | Hapus laporan |
| `POST /api/reports/run` | Jalankan siklus agen sekarang (`{"kind":"on_demand"}`) |
| `GET /api/agent/status` | Status agen operasional (running, interval, retensi, last run) |
| `POST /api/agent/toggle` | Nyalakan/matikan agen (`{"enabled": true|false}`), setting `ai_agent_enabled` |
| `GET /api/agent/actions` | Daftar aksi usulan (`status`, `limit`) |
| `POST /api/agent/actions/{id}/approve` | Setujui dan terapkan aksi |
| `POST /api/agent/actions/{id}/reject` | Tolak aksi |
| `GET /api/logs/export?format=csv|json` | Unduh log sesuai filter |
| `GET /healthz` | Healthcheck publik |
| `GET /metrics` | Metrik Prometheus (teks) |
| `GET /api/backup` | Unduh backup database SQLite |
| `POST /api/backup/restore` | Unggah file restore (diterapkan saat restart) |
| `GET /api/auth/csrf` | Ambil token CSRF sesi cookie |
| `GET/POST /api/users`, `DELETE /api/users/{id}` | Manajemen pengguna (admin/viewer) |
| `POST /api/me/2fa/setup|enable|disable` | 2FA/TOTP pengguna |
| `GET /api/reports/{id}/pdf` | Ekspor laporan agen ke PDF |
| `GET/DELETE /api/sites/{id}/ai/chat/history` | Riwayat percakapan AI situs (server-side) |
| `GET/POST /api/cloudflare/dns`, `DELETE /api/cloudflare/dns/{recordId}` | Manajemen DNS record |
| `POST/GET /api/cloudflare/token` | Token Cloudflare global (terenkripsi) |
| `GET /api/cloudflare/waf` | Status WAF terkelola zona |
| `POST /api/rules/import/modsecurity` | Impor aturan SecRule/CRS (subset) |
| `POST /api/geoip/import` | Impor CSV GeoIP (`cidr,country`) |
| `GET /api/cve` | Daftar CVE feed |
| `POST /api/cve/sync` | Sinkron CVE dari NVD (`keyword`, `limit`) |
| `POST /api/cve/{cve_id}/apply` | Buat aturan mitigasi dari CVE |
| `GET/PUT /api/settings` | Baca / simpan pengaturan key-value |

---

## 🔐 Catatan Keamanan & Operasional

- **Ganti kredensial default** (`WAF_ADMIN_PASS`, password admin) sebelum produksi; JWT secret dibuat acak dan disimpan di `data/jwt.secret` bila tidak di-set.
- Password admin di-hash dengan **bcrypt**.
- Token Cloudflare & API key AI tidak dikembalikan oleh API (field `has_*`), dan `cf_token` situs tidak ditampilkan ke frontend.
- **Let's Encrypt HTTP-01** membutuhkan domain mengarah ke server ini dan port 80 dapat dijangkau publik. Gunakan provider `letsencrypt_staging` untuk pengujian agar tidak terkena rate limit.
- Di balik Cloudflare, pastikan origin hanya menerima trafik dari Cloudflare/firewall server; header `CF-Connecting-IP` dipakai sebagai IP klien.
- Aturan bawaan tidak dapat dihapus, hanya dinonaktifkan. Aturan custom bisa dihapus.
- Rate limit default 120 request/menit/IP (dapat diubah via kode `Engine.SetRateLimit`).
- CVE feed dari NVD dapat di-sync ulang kapan saja; aturan mitigasi dibuat sekali per CVE (409 bila sudah ada).
- Database SQLite disarankan di disk lokal persisten; backup file `data/waf.db`.

---

## 📄 Lisensi

Proyek contoh/internal. Sesuaikan lisensi dengan kebutuhan Anda sebelum distribusi publik.
