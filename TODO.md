# TODO — MirWAF

Daftar tugas pengembangan. `[x]` selesai (v1.0.0), `[ ]` rencana.

## ✅ Selesai (v1.0.0)

### Fondasi
- [x] Struktur proyek Go modular (`cmd`, `internal/*`), konfigurasi via environment
- [x] Database SQLite (modernc, tanpa CGO) + migrasi otomatis
- [x] Seeding idempoten: admin, 27 aturan WAF bawaan, 14 referensi CVE, provider AI default
- [x] Autentikasi JWT + bcrypt + cookie HttpOnly
- [x] Dashboard SPA Tailwind di-embed ke binary

### WAF
- [x] Aturan SQLi, XSS, path traversal/LFI, command injection, SSRF, request smuggling, RCE/deserialization, bot/scanner
- [x] Deteksi payload ter-URL-encode & normalisasi komentar SQL
- [x] Mode block/monitor per situs
- [x] Rate limiting sliding-window & IP block/allow list
- [x] Aturan custom (regex RE2) + toggle + reload engine
- [x] CVE Feed dari NVD + tombol mitigasi otomatis sesuai kelas kerentanan

### Proxy
- [x] Multi-backend weighted round-robin
- [x] Health check TCP berkala (30 detik)
- [x] Proxy Host → site (termasuk `www.`)
- [x] Logging request lengkap (IP, method, path, status, aksi, aturan, latensi)
- [x] Dukungan `CF-Connecting-IP` / `X-Forwarded-For`

### SSL & Let's Encrypt
- [x] Multiple sertifikat custom (validasi cert/key, info kedaluwarsa)
- [x] Multiple akun ACME (produksi/staging/custom)
- [x] Penerbitan via HTTP-01 challenge
- [x] Auto-renew berkala untuk sertifikat < 30 hari
- [x] Pemilihan sertifikat SNI + wildcard
- [x] Listener HTTPS dinamis

### Cloudflare
- [x] Verifikasi token & daftar zona
- [x] Hubungkan situs ke zona otomatis
- [x] Baca DNS records & zone settings
- [x] Ubah zone setting & purge cache

### AI Monitoring
- [x] Provider kustom OpenAI-compatible (nama, base URL, key, model, extra headers, default)
- [x] Uji koneksi provider
- [x] Monitoring berkala + tombol jalankan sekarang
- [x] Toggle on/off AI monitoring dari UI, status tersimpan di database dan bertahan setelah restart
- [x] AI monitoring default nonaktif (`WAF_AI_MONITOR=false`)
- [x] Heuristik anomali (lonjakan blokir IP, aturan sering terpicu)
- [x] Ringkasan naratif AI (RINGKASAN/RISIKO/REKOMENDASI)
- [x] Insight tersimpan + acknowledge/hapus
- [x] **AI Assistant** chat di halaman Site Config: preset pertanyaan keamanan/konfigurasi, riwayat per situs di browser, konteks aturan/SSL/security/log, diagnosis false block (mis. GET terblokir) dengan rekomendasi rule-off per situs atau mode monitor
- [x] **Agen operasional**: collector metrik proxy (latensi p50/p95, kelas status, top rule/IP, blokir per IP, health backend), analyzer heuristik (5xx, block spike global & per situs, latensi, rule agresif, SSL, maintenance, no traffic)
- [x] Laporan JSON berkala (`ai_reports`) dengan retensi 90 hari, API `GET /api/reports`, `GET/DELETE /api/reports/{id}`, `POST /api/reports/run`
- [x] Usulan aksi dengan persetujuan (`agent_actions`): `ip_block`, `waf_mode_monitor`, `rule_disable`, `backend_check`; default tidak dieksekusi otomatis
- [x] Endpoint agen: status, toggle, daftar aksi, approve/reject; setting terpisah `ai_agent_enabled`, `ai_agent_interval`, `ai_agent_retention_days`, `ai_agent_auto_actions`
- [x] UI AI Monitoring: kartu agen, tabel laporan + modal detail, panel persetujuan aksi
- [x] Test unit collector, analyzer, agen, dan handler API laporan/aksi

### UI & Dokumentasi
- [x] Semua menu dashboard: Dashboard, Log, Situs & Proxy, Aturan WAF, IP Rules, CVE, SSL, Let's Encrypt, Cloudflare, AI, Pengaturan
- [x] Request Logs terpisah untuk trafik situs terdaftar (filter per situs) dan menu App Log untuk jejak audit aplikasi
- [x] Konfigurasi Cloudflare dipindahkan dari form situs ke menu Cloudflare (connect/update token, view settings, purge)
- [x] Tombol **Edit** dihapus dari daftar Sites & Proxy (perubahan situs lewat **Config**; tombol Add Site tetap ada)
- [x] Halaman **Site Config** per situs: proxy/upstream, SSL (pilih sertifikat, upload PEM, Let's Encrypt), WAF mode, rule switch per situs, log domain, security headers/CSP/HSTS, maintenance mode
- [x] Grafik trafik 24 jam, kartu statistik, top penyerang
- [x] Responsif (sidebar collapsible di mobile)
- [x] Pilihan tema di Pengaturan: Ikuti Sistem (default) / Gelap / Terang, tersimpan di browser
- [x] Multi-bahasa: English (default) + Bahasa Indonesia, pemilih bahasa di Pengaturan, tersimpan di browser
- [x] README, CHANGELOG, TODO
- [x] Mode pengembangan watch: Tailwind watch, `air` auto-reload Go, `WAF_DEV_STATIC=true`, target `make watch`
- [x] Unit test WAF, proxy, dan AI chat

## 🚧 Rencana Berikutnya

### Keamanan
- [ ] Dukungan CIDR pada IP rules (saat ini pencocokan exact string)
- [ ] Auto-block IP sementara dari lonjakan blokir (integrasi AI insight → IP rule)
- [ ] Challenge page (JS/captcha) untuk aksi `challenge` alih-alih 429 sederhana
- [ ] Proteksi CSRF untuk endpoint berbasis cookie
- [ ] Enkripsi at-rest untuk token Cloudflare & API key AI (mis. AES-GCM dengan master key)
- [ ] Rate limit untuk endpoint login (anti brute force)
- [ ] Dukungan import aturan ModSecurity/OWASP CRS (subset) & sinkronisasi GeoIP
- [ ] Body inspection untuk multipart/form-data dan JSON nested (saat ini body up to 64KB mentah + URL-decode)
- [ ] Rate limit per situs (override ambang global 120 request/menit)
- [ ] IP allow/deny list per situs (di luar daftar IP global)
- [ ] Batas ukuran body & daftar HTTP method yang diizinkan per situs
- [ ] Halaman error kustom per situs (403/429/503)
- [ ] 2FA/TOTP untuk akun admin

### Proxy & TLS
- [x] Konfigurasi header keamanan respons (HSTS, X-Frame-Options, CSP) per situs + maintenance mode
- [ ] WebSocket/HTTP2 end-to-end, dukungan `h2c`
- [ ] Load balancing least-connections & sticky session
- [ ] Per-site timeout/retry/limit ukuran body yang dapat diatur dari UI
- [ ] HTTP-01 challenge otomatis aktif pada domain yang diarahkan; DNS-01 (mis. via Cloudflare API) agar bisa menerbitkan wildcard
- [x] Penerbitan sertifikat langsung dari config situs + pilih sertifikat yang sudah ada

### Cloudflare
- [ ] Manajemen DNS record dari dashboard (create/update/delete A/CNAME)
- [ ] Sinkronisasi status Cloudflare WAF/managed rules (jika tersedia di paket)
- [ ] Simpan token Cloudflare global (terenkripsi) alih-alih per situs saja
- [ ] Dukungan multi-zona per situs

### AI
- [ ] Ekspor laporan agen ke PDF
- [ ] Jadwal laporan harian/mingguan/bulanan terpisah dari interval pemantauan (saat ini laporan mengikuti interval agen)
- [ ] Streaming respons AI & riwayat percakapan lintas perangkat (server-side; saat ini riwayat chat situs disimpan di localStorage browser)
- [ ] Aksi otomatis opsional: buat IP rule / rule WAF dari rekomendasi AI (dengan persetujuan)
- [ ] Konfigurasi prompt/interval/threshold dari UI (settings)
- [ ] Dukungan provider non-OpenAI (Anthropic, Gemini) via adapter
- [ ] Evaluasi berkala CVE feed + notifikasi anomali baru

### UI/UX & Operasional
- [ ] Ikon/font lokal (tanpa Google Fonts) untuk lingkungan offline
- [ ] Paginasi & pencarian server-side untuk log dan CVE
- [ ] Filter multi-kriteria di Log Request (domain, IP, severity)
- [ ] Ekspor log CSV/JSON & statistik periode kustom
- [ ] Multi-user + RBAC (admin/viewer)
- [x] Audit log terpisah dari request log (menu App Log)
- [ ] Dockerfile & docker-compose (volume `./data`), healthcheck endpoint `/healthz`
- [ ] Prometheus metrics (`/metrics`)
- [ ] CI (GitHub Actions): `go test`, `go vet`, build CSS + binary
- [ ] Backup/restore database via UI
- [ ] Dukungan PostgreSQL/MySQL (opsional)
