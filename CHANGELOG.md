# Changelog

Semua perubahan penting pada proyek **MirWAF** didokumentasikan di file ini.
Format mengikuti [Keep a Changelog](https://keepachangelog.com/id/1.1.0/).

## [1.0.13] - 2026-12-29

### Added
- **Challenge page (JS)**: aksi `challenge` kini menyajikan halaman verifikasi yang menyetel cookie HMAC lolos (30 menit) dan memuat ulang, bukan sekadar 429. Request tanpa JS tetap 429.
- **Enkripsi at-rest**: token Cloudflare dan API key provider AI dienkripsi dengan AES-GCM (master key `waf.db.master.key`); nilai lama tanpa prefix tetap terbaca.
- **2FA/TOTP**: pengguna dapat menyiapkan secret, mengaktifkan, dan mematikan 2FA; login mewajibkan kode TOTP saat aktif. Endpoint: `POST /api/me/2fa/setup|enable|disable`.
- **Body inspection**: deteksi payload pada multipart/form-data (nama field/file dan nilai) dan JSON bersarang (flatten nilai).
- **Load balancing**: mode `least_conn` dan `sticky` (cookie `waf_backend`) selain round-robin, diatur per situs lewat `upstream_lb_mode`.
- **HTTP/2 & h2c**: data plane HTTPS menawarkan ALPN `h2`; listener HTTP memakai `h2c`.
- **Multi-user + RBAC**: pengguna dengan peran `admin` (akses penuh) dan `viewer` (read-only). Endpoint `GET/POST /api/users` dan `DELETE /api/users/{id}`; mutasi ditolak untuk viewer.
- **Cloudflare lanjutan**: manajemen DNS record (`GET/POST /api/cloudflare/dns`, `DELETE /api/cloudflare/dns/{recordId}`), token global terenkripsi (`POST/GET /api/cloudflare/token`), multi-zona (`zone_id`), dan status WAF terkelola (`GET /api/cloudflare/waf`).
- **DNS-01 wildcard**: penerbitan lewat DNS-01 Cloudflare (token global) untuk domain `*.example.com`.
- **Ekspor laporan PDF**: `GET /api/reports/{id}/pdf` dan tombol PDF di UI; menampilkan narasi, temuan, metrik, dan usulan aksi.
- **Streaming AI & riwayat server-side**: endpoint chat situs menerima `stream: true` (SSE: `delta`, `done`, `error`); riwayat percakapan disimpan di tabel `chat_history` (`GET/DELETE /api/sites/{id}/ai/chat/history`).
- **Provider AI non-OpenAI**: adapter Anthropic (Messages API) dan Google Gemini (generateContent) dideteksi otomatis dari base URL.
- **CVE watch berkala**: sinkronisasi NVD tiap 6 jam membuat insight untuk CVE high/critical baru.
- **Import aturan ModSecurity/CRS (subset)**: `POST /api/rules/import/modsecurity` mem-parsing baris `SecRule ... @rx` menjadi aturan WAF.
- **Import data GeoIP**: `POST /api/geoip/import` menyimpan CSV `cidr,country` untuk lookup negara.

### Changed
- `requireAdmin` dipasang pada grup API terautentikasi untuk membatasi peran viewer.
- Proxy status recorder kini meneruskan `Flush` sehingga streaming/upgrade bekerja.

## [1.0.12] - 2026-12-29

### Added
- **Dukungan CIDR pada IP rules**: entri blokir/allow berbentuk prefiks CIDR (mis. `203.0.113.0/24`) kini dikenali, dengan allow spesifik diutamakan atas blokir.
- **Auto-block IP sementara**: setting `ai_agent_auto_block_ip` (default nonaktif) dan `ai_agent_auto_block_minutes` (default 60) memblokir IP dengan hit WAF berulang secara otomatis dengan masa berlaku terbatas.
- **Proteksi CSRF**: endpoint berbasis cookie mewajibkan header `X-CSRF-Token` yang cocok dengan cookie `waf_csrf`; request dengan `Authorization: Bearer` dikecualikan. Token tersedia dari respons login dan `GET /api/auth/csrf`.
- **Rate limit login**: maksimal 10 percobaan gagal per menit per IP sebelum dibalas 429.
- **Batas per situs**: ukuran body maksimum, daftar method HTTP yang diizinkan, rate limit per menit, IP allow/deny khusus situs, halaman error kustom 403/429/503, dan timeout upstream per situs.
- **Jadwal laporan berkala**: `ai_agent_report_schedule` (`daily`/`weekly`/`monthly`) berjalan terpisah dari interval pemantauan, dengan waktu terakhir tersimpan di `ai_agent_schedule_last`.
- **Paginasi, pencarian, dan filter log**: `GET /api/logs` menerima `offset`, `domain`, `ip`, `severity`, dan `q`; respons menyertakan `total`. Ditambah UI filter, paginasi, dan tombol ekspor.
- **Ekspor log**: `GET /api/logs/export?format=csv|json` mengunduh log sesuai filter aktif.
- **Healthcheck & metrik**: endpoint publik `GET /healthz` dan `GET /metrics` (format teks Prometheus).
- **Backup & restore database**: `GET /api/backup` mengunduh backup konsisten (VACUUM INTO) dan `POST /api/backup/restore` menampung file restore yang diterapkan saat layanan dimulai ulang; tersedia di halaman Pengaturan.
- **Docker & CI**: `docker-compose.yml`, healthcheck pada `Dockerfile`, dan workflow GitHub Actions (build CSS, cek sintaks JS, `go test`, `go vet`, build binary).
- **Font lokal**: UI memakai font sistem tanpa memuat Google Fonts sehingga bekerja offline.

### Changed
- Pengaturan agen (`ai_agent_*`) diterapkan ulang tanpa restart setiap kali settings diperbarui.

## [1.0.11] - 2026-12-28

### Added
- **Agen operasional AI (Operations Agent)**: memantau server WAF secara berkala, menghasilkan laporan terstruktur, dan mengusulkan tindakan.
  - Collector metrik di proxy (`internal/ai/metrics.go`): total request, jumlah blokir, kelas status 2xx/3xx/4xx/5xx, latensi p50/p95/max, top rule, top IP, blokir per IP, metrik per situs, serta status health backend dari health check.
  - Analyzer heuristik deterministik (`internal/ai/analyzer.go`): lonjakan 5xx/backend, rasio blokir tinggi global dan per situs, latensi p95 tinggi, aturan agresif, backend tidak sehat, tidak ada trafik, masalah SSL/sertifikat, dan maintenance mode.
  - Laporan JSON tersimpan di tabel `ai_reports` (`GET /api/reports`, detail per id, hapus, dan `POST /api/reports/run`), lengkap dengan metrik, temuan, narasi AI/heuristik, dan usulan aksi. Retensi otomatis 90 hari.
  - **Usulan aksi dengan persetujuan**: `ip_block`, `waf_mode_monitor`, `rule_disable`, dan `backend_check` disimpan di tabel `agent_actions` berstatus `pending`. Admin menerapkan lewat **Setujui & Terapkan** atau menolak lewat **Tolak**; aksi otomatis default nonaktif.
  - Endpoint agen: `GET /api/agent/status`, `POST /api/agent/toggle`, `GET /api/agent/actions`, `POST /api/agent/actions/{id}/approve`, `POST /api/agent/actions/{id}/reject`.
  - Konfigurasi: `WAF_AGENT_INTERVAL` (default mengikuti `WAF_AI_INTERVAL`), `WAF_AGENT_RETENTION_DAYS` (default 90), serta setting `ai_agent_enabled`, `ai_agent_interval`, `ai_agent_retention_days`, `ai_agent_auto_actions`.
  - UI halaman **AI Monitoring**: kartu Operations Agent (toggle, status, interval, retensi, last run), tabel laporan dengan tombol View/Delete/Run Report Now, modal detail laporan, dan panel persetujuan aksi.
  - Test unit untuk collector, analyzer, agen, dan handler API persetujuan/penolakan aksi.

### Fixed
- Usulan `waf_mode_monitor` kini berasal dari temuan per situs sehingga selalu memiliki `site_id` dan dapat diterapkan; usulan tanpa parameter wajib ditandai serta tombol setujunya dinonaktifkan.
- Usulan `rule_disable` menyertakan `site_id` dari temuan per situs.
- Narasi AI dilewati bila provider belum memiliki API key (memakai narasi heuristik lokal) sehingga tidak memicu panggilan jaringan yang gagal.
- Toggle agen kini memakai setting sendiri (`ai_agent_enabled`) dan tidak lagi mengubah status AI Monitor (`ai_monitor_enabled`).

## [1.0.10] - 2026-12-28

### Added
- **Logo MirWAF** berupa SVG (`/static/logo.svg`): perisai dengan huruf M dan pulse line, dipakai di halaman login, sidebar, dan sebagai favicon (`rel="icon"` + `apple-touch-icon`).
- **AI Assistant** di halaman **Site Config** (diletakkan sebagai section paling bawah, setelah Security):
  - Chat kontekstual dengan provider AI default (OpenAI-compatible), lengkap dengan preset pertanyaan konfigurasi/keamanan, indikator proses, tombol kirim/hapus, dan riwayat per situs di `localStorage`.
  - Konteks situs yang dikirim ke AI: mode WAF, aturan global dan per situs beserta pattern-nya, pengaturan keamanan, status/expiry sertifikat, serta 30 log terbaru. Server juga mengelompokkan request terblokir per method dan rule.
  - **Diagnosis false block**: untuk keluhan seperti GET yang sah terblokir, AI diminta menemukan Rule ID dari log, menjelaskan penyebab, menilai risiko, lalu merekomendasikan langkah paling aman (matikan rule tersebut hanya untuk situs ini, gunakan mode monitor sementara, atau perbaiki aplikasi/request). AI tidak mengubah pengaturan secara otomatis.
- Endpoint `POST /api/sites/{id}/ai/chat` dengan validasi pesan (maks. 4000 karakter), sanitisasi riwayat (maks. 16 giliran / 8000 karakter; peran `system` dari klien ditolak), serta pesan error ramah untuk provider belum dikonfigurasi atau API key tidak valid.
- Klien AI kini mendukung percakapan multi-giliran (`ChatMessages`) dan system prompt dapat memuat data konteks situs.
- Test untuk konteks false block, keamanan rahasia, klien multi-turn, dan sanitasi riwayat chat.

### Changed
- **Tombol Edit dihapus dari daftar situs di menu Sites & Proxy**; perubahan situs dilakukan melalui tombol **Config**. Tombol **+ Add Site** tetap tersedia untuk menambah situs baru.
- Terjemahan English/Indonesia untuk antarmuka chat dan pesan error baru, serta dokumentasi README/TODO.

## [1.0.9] - 2026-12-28

### Added
- **Halaman Site Config** yang dibuka dari tombol **Config** pada setiap situs di menu **Sites & Proxy** (`#/sites/{id}`):
  - **Proxy Configuration**: ubah nama/domain, daftar backend upstream, dan weight; perubahan diterapkan ulang ke proxy.
  - **SSL & Certificate**: pilih sertifikat yang sudah ada, unggah custom PEM cert + private key, atau terbitkan **Let's Encrypt** via akun ACME; aktifkan SSL dan redirect HTTP → HTTPS.
  - **WAF & Rules**: pilih mode block/monitor; daftar seluruh aturan WAF dengan status global dan **switch per situs** untuk mengaktifkan/menonaktifkan aturan hanya pada domain tersebut.
  - **Logs for This Domain**: 20 log trafik terbaru domain + tautan ke Request Logs yang terfilter per situs.
  - **Security**: **security headers** (X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy, X-Permitted-Cross-Domain-Policies), **HSTS**, **CSP** kustom, dan **Maintenance Mode** (503 tanpa meneruskan ke backend).
- Endpoint baru: `GET/PUT /api/sites/{id}/security`, `GET /api/sites/{id}/rules`, `PUT /api/sites/{id}/rules/{ruleId}`.
- Tabel `site_rule_overrides` (override aturan per situs) dan `site_settings` (pengaturan keamanan per situs).
- SSL Manager memprioritaskan sertifikat yang dipilih eksplisit pada config situs saat memilih sertifikat berdasarkan SNI.

### Changed
- Engine WAF mendukung `InspectForSite` yang melewati aturan yang dimatikan untuk situs tertentu; aturan global nonaktif tetap menjadi master switch.
- Proxy menerapkan security headers/HSTS/CSP dan maintenance mode per situs; status maintenance dicatat sebagai blok dengan rule `SITE-MAINTENANCE`.
- `PUT /api/sites/{id}` tetap mempertahankan konfigurasi Cloudflare yang sudah ada; perubahan Cloudflare tetap melalui menu Cloudflare.
- Request Logs dari halaman config otomatis terfilter `site_id`; menu Request Logs kini membaca parameter `site_id` dari hash URL.

### Testing
- Test baru: override aturan per situs di engine WAF, security headers + maintenance mode di proxy.

## [1.0.8] - 2026-12-28

### Changed
- **Form tambah/edit situs tidak lagi memuat input Cloudflare** (checkbox integrasi, CF Zone ID/Name, Proxied, API token). Form situs kini hanya mengatur nama, domain, backend upstream, SSL/HTTPS, dan mode WAF.
- **Konfigurasi Cloudflare dipusatkan di menu Cloudflare**:
  - Kartu "Cloudflare Sites" menampilkan **semua situs terdaftar** dengan status terhubung/belum; tombol **Connect** (atau **Update Token** bila sudah terhubung), **View Settings**, dan **Purge Cache**.
  - Kolom Cloudflare beserta tombol config/sync/purge dihapus dari tabel **Sites & Proxy**.
- Backend `sitePayload` tidak lagi menerima field `cf_*`; membuat situs selalu berstatus belum terhubung, dan **edit situs mempertahankan konfigurasi Cloudflare yang sudah ada** (tidak lagi menimpanya dengan nilai kosong). Perubahan Cloudflare hanya lewat endpoint `/api/sites/{id}/cloudflare*`.

## [1.0.7] - 2026-12-28

### Added
- **Menu App Log** (grup System) untuk jejak audit aplikasi: aksi administratif dan peristiwa sistem (waktu, event, detail), dengan filter rentang waktu. Data diambil dari endpoint baru `GET /api/app-logs`.
- **Filter situs** pada halaman Request Logs: dropdown berisi situs yang terdaftar (nama — domain), dikirim sebagai parameter `site_id`.

### Changed
- **Request Logs kini hanya menampilkan log trafik request untuk situs yang terdaftar** dan tidak lagi mencampur log audit aplikasi. Backend memfilter baris `action='audit'`, domain `_dashboard`, dan `site_id` yang sudah tidak terdaftar.
- Query store `QueryRequestLogs` (dipakai AI monitoring dan test) juga tidak lagi menyertakan log audit aplikasi; ditambahkan `RequestLogFilter`/`QueryRequestLogsFiltered` untuk filter situs dan pemilihan log aplikasi.
- Menu log aplikasi dipindahkan dari Request Logs ke **App Log** di grup **System**; Settings mengikuti ke grup System. `GET /api/logs` tetap tersedia untuk log trafik, dengan dukungan `site_id`.

### Fixed
- Tidak ada.

## [1.0.6] - 2026-12-28

### Changed
- **AI monitoring default nonaktif**: `WAF_AI_MONITOR` kini default `false` sehingga monitoring berkala tidak berjalan sampai diaktifkan (lewat toggle di menu AI Monitoring, atau set `WAF_AI_MONITOR=true` sebelum start pertama). Preferensi yang sudah tersimpan di database (`ai_monitor_enabled`) tetap dihormati. `.env.example` dan README diperbarui.

### Fixed
- Menu **Settings** gagal dimuat dengan error `Cannot set property className of #<SVGElement> which has only a getter` — ikon tema dan ikon bahasa adalah elemen `<svg>` yang properti `className`-nya read-only; kini kelasnya diubah dengan `setAttribute("class", ...)`.
- Menu **Dashboard** gagal dimuat dengan `failed to load timeseries` saat tabel `requests_log` berisi data — `created_at` tersimpan sebagai RFC3339Nano (9 digit pecahan detik) yang tidak dapat di-parse `strftime()` SQLite sehingga hasilnya `NULL` dan scan baris gagal. Query `HourlyRequestStats` kini menormalisasi timestamp (`substr(created_at, 1, 19)`) untuk filter dan pengelompokan per jam, dan error endpoint dicatat ke log. Ditambahkan regression test `internal/store/hourly_stats_test.go`.

## [1.0.5] - 2026-12-28

### Added
- **Mode pengembangan (watch)** agar perubahan saat develop otomatis terlihat:
  - Env baru `WAF_DEV_STATIC=true` (default `false`): dashboard membaca `internal/web/templates/index.html` dan aset `internal/web/static/*` langsung dari disk tanpa cache, sehingga perubahan HTML/CSS/JS cukup di-refresh di browser tanpa rebuild/restart. Build produksi tetap memakai aset ter-embed.
  - `.air.toml` untuk auto-reload server Go dengan `air` (rebuild + restart saat file `.go` berubah; perubahan aset statis tidak memicu restart).
  - Target Makefile baru: `watch-css`, `watch-go`, dan `watch` (Tailwind watch + air sekaligus; `dev` kini alias `watch-css`); `clean` juga menghapus `tmp/`.
  - Dokumentasi langkah menjalankan mode watch di README (bagian "Mode Pengembangan (Watch)") dan `.env.example`; `/tmp/` (artefak air) ditambahkan ke `.gitignore`.

## [1.0.4] - 2026-12-28

### Added
- **Multi-bahasa (i18n)**: English (default) dan Bahasa Indonesia.
  - Pemilih bahasa di menu **Pengaturan** (kartu "Language") dengan dua pilihan; preferensi disimpan di `localStorage` (`waf_lang`), default English.
  - Modul baru `static/js/i18n.js`: `I18n.t(key, vars)` dengan kamus English→Indonesia (256 entri), `I18n.serverMessage()` untuk menerjemahkan pesan error backend ke Inggris saat bahasa Inggris aktif (83 pesan), serta `applyDocument()` untuk teks statis via atribut `data-i18n`.
  - Seluruh string UI di `app.js`, `pages.js`, `pages2.js`, dan shell `index.html` diubah ke bahasa Inggris sebagai sumber default dan dibungkus `I18n`/`t()`.
  - Format tanggal, waktu, dan angka mengikuti locale aktif (`en-GB` / `id-ID`).
  - Bahasa baru diterapkan tanpa reload: teks statis diperbarui dan halaman aktif dirender ulang otomatis.

### Changed
- `<html lang>` kini diatur dari preferensi bahasa dan default `en`.

## [1.0.3] - 2026-12-28

### Added
- **Toggle on/off AI monitoring** pada kartu "Monitoring Aktif" di menu AI Monitoring.
  - Endpoint baru `POST /api/ai/monitor/toggle` dengan body `{"enabled": true|false}`; mengembalikan status terbaru (`running`, `enabled`, interval, last_run, last_error).
  - Status disimpan di tabel settings dengan key `ai_monitor_enabled`, sehingga pilihan bertahan setelah restart server.
  - Monitoring loop kini mendukung start/stop berulang dengan aman (generation guard agar sesi lama tidak menimpa status sesi baru), dan main memuat preferensi tersimpan saat startup (default mengikuti `WAF_AI_MONITOR`).
  - Badge status dan deskripsi pada kartu ikut mencerminkan kondisi aktif/nonaktif.

### Changed
- Prefix log server menjadi `[mirwaf]`.

## [1.0.2] - 2026-12-28

### Changed
- **Nama aplikasi diganti menjadi MirWAF** — judul halaman, halaman login, sidebar, README, CHANGELOG, TODO, `.env.example`, nama paket npm (`mirwaf-dashboard`), User-Agent sinkronisasi NVD (`MirWAF/1.0`).
- Modul Go diganti `waf-golang` → `mirwaf`, direktori command `cmd/waf` → `cmd/mirwaf`, dan binary hasil build menjadi `mirwaf` (Makefile, Dockerfile, `.gitignore`, README).
- Perintah di dokumentasi diperbarui: `go run ./cmd/mirwaf` dan `go build -o mirwaf ./cmd/mirwaf`.

## [1.0.1] - 2026-12-28

### Added
- **Pemilihan tema (dark mode) di menu Pengaturan** dengan tiga pilihan: **Ikuti Sistem** (default), **Gelap**, dan **Terang**.
  - Preferensi disimpan di `localStorage` (`waf_theme`) dan diterapkan sebelum render (inline script di `<head>`) agar tidak ada kilatan tema.
  - Saat "Ikuti Sistem" aktif, perubahan preferensi tema OS terdeteksi otomatis via `matchMedia`.
  - Palet warna `slate`, `brand`, dan teks aksen dipetakan ke CSS variable di `input.css`/Tailwind config, dengan nilai terang untuk `html.light` sehingga seluruh komponen (card, badge, tombol, input, grafik) tetap kontras.

### Fixed
- Halaman **CVE Feed** menampilkan "fmtDate is not defined" — menambahkan `fmtDate` ke destructuring helper di `pages.js`.
- Tombol close (✕) pada header modal tidak berfungsi — klik pada ikon `<svg>`/`<path>` di dalam tombol tidak lagi dianggap klik area latar; tombol close kini selalu menutup modal, sedangkan klik backdrop tetap hanya menutup bila tepat di latar.

## [1.0.0] - 2026-12-28

### Added
- **WAF Engine** (Go, RE2 regex) dengan 27 aturan bawaan:
  - SQLi, XSS, path traversal/LFI, command injection, SSRF, HTTP request smuggling, deserialization/RCE, scanner/bot & probing file sensitif.
  - Referensi CVE (NVD) pada aturan: CVE-2005-2088 s.d. 2094 (TE/CL smuggling), CVE-2026-17589/18752 (SQLi WordPress), CVE-2026-12747/13203/19573 (Stored XSS), CVE-2026-67395 (path traversal), CVE-2026-67394 (command injection).
  - Deteksi payload ter-URL-encode (query & body di-decode) dan normalisasi komentar SQL.
  - Mode `block` / `monitor` per situs, rate limiting sliding-window, IP block/allow list, aturan custom.
- **Reverse proxy multi-backend**: weighted round-robin, health check TCP berkala, rotasi domain via Host (termasuk `www.`), pencatatan log lengkap, dukungan `CF-Connecting-IP`.
- **SSL & Sertifikat**: upload multiple sertifikat custom (validasi pasangan cert/key), SNI lookup + wildcard, terminasi HTTPS dinamis.
- **Let's Encrypt / ACME** (lego): multiple akun ACME (produksi/staging/custom), penerbitan via HTTP-01 challenge, auto-renew loop 12 jam untuk sertifikat < 30 hari.
- **Integrasi Cloudflare API**: verifikasi token, daftar zona, hubungkan situs ke zona, baca DNS records & zone settings, ubah zone setting, purge cache.
- **AI Aktif Monitoring**: provider kustom OpenAI-compatible (base URL, API key, model, extra headers, default), monitoring berkala 300 detik, heuristik anomali (lonjakan blokir per IP, aturan sering terpicu), ringkasan naratif AI, penyimpanan insight + acknowledge/hapus, uji koneksi provider.
- **CVE Feed**: seed referensi CVE + sinkronisasi live dari NVD API 2.0, tombol "Terapkan" membuat aturan mitigasi sesuai kelas kerentanan (SQLi/XSS/traversal/command/SSRF/deserialization).
- **REST API** lengkap dengan autentikasi JWT (HMAC-SHA256, bcrypt untuk password admin), proteksi seluruh endpoint `/api/*`.
- **Dashboard UI Tailwind CSS** (embed ke binary):
  - Halaman Dashboard (kartu statistik, grafik 24 jam, top penyerang, log terbaru)
  - Log Request (filter aksi & waktu)
  - Situs & Proxy (multi-backend, mode WAF, SSL, integrasi Cloudflare, sync/purge)
  - Aturan WAF (toggle aktif, edit, buat custom, reload engine)
  - IP Rules, CVE Feed, SSL & Sertifikat, Let's Encrypt, Cloudflare, AI Monitoring, Pengaturan (ganti password & settings).
- **Database SQLite** (modernc, tanpa CGO) dengan migrasi otomatis dan seeding idempoten.
- **Dokumentasi**: README, CHANGELOG, TODO.
- **Tests**: unit test engine WAF (deteksi serangan, monitor mode, IP list, rate limit) dan proxy (round-robin, blokir sebelum backend, logging, 421 host tak dikenal).

### Fixed
- Deteksi SQLi gagal untuk payload ter-encode `%20`/`%55` → menambahkan decode URL + normalisasi payload pada target pencocokan.
- Generator JWT secret membaca `/dev/urandom` tanpa batas (OOM) → memakai `crypto/rand`.
- Perbandingan waktu log (`since`) kini memakai `time.Time` agar konsisten dengan format waktu SQLite.
- Aturan mitigasi CVE tidak lagi ber-ID ganda (`CVE-CVE-...`) dan polanya disesuaikan dengan kelas kerentanan.

### Security
- Token Cloudflare dan API key AI tidak pernah dikembalikan ke frontend.
- Aturan bawaan tidak dapat dihapus (hanya dinonaktifkan).
- Sertifikat divalidasi sebelum disimpan; input situs divalidasi.

---

## Rencana Selanjutnya
Lihat [TODO.md](TODO.md) untuk roadmap fitur berikutnya.
