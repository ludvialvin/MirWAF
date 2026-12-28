// Package web menyajikan dashboard SPA (Tailwind). Pada build normal, seluruh
// template dan aset statis di-embed ke binary. Saat pengembangan, handler
// dapat membaca aset langsung dari disk (lihat Handler(dev)).
package web

import (
	"embed"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
)

//go:embed all:templates all:static
var files embed.FS

// Handler mengembalikan handler HTTP untuk dashboard.
// Bila dev bernilai true, template dan aset statis dibaca langsung dari disk
// (internal/web/templates & internal/web/static relatif terhadap direktori
// kerja) sehingga perubahan CSS/JS/HTML saat watch langsung terlihat dengan
// refresh browser tanpa restart/rebuild. Untuk produksi gunakan dev=false
// agar aset yang di-embed yang disajikan.
func Handler(dev bool) http.Handler {
	mux := http.NewServeMux()

	if dev {
		staticDir := filepath.Join("internal", "web", "static")
		templatePath := filepath.Join("internal", "web", "templates", "index.html")

		fileServer := http.FileServer(http.Dir(staticDir))
		mux.Handle("/static/", http.StripPrefix("/static/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Jangan cache saat pengembangan agar perubahan langsung terlihat.
			w.Header().Set("Cache-Control", "no-store")
			fileServer.ServeHTTP(w, r)
		})))

		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			data, err := os.ReadFile(templatePath)
			if err != nil {
				http.Error(w, "dashboard tidak tersedia (WAF_DEV_STATIC=true): jalankan dari root proyek. "+err.Error(), http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			_, _ = w.Write(data)
		})
		return mux
	}

	// Static assets (embedded)
	staticFS, err := fs.Sub(files, "static")
	if err != nil {
		return http.NotFoundHandler()
	}
	mux.Handle("/static/", http.StripPrefix("/static/", http.FileServer(http.FS(staticFS))))

	// SPA: sajikan index.html untuk semua path yang tidak cocok
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		data, err := files.ReadFile("templates/index.html")
		if err != nil {
			http.Error(w, "dashboard tidak tersedia", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(data)
	})
	return mux
}
