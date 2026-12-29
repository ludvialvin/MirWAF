package api

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// handleBackup membuat backup database dan mengirimkannya sebagai file unduhan.
func (s *Server) handleBackup(w http.ResponseWriter, r *http.Request) {
	if currentUser(r) == nil {
		writeError(w, http.StatusUnauthorized, "belum login")
		return
	}
	dest := filepath.Join(os.TempDir(), fmt.Sprintf("mirwaf-backup-%s.db", time.Now().UTC().Format("20060102-150405")))
	path, err := s.store.Backup(dest)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "gagal membuat backup: "+err.Error())
		return
	}
	defer os.Remove(path)
	data, err := os.ReadFile(path)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "gagal membaca backup")
		return
	}
	s.audit("db.backup", "backup database dibuat")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="mirwaf-backup.db"`)
	_, _ = w.Write(data)
}

// handleRestore mengembalikan database dari file backup yang diunggah.
// Restore ditolak bila file bukan SQLite valid. Proses memerlukan restart
// agar seluruh koneksi/pool memuat data baru.
func (s *Server) handleRestore(w http.ResponseWriter, r *http.Request) {
	if currentUser(r) == nil {
		writeError(w, http.StatusUnauthorized, "belum login")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 256<<20)
	file, _, err := r.FormFile("file")
	if err != nil {
		writeError(w, http.StatusBadRequest, "file backup wajib diunggah (field 'file')")
		return
	}
	defer file.Close()
	tmp, err := os.CreateTemp("", "mirwaf-restore-*.db")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "gagal menyiapkan file sementara")
		return
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	head := make([]byte, 16)
	n, _ := io.ReadFull(file, head)
	if n < 16 || string(head[:16]) != "SQLite format 3\x00" {
		tmp.Close()
		writeError(w, http.StatusBadRequest, "file bukan database SQLite yang valid")
		return
	}
	if _, err := tmp.Write(head[:n]); err != nil {
		tmp.Close()
		writeError(w, http.StatusInternalServerError, "gagal menulis file")
		return
	}
	if _, err := io.Copy(tmp, file); err != nil {
		tmp.Close()
		writeError(w, http.StatusInternalServerError, "gagal menulis file")
		return
	}
	tmp.Close()

	src, err := os.Open(tmpPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "gagal membuka file backup")
		return
	}
	defer src.Close()
	// Salin isi backup ke database aktif dengan VACUUM INTO? Lebih aman:
	// gunakan ATTACH + COPY tabel tidak praktis; mengganti file DB aktif
	// berisiko korupsi saat koneksi terbuka. Sebagai pendekatan aman, tulis
	// file backup ke sidecar dan minta administrator memulihkannya saat
	// layanan berhenti.
	sidecar := s.store.RestoreSidecarPath()
	out, err := os.Create(sidecar)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "gagal menyimpan file restore")
		return
	}
	if _, err := io.Copy(out, src); err != nil {
		out.Close()
		writeError(w, http.StatusInternalServerError, "gagal menyimpan file restore")
		return
	}
	out.Close()
	s.audit("db.restore", "file restore disimpan di "+sidecar)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status": "staged",
		"path":   sidecar,
		"note":   "Restart layanan untuk menerapkan database hasil restore",
	})
}
