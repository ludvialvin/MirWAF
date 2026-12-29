package store

import (
	"fmt"
	"os"
	"path/filepath"
)

// BackupPath mengembalikan lokasi file backup database untuk path asli.
func BackupPath(path string) string {
	return path + ".backup"
}

// Backup menyalin database SQLite ke file backup dengan VACUUM INTO agar
// hasilnya konsisten bahkan saat koneksi aktif (mode WAL). Mengembalikan
// path tujuan backup.
func (s *Store) Backup(dest string) (string, error) {
	if dest == "" {
		dest = BackupPath(s.path)
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return "", err
	}
	// Hapus file lama agar VACUUM INTO tidak gagal karena tujuan sudah ada.
	_ = os.Remove(dest)
	if _, err := s.db.Exec(`VACUUM INTO ?`, dest); err != nil {
		return "", fmt.Errorf("backup database: %w", err)
	}
	return dest, nil
}

// RestoreSidecarPath mengembalikan path file database pengganti yang diunggah
// lewat endpoint restore. File ini diterapkan otomatis saat Open berikutnya.
func (s *Store) RestoreSidecarPath() string {
	return s.path + ".restore"
}

// applyPendingRestore menerapkan file restore bila ada dan valid: database
// lama dipindahkan ke .pre-restore, lalu file restore menggantikannya.
func applyPendingRestore(path string) error {
	side := path + ".restore"
	f, err := os.Open(side)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	head := make([]byte, 16)
	n, _ := f.Read(head)
	f.Close()
	if n < 16 || string(head[:16]) != "SQLite format 3\x00" {
		_ = os.Remove(side)
		return nil
	}
	if _, err := os.Stat(path); err == nil {
		_ = os.Remove(path + ".pre-restore")
		if err := os.Rename(path, path+".pre-restore"); err != nil {
			return err
		}
	}
	return os.Rename(side, path)
}
