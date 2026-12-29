package store

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBackupVaccumInto(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "b.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.Backup(""); err != nil {
		t.Fatal(err)
	}
	p := BackupPath(st.path)
	if _, err := os.Stat(p); err != nil {
		t.Fatal("tidak ada backup", err)
	}
}

func TestPendingRestoreAppliedOnOpen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "restore.db")
	st, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	_ = st.SetSetting("marker", "before")
	// Buat backup.
	dest := filepath.Join(dir, "backup.db")
	if _, err := st.Backup(dest); err != nil {
		t.Fatalf("backup: %v", err)
	}
	_ = st.SetSetting("marker", "after")
	st.Close()

	// Simulasikan unggahan restore: backup ditempatkan sebagai sidecar.
	data, err := os.ReadFile(dest)
	if err != nil {
		t.Fatalf("read backup: %v", err)
	}
	if err := os.WriteFile(path+".restore", data, 0o600); err != nil {
		t.Fatalf("tulis sidecar: %v", err)
	}

	st2, err := Open(path)
	if err != nil {
		t.Fatalf("open setelah restore: %v", err)
	}
	defer st2.Close()
	v, err := st2.GetSetting("marker")
	if err != nil {
		t.Fatalf("GetSetting: %v", err)
	}
	if v != "before" {
		t.Fatalf("marker = %q, ingin 'before' (restore harus diterapkan)", v)
	}
}
