package api

import (
	"net/http"
	"strings"

	"mirwaf/internal/model"
	"mirwaf/internal/store"
)

// Roles yang dikenal: "admin" (semua akses) dan "viewer" (read-only).
const (
	roleAdmin  = "admin"
	roleViewer = "viewer"
)

// isViewer mengembalikan true bila pengguna saat ini berperan viewer.
func isViewer(r *http.Request) bool {
	c := currentUser(r)
	return c != nil && strings.EqualFold(c.Role, roleViewer)
}

// requireAdmin menolak request dari peran selain admin. Dipakai untuk endpoint
// mutasi (POST/PUT/DELETE) agar viewer tetap read-only.
func (s *Server) requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
			next.ServeHTTP(w, r)
			return
		}
		if isViewer(r) {
			writeError(w, http.StatusForbidden, "akses ditolak: peran viewer hanya dapat membaca")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// requireAdminRole memeriksa peran admin untuk handler yang butuh kontrol
// langsung; mengembalikan false (dan menulis 403) bila bukan admin.
func requireAdminRole(w http.ResponseWriter, r *http.Request) bool {
	if isViewer(r) {
		writeError(w, http.StatusForbidden, "akses ditolak: hanya admin yang dapat melakukan aksi ini")
		return false
	}
	return true
}

// handleListUsers mengembalikan daftar pengguna (tanpa hash password).
func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.store.ListUsers()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "gagal memuat pengguna")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"users": users})
}

// handleCreateUser menambah pengguna baru (admin/viewer).
func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Role     string `json:"role"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "payload tidak valid")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || len(req.Password) < 6 {
		writeError(w, http.StatusBadRequest, "username wajib dan password minimal 6 karakter")
		return
	}
	role := strings.ToLower(strings.TrimSpace(req.Role))
	if role != roleAdmin && role != roleViewer {
		role = roleViewer
	}
	if _, err := s.store.GetUserByUsername(req.Username); err == nil {
		writeError(w, http.StatusConflict, "username sudah dipakai")
		return
	}
	u, err := s.store.CreateUser(req.Username, req.Password, role)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "gagal membuat pengguna: "+err.Error())
		return
	}
	s.audit("user.create", req.Username+" ("+role+")")
	writeJSON(w, http.StatusCreated, map[string]interface{}{"user": map[string]interface{}{
		"id": u.ID, "username": u.Username, "role": u.Role, "created_at": u.CreatedAt,
	}})
}

// handleDeleteUser menghapus pengguna selain diri sendiri dan admin terakhir.
func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "id tidak valid")
		return
	}
	c := currentUser(r)
	if c != nil && c.UserID == id {
		writeError(w, http.StatusBadRequest, "tidak dapat menghapus akun sendiri")
		return
	}
	users, _ := s.store.ListUsers()
	var admins int
	for _, u := range users {
		if strings.EqualFold(u.Role, roleAdmin) {
			admins++
		}
	}
	target, err := s.store.GetUserByID(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "pengguna tidak ditemukan")
		return
	}
	if strings.EqualFold(target.Role, roleAdmin) && admins <= 1 {
		writeError(w, http.StatusBadRequest, "admin terakhir tidak dapat dihapus")
		return
	}
	if err := s.store.DeleteUser(id); err != nil {
		writeError(w, http.StatusInternalServerError, "gagal menghapus pengguna")
		return
	}
	s.audit("user.delete", target.Username)
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// Role-level guard helpers agar store import tidak unused.
var _ = store.ErrNotFound
var _ = model.User{}
