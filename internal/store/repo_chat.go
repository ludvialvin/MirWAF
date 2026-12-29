package store

import (
	"time"
)

// ChatTurn adalah satu giliran percakapan AI yang disimpan di server.
type ChatTurn struct {
	ID        int64     `json:"id"`
	SiteID    int64     `json:"site_id"`
	Username  string    `json:"username"`
	Role      string    `json:"role"`
	Content   string    `json:"content"`
	CreatedAt time.Time `json:"created_at"`
}

// AppendChatTurn menyimpan satu giliran percakapan.
func (s *Store) AppendChatTurn(siteID int64, username, role, content string) error {
	_, err := s.db.Exec(`INSERT INTO chat_history(site_id,username,role,content,created_at) VALUES(?,?,?,?,?)`,
		siteID, username, role, content, now())
	return err
}

// ListChatTurns mengembalikan riwayat percakapan terbaru (urut lama ke baru)
// untuk situs + pengguna tertentu, dibatasi limit giliran.
func (s *Store) ListChatTurns(siteID int64, username string, limit int) ([]ChatTurn, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.Query(`SELECT id,site_id,username,role,content,created_at FROM chat_history
		WHERE site_id=? AND username=? ORDER BY id DESC LIMIT ?`, siteID, username, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ChatTurn
	for rows.Next() {
		var t ChatTurn
		if err := rows.Scan(&t.ID, &t.SiteID, &t.Username, &t.Role, &t.Content, &t.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	// Balik ke urutan kronologis.
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, rows.Err()
}

// ClearChatTurns menghapus seluruh riwayat percakapan untuk situs + pengguna.
func (s *Store) ClearChatTurns(siteID int64, username string) error {
	_, err := s.db.Exec(`DELETE FROM chat_history WHERE site_id=? AND username=?`, siteID, username)
	return err
}
