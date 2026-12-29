package api

import (
	"errors"
	"log"
	"net/http"
	"strings"
	"unicode/utf8"

	"mirwaf/internal/ai"
	"mirwaf/internal/model"
	"mirwaf/internal/store"
)

const (
	siteAIChatMaxMessageRunes  = 4000
	siteAIChatMaxTurnRunes     = 2500
	siteAIChatMaxHistoryTurns  = 16
	siteAIChatMaxHistoryRunes  = 8000
	siteAIChatLogSample        = 30
	siteAIChatMaxResponseToken = 1400
)

type siteAIChatRequest struct {
	Message string           `json:"message"`
	History []siteAIChatTurn `json:"history"`
	Lang    string           `json:"lang"`
	Stream  bool             `json:"stream"`
}

type siteAIChatTurn struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// handleSiteAIChat menjawab pertanyaan admin tentang konfigurasi satu situs
// memakai provider AI aktif. Konteks situs (aturan, SSL, keamanan, log) diambil
// langsung dari database agar jawaban tidak mengarang data.
func (s *Server) handleSiteAIChat(w http.ResponseWriter, r *http.Request) {
	siteID, ok := parseID(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "id tidak valid")
		return
	}
	var req siteAIChatRequest
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "payload tidak valid")
		return
	}
	message := strings.TrimSpace(req.Message)
	if message == "" {
		writeError(w, http.StatusBadRequest, "pesan wajib diisi")
		return
	}
	if utf8.RuneCountInString(message) > siteAIChatMaxMessageRunes {
		writeError(w, http.StatusBadRequest, "pesan terlalu panjang (maksimal 4000 karakter)")
		return
	}

	site, err := s.store.GetSiteByID(siteID)
	if err != nil {
		writeError(w, http.StatusNotFound, "situs tidak ditemukan")
		return
	}
	provider, err := s.store.GetDefaultAIProvider()
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusBadRequest, "provider AI belum dikonfigurasi. Tambahkan provider di menu AI Monitoring.")
			return
		}
		writeError(w, http.StatusInternalServerError, "gagal memuat provider AI")
		return
	}
	if provider == nil {
		writeError(w, http.StatusBadRequest, "provider AI belum dikonfigurasi. Tambahkan provider di menu AI Monitoring.")
		return
	}

	rules, err := s.store.ListRules()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "gagal memuat aturan")
		return
	}
	disabled, err := s.store.ListSiteDisabledRules(siteID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "gagal memuat aturan situs")
		return
	}
	sec, err := s.store.GetSiteSecurity(siteID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "gagal memuat pengaturan keamanan")
		return
	}
	logs, err := s.store.QueryRequestLogsFiltered(store.RequestLogFilter{
		Limit:  siteAIChatLogSample,
		SiteID: siteID,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "gagal memuat log situs")
		return
	}

	data := ai.SiteChatData{
		Site:              *site,
		Rules:             rules,
		SiteDisabledRules: disabled,
		Security:          sec,
		Logs:              logs,
	}
	if site.SSLCertID != nil {
		if cert, err := s.store.GetCertificate(*site.SSLCertID); err == nil {
			data.Certificate = cert
		}
	}

	systemPrompt := ai.SiteChatSystemPrompt(req.Lang, data)
	messages := buildSiteAIChatMessages(systemPrompt, sanitizeSiteAIChatHistory(req.History), message)
	if req.Stream {
		s.streamSiteAIChat(w, r, siteID, message, *provider, messages)
		return
	}
	reply, err := ai.NewClient(*provider).ChatMessages(r.Context(), messages, siteAIChatMaxResponseToken)
	if err != nil {
		log.Printf("[ai-chat] site=%d provider=%s error: %v", siteID, provider.Name, err)
		low := strings.ToLower(err.Error())
		if strings.Contains(low, "api key") || strings.Contains(low, "unauthorized") || strings.Contains(low, "http 401") {
			writeError(w, http.StatusBadGateway, "chat AI gagal: API key provider AI belum diisi atau tidak valid. Periksa di menu AI Monitoring.")
			return
		}
		writeError(w, http.StatusBadGateway, "chat AI gagal: "+err.Error())
		return
	}
	reply = strings.TrimSpace(reply)
	if reply == "" {
		writeError(w, http.StatusBadGateway, "provider AI mengembalikan jawaban kosong")
		return
	}
	// Simpan riwayat percakapan di server agar lintas perangkat.
	if c := currentUser(r); c != nil {
		_ = s.store.AppendChatTurn(siteID, c.Username, "user", message)
		_ = s.store.AppendChatTurn(siteID, c.Username, "assistant", reply)
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"reply":    reply,
		"provider": provider.Name,
		"model":    provider.Model,
	})
}

// sanitizeSiteAIChatHistory mempertahankan hanya percakapan user/assistant
// yang valid, membatasi jumlah dan panjangnya, serta membuang giliran asisten
// di awal. Peran "system" dari klien selalu diabaikan agar prompt sistem tidak
// dapat ditimpa dari browser.
func sanitizeSiteAIChatHistory(history []siteAIChatTurn) []siteAIChatTurn {
	valid := make([]siteAIChatTurn, 0, len(history))
	for _, turn := range history {
		role := strings.ToLower(strings.TrimSpace(turn.Role))
		if role != "user" && role != "assistant" {
			continue
		}
		content := strings.TrimSpace(turn.Content)
		if content == "" {
			continue
		}
		valid = append(valid, siteAIChatTurn{Role: role, Content: clipRunes(content, siteAIChatMaxTurnRunes)})
	}
	if len(valid) > siteAIChatMaxHistoryTurns {
		valid = valid[len(valid)-siteAIChatMaxHistoryTurns:]
	}
	// Batasi total karakter dari giliran terbaru ke belakang.
	total, start := 0, len(valid)
	for i := len(valid) - 1; i >= 0; i-- {
		n := utf8.RuneCountInString(valid[i].Content)
		if total+n > siteAIChatMaxHistoryRunes {
			break
		}
		total += n
		start = i
	}
	valid = valid[start:]
	for len(valid) > 0 && valid[0].Role == "assistant" {
		valid = valid[1:]
	}
	return valid
}

// buildSiteAIChatMessages menyusun urutan system -> riwayat -> pesan terbaru.
// Giliran dengan peran berurutan yang sama digabung agar kompatibel dengan
// provider yang mensyaratkan percakapan berselang-seling.
func buildSiteAIChatMessages(systemPrompt string, history []siteAIChatTurn, message string) []ai.Message {
	messages := []ai.Message{{Role: "system", Content: systemPrompt}}
	for _, turn := range history {
		appendChatMessage(&messages, turn.Role, turn.Content)
	}
	appendChatMessage(&messages, "user", message)
	return messages
}

func appendChatMessage(messages *[]ai.Message, role, content string) {
	if len(*messages) > 0 {
		last := &(*messages)[len(*messages)-1]
		if last.Role == role && role != "system" {
			last.Content += "\n\n" + content
			return
		}
	}
	*messages = append(*messages, ai.Message{Role: role, Content: content})
}

func clipRunes(s string, max int) string {
	if max <= 0 {
		return s
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

// handleListSiteAIChatHistory mengembalikan riwayat percakapan AI situs untuk
// pengguna login.
func (s *Server) handleListSiteAIChatHistory(w http.ResponseWriter, r *http.Request) {
	siteID, ok := parseID(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "id tidak valid")
		return
	}
	c := currentUser(r)
	username := ""
	if c != nil {
		username = c.Username
	}
	turns, err := s.store.ListChatTurns(siteID, username, 100)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "gagal memuat riwayat chat")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"history": turns})
}

// handleClearSiteAIChatHistory menghapus riwayat percakapan AI situs.
func (s *Server) handleClearSiteAIChatHistory(w http.ResponseWriter, r *http.Request) {
	siteID, ok := parseID(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "id tidak valid")
		return
	}
	c := currentUser(r)
	username := ""
	if c != nil {
		username = c.Username
	}
	if err := s.store.ClearChatTurns(siteID, username); err != nil {
		writeError(w, http.StatusInternalServerError, "gagal menghapus riwayat chat")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "cleared"})
}

// streamSiteAIChat mengirim jawaban AI sebagai Server-Sent Events (SSE).
func (s *Server) streamSiteAIChat(w http.ResponseWriter, r *http.Request, siteID int64, message string, provider model.AIProvider, messages []ai.Message) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming tidak didukung")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	writeEvent := func(event, payload string) {
		_, _ = w.Write([]byte("event: " + event + "\ndata: " + payload + "\n\n"))
		flusher.Flush()
	}
	var full strings.Builder
	reply, err := ai.NewClient(provider).ChatStream(r.Context(), messages, siteAIChatMaxResponseToken, func(delta string) {
		full.WriteString(delta)
		writeEvent("delta", delta)
	})
	if err != nil {
		writeEvent("error", err.Error())
		return
	}
	if strings.TrimSpace(reply) == "" {
		reply = strings.TrimSpace(full.String())
	}
	if c := currentUser(r); c != nil && reply != "" {
		_ = s.store.AppendChatTurn(siteID, c.Username, "user", message)
		_ = s.store.AppendChatTurn(siteID, c.Username, "assistant", reply)
	}
	writeEvent("done", reply)
}
