package waf

import (
	"encoding/json"
	"mime"
	"mime/multipart"
	"strings"
)

// extractMultipartPayload membaca body multipart/form-data dan mengembalikan
// seluruh nama field, nama file, dan nilainya (dipisah spasi) untuk inspeksi
// regex. Body yang bukan multipart dikembalikan kosong.
func extractMultipartPayload(body string) string {
	if body == "" || !strings.Contains(strings.ToLower(body), "content-disposition:") {
		return ""
	}
	// Coba tebak boundary dari baris pertama ('--boundary').
	idx := strings.Index(body, "\n")
	first := body
	if idx >= 0 {
		first = body[:idx]
	}
	boundary := strings.TrimSpace(strings.TrimPrefix(first, "--"))
	if boundary == "" || strings.HasPrefix(boundary, "-") {
		return ""
	}
	reader := multipart.NewReader(strings.NewReader(body), boundary)
	var parts []string
	for i := 0; i < 64; i++ {
		part, err := reader.NextPart()
		if err != nil {
			break
		}
		name := part.FormName()
		filename := part.FileName()
		if name != "" {
			parts = append(parts, name)
		}
		if filename != "" {
			parts = append(parts, filename)
		}
		buf := make([]byte, 8192)
		n, _ := part.Read(buf)
		if n > 0 {
			parts = append(parts, string(buf[:n]))
		}
		_ = part.Close()
	}
	return strings.Join(parts, " ")
}

// flattenJSONPayload meratakan nilai JSON bersarang (objek/array) menjadi
// string datar agar payload seperti {"a":{"b":"<script>"}} ikut terdeteksi.
func flattenJSONPayload(body string) string {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') {
		return ""
	}
	var v interface{}
	if err := json.Unmarshal([]byte(trimmed), &v); err != nil {
		return ""
	}
	var b strings.Builder
	flattenInto(&b, v)
	return b.String()
}

func flattenInto(b *strings.Builder, v interface{}) {
	switch x := v.(type) {
	case map[string]interface{}:
		for k, val := range x {
			b.WriteString(k)
			b.WriteByte(' ')
			flattenInto(b, val)
			b.WriteByte(' ')
		}
	case []interface{}:
		for _, val := range x {
			flattenInto(b, val)
			b.WriteByte(' ')
		}
	case string:
		b.WriteString(x)
	default:
		// angka/bool/null tidak relevan untuk payload injeksi
	}
}

// ensure MIME util terpakai saat modul diperluas (mis. cek content-type).
var _ = mime.TypeByExtension
