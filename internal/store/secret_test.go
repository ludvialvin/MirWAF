package store

import (
	"path/filepath"
	"strings"
	"testing"

	"mirwaf/internal/model"
)

func TestSecretBoxEncryptDecrypt(t *testing.T) {
	box, err := NewSecretBox([]byte("master-key-test-1234567890abcdef"))
	if err != nil {
		t.Fatalf("new box: %v", err)
	}
	enc, err := box.Encrypt("super-secret-token")
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if !strings.HasPrefix(enc, "enc:v1:") || strings.Contains(enc, "super-secret-token") {
		t.Fatalf("hasil enkripsi tidak aman: %q", enc)
	}
	dec, err := box.Decrypt(enc)
	if err != nil || dec != "super-secret-token" {
		t.Fatalf("decrypt = %q err=%v", dec, err)
	}
	// Nilai polos lama dikembalikan apa adanya.
	if v, err := box.Decrypt("plain-old"); err != nil || v != "plain-old" {
		t.Fatalf("nilai lama gagal: %q %v", v, err)
	}
}

func TestStoreEncryptsCFTokenAndAPIKeyAtRest(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "sec.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer st.Close()
	site := &model.Site{Name: "S", Domain: "s.test", WAFMode: "block", CFToken: "cf-plain-token-xyz"}
	if err := st.CreateSite(site); err != nil {
		t.Fatalf("create site: %v", err)
	}
	var raw string
	if err := st.db.QueryRow(`SELECT cf_token FROM sites WHERE id=?`, site.ID).Scan(&raw); err != nil {
		t.Fatalf("query raw: %v", err)
	}
	if raw == "cf-plain-token-xyz" || !strings.HasPrefix(raw, "enc:v1:") {
		t.Fatalf("token tidak terenkripsi di database: %q", raw)
	}
	got, err := st.GetSiteByID(site.ID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.CFToken != "cf-plain-token-xyz" || !got.HasCFToken {
		t.Fatalf("token setelah decrypt = %q (has=%v)", got.CFToken, got.HasCFToken)
	}

	prov := &model.AIProvider{Name: "p", BaseURL: "https://api.example.com/v1", APIKey: "sk-secret-123", Model: "m"}
	if err := st.CreateAIProvider(prov); err != nil {
		t.Fatalf("create provider: %v", err)
	}
	var rawKey string
	if err := st.db.QueryRow(`SELECT api_key FROM ai_providers WHERE id=?`, prov.ID).Scan(&rawKey); err != nil {
		t.Fatalf("query key: %v", err)
	}
	if rawKey == "sk-secret-123" || !strings.HasPrefix(rawKey, "enc:v1:") {
		t.Fatalf("api key tidak terenkripsi: %q", rawKey)
	}
	gotProv, err := st.GetAIProvider(prov.ID)
	if err != nil {
		t.Fatalf("get provider: %v", err)
	}
	if gotProv.APIKey != "sk-secret-123" {
		t.Fatalf("api key setelah decrypt = %q", gotProv.APIKey)
	}
}
