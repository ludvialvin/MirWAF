package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"strings"
)

// SecretBox mengenkripsi nilai sensitif (token Cloudflare, API key AI) dengan
// AES-GCM memakai master key turunan dari file data/master.key.
type SecretBox struct {
	aead cipher.AEAD
}

const secretPrefix = "enc:v1:"

// NewSecretBox membuat SecretBox dari master key (byte apa saja; akan
// diturunkan dengan SHA-256).
func NewSecretBox(master []byte) (*SecretBox, error) {
	if len(master) == 0 {
		return nil, errors.New("master key kosong")
	}
	key := sha256.Sum256(master)
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &SecretBox{aead: aead}, nil
}

// LoadOrCreateMasterKey membaca master key dari path atau membuat baru.
func LoadOrCreateMasterKey(path string) ([]byte, error) {
	if b, err := os.ReadFile(path); err == nil && len(b) >= 32 {
		return b, nil
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, buf, 0o600); err != nil {
		return nil, err
	}
	return buf, nil
}

// Encrypt mengubah plaintext menjadi string berprefix "enc:v1:".
func (b *SecretBox) Encrypt(plain string) (string, error) {
	if plain == "" || b == nil {
		return plain, nil
	}
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ct := b.aead.Seal(nil, nonce, []byte(plain), nil)
	return secretPrefix + base64.StdEncoding.EncodeToString(append(nonce, ct...)), nil
}

// Decrypt memulihkan plaintext. Nilai tanpa prefix dikembalikan apa adanya
// (mendukung migrasi data lama yang belum terenkripsi).
func (b *SecretBox) Decrypt(stored string) (string, error) {
	if b == nil || !strings.HasPrefix(stored, secretPrefix) {
		return stored, nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, secretPrefix))
	if err != nil {
		return "", err
	}
	ns := b.aead.NonceSize()
	if len(raw) < ns {
		return "", errors.New("data terenkripsi tidak valid")
	}
	nonce, ct := raw[:ns], raw[ns:]
	plain, err := b.aead.Open(nil, nonce, ct, nil)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// encryptSecret mengenkripsi nilai sensitif (no-op bila box belum disiapkan).
func (s *Store) encryptSecret(v string) string {
	if s == nil || s.box == nil || v == "" {
		return v
	}
	enc, err := s.box.Encrypt(v)
	if err != nil {
		// Gagal enkripsi: jangan gagal diam-diam, kembalikan kosong agar tidak
		// menyimpan plaintext tanpa sengaja.
		return ""
	}
	return enc
}

// decryptSecret mendekripsi nilai sensitif (nilai lama tanpa prefix dikembalikan apa adanya).
func (s *Store) decryptSecret(v string) (string, error) {
	if s == nil || s.box == nil {
		return v, nil
	}
	return s.box.Decrypt(v)
}
