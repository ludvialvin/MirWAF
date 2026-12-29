// Package acme mengintegrasikan Let's Encrypt / ACME (lego) untuk menerbitkan
// dan memperpanjang sertifikat via HTTP-01 challenge yang disajikan oleh
// handler HTTP aplikasi (path /.well-known/acme-challenge/).
package acme

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/challenge/http01"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/registration"
)

// accountUser mengimplementasikan registration.User untuk akun ACME tersimpan.
type accountUser struct {
	email      string
	key        crypto.PrivateKey
	reg        *registration.Resource
	registered bool
}

func (u *accountUser) GetEmail() string                        { return u.email }
func (u *accountUser) GetRegistration() *registration.Resource { return u.reg }
func (u *accountUser) GetPrivateKey() crypto.PrivateKey        { return u.key }

// HTTP01Store menyimpan token challenge di memori agar disajikan oleh handler.
type HTTP01Store struct {
	mu     sync.RWMutex
	tokens map[string]string // token -> keyAuth
}

func NewHTTP01Store() *HTTP01Store { return &HTTP01Store{tokens: map[string]string{}} }

func (s *HTTP01Store) Present(domain, token, keyAuth string) error {
	s.mu.Lock()
	s.tokens[token] = keyAuth
	s.mu.Unlock()
	return nil
}

func (s *HTTP01Store) CleanUp(domain, token, keyAuth string) error {
	s.mu.Lock()
	delete(s.tokens, token)
	s.mu.Unlock()
	return nil
}

// Handler menyajikan HTTP-01 challenge di path /.well-known/acme-challenge/.
func (s *HTTP01Store) Handler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const prefix = "/.well-known/acme-challenge/"
		if strings.HasPrefix(r.URL.Path, prefix) {
			token := strings.TrimPrefix(r.URL.Path, prefix)
			s.mu.RLock()
			keyAuth, ok := s.tokens[token]
			s.mu.RUnlock()
			if ok {
				w.Header().Set("Content-Type", "text/plain")
				_, _ = w.Write([]byte(keyAuth))
				return
			}
		}
		if next != nil {
			next.ServeHTTP(w, r)
			return
		}
		http.NotFound(w, r)
	})
}

// ensure challenge.Provider compliance
var _ challenge.Provider = (*HTTP01Store)(nil)

// Client membungkus operasi ACME untuk satu akun.
type Client struct {
	Store        *HTTP01Store
	DirectoryURL string
	// DNSProvider opsional: bila diisi, challenge DNS-01 dipakai (wajib untuk
	// wildcard, mis. *.example.com).
	DNSProvider string // token Cloudflare untuk DNS-01
}

// IssueResult hasil penerbitan sertifikat.
type IssueResult struct {
	CertPEM    string
	KeyPEM     string
	AccountKey string // pem kunci akun (bila baru dibuat)
	Registered bool
}

// parseAccountKey memuat RSA private key dari PEM.
func parseAccountKey(pemData string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(pemData))
	if block == nil {
		return nil, errors.New("account key PEM tidak valid")
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	rk, ok := key.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("account key harus RSA")
	}
	return rk, nil
}

func marshalRSAKey(k *rsa.PrivateKey) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}))
}

// buildClient menyiapkan lego client: key/email akun, registrasi bila perlu.
func (c *Client) buildClient(email, accountKeyPEM string, regURI string) (*lego.Client, *rsa.PrivateKey, *registration.Resource, error) {
	var key *rsa.PrivateKey
	var err error
	if accountKeyPEM != "" {
		key, err = parseAccountKey(accountKeyPEM)
		if err != nil {
			return nil, nil, nil, err
		}
	} else {
		key, err = rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, nil, nil, err
		}
	}
	user := &accountUser{email: email, key: key}
	if regURI != "" {
		user.reg = &registration.Resource{URI: regURI}
	}
	cfg := lego.NewConfig(user)
	cfg.CADirURL = c.DirectoryURL
	if cfg.CADirURL == "" {
		cfg.CADirURL = lego.LEDirectoryProduction
	}
	cfg.Certificate.KeyType = certcrypto.RSA2048

	client, err := lego.NewClient(cfg)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := client.Challenge.SetHTTP01Provider(c.Store); err != nil {
		return nil, nil, nil, err
	}
	// DNS-01 (Cloudflare) bila token tersedia; diperlukan untuk wildcard.
	if token := strings.TrimSpace(c.DNSProvider); token != "" {
		if p, err := newCloudflareDNSProvider(token); err == nil {
			_ = client.Challenge.SetDNS01Provider(p)
		}
	}
	// Pastikan akun terdaftar
	if user.reg == nil || user.reg.URI == "" {
		reg, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return nil, nil, nil, fmt.Errorf("registrasi akun ACME gagal: %w", err)
		}
		user.reg = reg
	}
	return client, key, user.reg, nil
}

// Obtain menerbitkan sertifikat untuk domains menggunakan akun yang diberikan.
func (c *Client) Obtain(email, accountKeyPEM, regURI string, domains []string) (*IssueResult, error) {
	if len(domains) == 0 {
		return nil, errors.New("domain tidak boleh kosong")
	}
	client, key, _, err := c.buildClient(email, accountKeyPEM, regURI)
	if err != nil {
		return nil, err
	}
	res, err := client.Certificate.Obtain(certificate.ObtainRequest{Domains: domains, Bundle: true})
	if err != nil {
		return nil, fmt.Errorf("obtain sertifikat gagal: %w", err)
	}
	return &IssueResult{
		CertPEM:    string(res.Certificate),
		KeyPEM:     string(res.PrivateKey),
		AccountKey: marshalRSAKey(key),
		Registered: true,
	}, nil
}

// ErrNoChallenge menandakan provider HTTP-01 tidak aktif.
var ErrNoChallenge = errors.New("http-01 provider tidak tersedia")

// HTTP01Path mengembalikan path challenge untuk token.
func HTTP01Path(token string) string { return http01.ChallengePath(token) }

// AccountKeyType memastikan rsa.
var _ = time.Second
