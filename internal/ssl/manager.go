// Package ssl mengelola sertifikat TLS (custom & Let's Encrypt via ACME),
// memilih sertifikat berdasarkan SNI, dan perpanjangan otomatis.
package ssl

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"mirwaf/internal/model"
	"mirwaf/internal/store"
)

// Manager memegang cache sertifikat tls.
type Manager struct {
	store *store.Store
	mu    sync.RWMutex
	// cache by SNI suffix (domain) -> tls.Certificate
	certs map[string]*tls.Certificate
	// all loaded certs (id -> cert)
	all map[int64]*tls.Certificate
	// pemetaan domain situs -> sertifikat yang dipilih di config situs
	siteCerts map[string]int64
}

// NewManager membuat manager dan memuat sertifikat dari store.
func NewManager(st *store.Store) (*Manager, error) {
	m := &Manager{store: st, certs: map[string]*tls.Certificate{}, all: map[int64]*tls.Certificate{}, siteCerts: map[string]int64{}}
	if err := m.Reload(); err != nil {
		return nil, err
	}
	return m, nil
}

// Reload memuat ulang semua sertifikat dari database.
func (m *Manager) Reload() error {
	list, err := m.store.ListCertificates()
	if err != nil {
		return err
	}
	certs := map[string]*tls.Certificate{}
	all := map[int64]*tls.Certificate{}
	for _, c := range list {
		tc, err := tls.X509KeyPair([]byte(c.CertPEM), []byte(c.KeyPEM))
		if err != nil {
			continue
		}
		all[c.ID] = &tc
		domains := splitDomains(c.Domains)
		for _, d := range domains {
			certs[strings.ToLower(strings.TrimSpace(d))] = &tc
		}
	}
	siteCerts := map[string]int64{}
	if sites, err := m.store.ListSites(); err == nil {
		for _, st := range sites {
			if st.SSLEnabled && st.SSLCertID != nil {
				siteCerts[strings.ToLower(strings.TrimSpace(st.Domain))] = *st.SSLCertID
			}
		}
	}
	m.mu.Lock()
	m.certs = certs
	m.all = all
	m.siteCerts = siteCerts
	m.mu.Unlock()
	return nil
}

// GetCertificate dipakai sebagai tls.Config.GetCertificate. Memilih sertifikat
// berdasarkan SNI, fallback wildcard, fallback sertifikat pertama yang valid.
func (m *Manager) GetCertificate(host string) (*tls.Certificate, error) {
	host = strings.ToLower(strings.TrimSpace(host))
	if h, ok := stripPort(host); ok {
		host = h
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	// Sertifikat yang dipilih eksplisit pada config situs diprioritaskan.
	if id, ok := m.siteCerts[host]; ok {
		if c, ok := m.all[id]; ok {
			return c, nil
		}
	}
	if c, ok := m.certs[host]; ok {
		return c, nil
	}
	// coba apex jika host www.
	if strings.HasPrefix(host, "www.") {
		if id, ok := m.siteCerts[host[4:]]; ok {
			if c, ok := m.all[id]; ok {
				return c, nil
			}
		}
		if c, ok := m.certs[host[4:]]; ok {
			return c, nil
		}
	}
	// wildcard matching: cari cert yang domainnya *.example.com
	if c, ok := m.certs["*."+stripFirstLabel(host)]; ok {
		return c, nil
	}
	// fallback: sertifikat pertama (untuk default)
	for _, c := range m.all {
		return c, nil
	}
	return nil, errors.New("tidak ada sertifikat TLS")
}

func stripPort(h string) (string, bool) {
	if i := strings.LastIndex(h, ":"); i > 0 {
		return h[:i], true
	}
	return h, false
}

func stripFirstLabel(h string) string {
	if i := strings.Index(h, "."); i > 0 {
		return h[i+1:]
	}
	return h
}

func splitDomains(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if v := strings.TrimSpace(p); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// ParseCertInfo mengambil informasi sertifikat dari PEM.
func ParseCertInfo(certPEM string) (notBefore, notAfter time.Time, issuer string, err error) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return time.Time{}, time.Time{}, "", errors.New("PEM tidak valid")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Time{}, time.Time{}, "", err
	}
	return cert.NotBefore, cert.NotAfter, cert.Issuer.CommonName, nil
}

// ValidateCertKey memvalidasi pasangan cert/key PEM.
func ValidateCertKey(certPEM, keyPEM string) error {
	if _, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM)); err != nil {
		return fmt.Errorf("pasangan sertifikat/kunci tidak valid: %w", err)
	}
	return nil
}

// DaysLeft menghitung sisa hari masa berlaku sertifikat.
func DaysLeft(notAfter time.Time) int {
	return int(time.Until(notAfter).Hours() / 24)
}

// Store meneruskan store untuk dipakai paket acme.
func (m *Manager) Store() *store.Store { return m.store }

// CertModelFromPEM membangun model.Certificate tersimpan dari input custom.
func CertModelFromPEM(name, certPEM, keyPEM string, domains []string) (*model.Certificate, error) {
	nb, na, issuer, err := ParseCertInfo(certPEM)
	if err != nil {
		return nil, err
	}
	return &model.Certificate{
		Name: name, Domains: strings.Join(domains, ","), CertPEM: certPEM, KeyPEM: keyPEM,
		Issuer: issuer, NotBefore: &nb, NotAfter: &na,
	}, nil
}
