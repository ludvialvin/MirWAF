package acme

import (
	"errors"
	"os"
	"strings"

	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/providers/dns/cloudflare"
)

// DNS01Provider membungkus penyelesaian challenge DNS-01 (mis. via Cloudflare).
type DNS01Provider interface {
	challenge.Provider
}

// newCloudflareDNSProvider membuat provider DNS-01 Cloudflare dari token.
func newCloudflareDNSProvider(token string) (challenge.Provider, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		token = strings.TrimSpace(os.Getenv("CF_DNS_API_TOKEN"))
	}
	if token == "" {
		return nil, errors.New("token DNS Cloudflare kosong (WAF_CLOUDFLARE_DNS_TOKEN)")
	}
	cfg := cloudflare.NewDefaultConfig()
	cfg.AuthToken = token
	return cloudflare.NewDNSProviderConfig(cfg)
}
