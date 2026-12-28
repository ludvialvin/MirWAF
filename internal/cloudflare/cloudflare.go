// Package cloudflare membungkus integrasi Cloudflare API v4: verifikasi token,
// daftar zona, manajemen DNS record, pembacaan/pengaturan zone settings,
// dan purge cache. Menggunakan SDK resmi cloudflare-go untuk zona & DNS,
// serta request HTTP langsung untuk endpoint settings (tanpa tipe union).
package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	cf "github.com/cloudflare/cloudflare-go/v4"
	"github.com/cloudflare/cloudflare-go/v4/dns"
	"github.com/cloudflare/cloudflare-go/v4/option"
	"github.com/cloudflare/cloudflare-go/v4/zones"
)

// Client adalah klien Cloudflare dengan token API.
type Client struct {
	token   string
	sdk     *cf.Client
	http    *http.Client
	baseURL string
}

// Zone adalah ringkasan zona Cloudflare.
type Zone struct {
	ID     string   `json:"id"`
	Name   string   `json:"name"`
	Status string   `json:"status"`
	Plan   string   `json:"plan"`
	NS     []string `json:"name_servers"`
}

// DNSRecord adalah representasi record DNS.
type DNSRecord struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Type    string `json:"type"`
	Content string `json:"content"`
	TTL     int    `json:"ttl"`
	Proxied bool   `json:"proxied"`
}

// ZoneSetting adalah satu setting zona (read-only view).
type ZoneSetting struct {
	ID       string      `json:"id"`
	Value    interface{} `json:"value"`
	Editable bool        `json:"editable"`
}

// NewClient membuat klien Cloudflare.
func NewClient(token string) *Client {
	return &Client{
		token:   token,
		sdk:     cf.NewClient(option.WithAPIToken(token)),
		http:    &http.Client{Timeout: 30 * time.Second},
		baseURL: "https://api.cloudflare.com/client/v4",
	}
}

// VerifyToken memvalidasi token API.
func (c *Client) VerifyToken(ctx context.Context) (bool, error) {
	if strings.TrimSpace(c.token) == "" {
		return false, errors.New("token kosong")
	}
	body, err := c.do(ctx, http.MethodGet, "/user/tokens/verify", nil)
	if err != nil {
		return false, err
	}
	var env struct {
		Success bool    `json:"success"`
		Errors  []cfErr `json:"errors"`
		Result  struct {
			Status string `json:"status"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return false, err
	}
	if !env.Success {
		return false, apiErr(env.Errors)
	}
	return env.Result.Status == "active", nil
}

// ListZones mengambil daftar zona milik token.
func (c *Client) ListZones(ctx context.Context) ([]Zone, error) {
	page, err := c.sdk.Zones.List(ctx, zones.ZoneListParams{PerPage: cf.Float(50)})
	if err != nil {
		return nil, err
	}
	var out []Zone
	for _, z := range page.Result {
		zn := Zone{ID: z.ID, Name: z.Name, Status: string(z.Status)}
		zn.Plan = z.Plan.Name
		for _, ns := range z.NameServers {
			zn.NS = append(zn.NS, ns)
		}
		out = append(out, zn)
	}
	return out, nil
}

// GetZoneByName mencari zona berdasarkan nama domain.
func (c *Client) GetZoneByName(ctx context.Context, name string) (*Zone, error) {
	page, err := c.sdk.Zones.List(ctx, zones.ZoneListParams{Name: cf.F(name)})
	if err != nil {
		return nil, err
	}
	if len(page.Result) == 0 {
		return nil, errors.New("zona tidak ditemukan untuk " + name)
	}
	z := page.Result[0]
	zn := &Zone{ID: z.ID, Name: z.Name, Status: string(z.Status), Plan: z.Plan.Name}
	return zn, nil
}

// ListDNSRecords mengambil seluruh record DNS pada zona.
func (c *Client) ListDNSRecords(ctx context.Context, zoneID string) ([]DNSRecord, error) {
	page, err := c.sdk.DNS.Records.List(ctx, dns.RecordListParams{ZoneID: cf.F(zoneID), PerPage: cf.Float(100)})
	if err != nil {
		return nil, err
	}
	var out []DNSRecord
	for _, r := range page.Result {
		out = append(out, DNSRecord{
			ID: r.ID, Name: r.Name, Type: string(r.Type), Content: r.Content,
			TTL: int(r.TTL), Proxied: r.Proxied,
		})
	}
	return out, nil
}

// CreateDNSRecord membuat record A/CNAME.
func (c *Client) CreateDNSRecord(ctx context.Context, zoneID string, rec DNSRecord) (*DNSRecord, error) {
	switch strings.ToUpper(rec.Type) {
	case "A":
		r, err := c.sdk.DNS.Records.New(ctx, dns.RecordNewParams{
			ZoneID: cf.F(zoneID),
			Body: dns.ARecordParam{
				Name: cf.F(rec.Name), Content: cf.F(rec.Content), Proxied: cf.F(rec.Proxied),
				TTL: cf.F(dns.TTL(rec.TTL)), Type: cf.F(dns.ARecordTypeA),
			},
		})
		if err != nil {
			return nil, err
		}
		return &DNSRecord{ID: r.ID, Name: r.Name, Type: string(r.Type), Content: r.Content, TTL: int(r.TTL), Proxied: r.Proxied}, nil
	case "CNAME":
		r, err := c.sdk.DNS.Records.New(ctx, dns.RecordNewParams{
			ZoneID: cf.F(zoneID),
			Body: dns.CNAMERecordParam{
				Name: cf.F(rec.Name), Content: cf.F(rec.Content), Proxied: cf.F(rec.Proxied),
				TTL: cf.F(dns.TTL(rec.TTL)), Type: cf.F(dns.CNAMERecordTypeCNAME),
			},
		})
		if err != nil {
			return nil, err
		}
		return &DNSRecord{ID: r.ID, Name: r.Name, Type: string(r.Type), Content: r.Content, TTL: int(r.TTL), Proxied: r.Proxied}, nil
	default:
		return nil, fmt.Errorf("tipe record %q tidak didukung (A/CNAME)", rec.Type)
	}
}

// DeleteDNSRecord menghapus record DNS.
func (c *Client) DeleteDNSRecord(ctx context.Context, zoneID, recordID string) error {
	_, err := c.sdk.DNS.Records.Delete(ctx, recordID, dns.RecordDeleteParams{ZoneID: cf.F(zoneID)})
	return err
}

// ListZoneSettings membaca seluruh setting zona via raw API.
func (c *Client) ListZoneSettings(ctx context.Context, zoneID string) ([]ZoneSetting, error) {
	body, err := c.do(ctx, http.MethodGet, "/zones/"+zoneID+"/settings", nil)
	if err != nil {
		return nil, err
	}
	var env struct {
		Success bool          `json:"success"`
		Errors  []cfErr       `json:"errors"`
		Result  []ZoneSetting `json:"result"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, err
	}
	if !env.Success {
		return nil, apiErr(env.Errors)
	}
	return env.Result, nil
}

// UpdateZoneSetting mengubah satu setting zona (mis. ssl, min_tls_version).
// value bisa string/bool/int.
func (c *Client) UpdateZoneSetting(ctx context.Context, zoneID, settingID string, value interface{}) (interface{}, error) {
	payload := map[string]interface{}{"value": value}
	body, err := c.do(ctx, http.MethodPatch, "/zones/"+zoneID+"/settings/"+settingID, payload)
	if err != nil {
		return nil, err
	}
	var env struct {
		Success bool        `json:"success"`
		Errors  []cfErr     `json:"errors"`
		Result  ZoneSetting `json:"result"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, err
	}
	if !env.Success {
		return nil, apiErr(env.Errors)
	}
	return env.Result.Value, nil
}

// PurgeCache membersihkan cache zona.
func (c *Client) PurgeCache(ctx context.Context, zoneID string) error {
	_, err := c.do(ctx, http.MethodPost, "/zones/"+zoneID+"/purge_cache", map[string]interface{}{"purge_everything": true})
	return err
}

type cfErr struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func apiErr(errs []cfErr) error {
	if len(errs) == 0 {
		return errors.New("Cloudflare API error")
	}
	msgs := make([]string, 0, len(errs))
	for _, e := range errs {
		msgs = append(msgs, fmt.Sprintf("%d: %s", e.Code, e.Message))
	}
	return errors.New("Cloudflare API error: " + strings.Join(msgs, "; "))
}

// do mengeksekusi request HTTP ke API Cloudflare.
func (c *Client) do(ctx context.Context, method, path string, payload interface{}) ([]byte, error) {
	var rdr io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, rdr)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 400 {
		// coba parse pesan error
		var env struct {
			Success bool    `json:"success"`
			Errors  []cfErr `json:"errors"`
		}
		if json.Unmarshal(body, &env) == nil && len(env.Errors) > 0 {
			return nil, apiErr(env.Errors)
		}
		return nil, fmt.Errorf("cloudflare HTTP %d: %s", resp.StatusCode, string(body))
	}
	return body, nil
}
