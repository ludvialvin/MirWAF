package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"mirwaf/internal/model"
)

// providerKind mendeteksi jenis API dari base URL: "anthropic", "gemini", atau
// "openai" (default OpenAI-compatible).
func providerKind(p model.AIProvider) string {
	base := strings.ToLower(strings.TrimSpace(p.BaseURL))
	switch {
	case strings.Contains(base, "api.anthropic.com"):
		return "anthropic"
	case strings.Contains(base, "generativelanguage.googleapis.com"), strings.Contains(base, "gemini"):
		return "gemini"
	}
	return "openai"
}

// chatAnthropic memanggil Anthropic Messages API.
func (c *Client) chatAnthropic(ctx context.Context, messages []Message, maxTokens int) (string, error) {
	modelName := c.provider.Model
	if modelName == "" {
		modelName = "claude-3-5-sonnet-20241022"
	}
	base := strings.TrimRight(strings.TrimSpace(c.provider.BaseURL), "/")
	if base == "" {
		base = "https://api.anthropic.com"
	}
	endpoint := base
	if !strings.HasSuffix(endpoint, "/v1/messages") {
		if strings.HasSuffix(endpoint, "/v1") {
			endpoint += "/messages"
		} else {
			endpoint += "/v1/messages"
		}
	}
	// Pisahkan system dari messages.
	var system string
	var conv []map[string]string
	for _, m := range messages {
		if m.Role == "system" {
			if system != "" {
				system += "\n\n"
			}
			system += m.Content
			continue
		}
		role := m.Role
		if role != "assistant" {
			role = "user"
		}
		conv = append(conv, map[string]string{"role": role, "content": m.Content})
	}
	payload := map[string]interface{}{
		"model":      modelName,
		"max_tokens": maxTokens,
		"messages":   conv,
	}
	if system != "" {
		payload["system"] = system
	}
	body, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("anthropic-version", "2023-06-01")
	if c.provider.APIKey != "" {
		req.Header.Set("x-api-key", c.provider.APIKey)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return "", fmt.Errorf("gagal menghubungi provider AI: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	var parsed struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	_ = json.Unmarshal(raw, &parsed)
	if parsed.Error != nil && parsed.Error.Message != "" {
		return "", errors.New("provider AI error: " + parsed.Error.Message)
	}
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("provider AI HTTP %d: %s", resp.StatusCode, string(raw))
	}
	var out strings.Builder
	for _, c := range parsed.Content {
		if c.Text != "" {
			out.WriteString(c.Text)
		}
	}
	if strings.TrimSpace(out.String()) == "" {
		return "", errors.New("provider AI mengembalikan jawaban kosong")
	}
	return strings.TrimSpace(out.String()), nil
}

// chatGemini memanggil Google Gemini generateContent API.
func (c *Client) chatGemini(ctx context.Context, messages []Message, maxTokens int) (string, error) {
	modelName := c.provider.Model
	if modelName == "" {
		modelName = "gemini-1.5-flash"
	}
	base := strings.TrimRight(strings.TrimSpace(c.provider.BaseURL), "/")
	if base == "" {
		base = "https://generativelanguage.googleapis.com"
	}
	if !strings.Contains(base, "/v1beta") {
		base += "/v1beta"
	}
	endpoint := fmt.Sprintf("%s/models/%s:generateContent", base, modelName)
	var system string
	var contents []map[string]interface{}
	for _, m := range messages {
		if m.Role == "system" {
			if system != "" {
				system += "\n\n"
			}
			system += m.Content
			continue
		}
		role := "user"
		if m.Role == "assistant" {
			role = "model"
		}
		contents = append(contents, map[string]interface{}{
			"role":  role,
			"parts": []map[string]string{{"text": m.Content}},
		})
	}
	payload := map[string]interface{}{
		"contents": contents,
		"generationConfig": map[string]interface{}{
			"maxOutputTokens": maxTokens,
			"temperature":     0.2,
		},
	}
	if system != "" {
		payload["systemInstruction"] = map[string]interface{}{
			"parts": []map[string]string{{"text": system}},
		}
	}
	body, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.provider.APIKey != "" {
		req.Header.Set("x-goog-api-key", c.provider.APIKey)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return "", fmt.Errorf("gagal menghubungi provider AI: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	var parsed struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	_ = json.Unmarshal(raw, &parsed)
	if parsed.Error != nil && parsed.Error.Message != "" {
		return "", errors.New("provider AI error: " + parsed.Error.Message)
	}
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("provider AI HTTP %d: %s", resp.StatusCode, string(raw))
	}
	var out strings.Builder
	for _, cand := range parsed.Candidates {
		for _, part := range cand.Content.Parts {
			out.WriteString(part.Text)
		}
	}
	if strings.TrimSpace(out.String()) == "" {
		return "", errors.New("provider AI mengembalikan jawaban kosong")
	}
	return strings.TrimSpace(out.String()), nil
}
