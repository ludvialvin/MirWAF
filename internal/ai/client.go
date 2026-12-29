// Package ai mengimplementasikan AI aktif monitoring WAF: klien chat
// OpenAI-compatible dengan provider kustom, analisis berkala log keamanan,
// deteksi anomali heuristik, dan sinkronisasi CVE dari NVD.
package ai

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"mirwaf/internal/model"
)

// Client adalah klien chat completion generik OpenAI-compatible.
type Client struct {
	provider model.AIProvider
	http     *http.Client
}

// NewClient membuat klien untuk provider tertentu.
func NewClient(p model.AIProvider) *Client {
	return &Client{provider: p, http: &http.Client{Timeout: 90 * time.Second}}
}

// Message adalah satu pesan dalam percakapan chat completion.
type Message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatRequest struct {
	Model       string    `json:"model"`
	Messages    []Message `json:"messages"`
	Temperature float64   `json:"temperature,omitempty"`
	MaxTokens   int       `json:"max_tokens,omitempty"`
}

type chatResponse struct {
	Choices []struct {
		Message Message `json:"message"`
	} `json:"choices"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

// endpoint membangun URL chat completions dari base_url.
func (c *Client) endpoint() string {
	base := strings.TrimRight(strings.TrimSpace(c.provider.BaseURL), "/")
	if base == "" {
		base = "https://api.openai.com/v1"
	}
	if strings.HasSuffix(base, "/chat/completions") {
		return base
	}
	if !strings.Contains(base, "/v1") && !strings.Contains(base, "/openai") {
		// base bisa berupa https://api.openai.com -> tambahkan /v1
		if strings.HasSuffix(base, "openai.com") {
			base += "/v1"
		}
	}
	return base + "/chat/completions"
}

// Chat mengirim percakapan ke provider dan mengembalikan jawaban asisten.
func (c *Client) Chat(ctx context.Context, system, user string) (string, error) {
	return c.ChatMessages(ctx, []Message{
		{Role: "system", Content: system},
		{Role: "user", Content: user},
	}, 1200)
}

// ChatMessages mengirim percakapan multi-giliran ke provider dan mengembalikan
// jawaban asisten. maxTokens membatasi panjang jawaban (default 1200).
func (c *Client) ChatMessages(ctx context.Context, messages []Message, maxTokens int) (string, error) {
	if len(messages) == 0 {
		return "", errors.New("percakapan kosong")
	}
	if maxTokens <= 0 {
		maxTokens = 1200
	}
	switch providerKind(c.provider) {
	case "anthropic":
		return c.chatAnthropic(ctx, messages, maxTokens)
	case "gemini":
		return c.chatGemini(ctx, messages, maxTokens)
	}
	modelName := c.provider.Model
	if modelName == "" {
		modelName = "gpt-4o-mini"
	}
	reqBody := chatRequest{
		Model:       modelName,
		Messages:    messages,
		Temperature: 0.2,
		MaxTokens:   maxTokens,
	}
	b, err := json.Marshal(reqBody)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint(), bytes.NewReader(b))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.provider.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.provider.APIKey)
	}
	// Header tambahan kustom (mis. OpenRouter HTTP-Referer).
	if c.provider.ExtraHeaders != "" {
		var extra map[string]string
		if json.Unmarshal([]byte(c.provider.ExtraHeaders), &extra) == nil {
			for k, v := range extra {
				req.Header.Set(k, v)
			}
		}
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return "", fmt.Errorf("gagal menghubungi provider AI: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return "", err
	}
	var parsed chatResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", fmt.Errorf("respons provider AI tidak valid (HTTP %d): %s", resp.StatusCode, string(body))
	}
	if parsed.Error != nil && parsed.Error.Message != "" {
		return "", errors.New("provider AI error: " + parsed.Error.Message)
	}
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("provider AI HTTP %d: %s", resp.StatusCode, string(body))
	}
	if len(parsed.Choices) == 0 {
		return "", errors.New("provider AI mengembalikan jawaban kosong")
	}
	return strings.TrimSpace(parsed.Choices[0].Message.Content), nil
}

// TestConnection menguji provider dengan prompt singkat.
func (c *Client) TestConnection(ctx context.Context) (string, error) {
	return c.Chat(ctx, "You are a connectivity test. Reply with the single word: OK", "ping")
}

// ChatStream mengirim percakapan dan memanggil onDelta untuk setiap potongan
// teks (streaming). Bila provider tidak mendukung streaming atau gagal, fungsi
// mengembalikan error (pemanggil dapat fallback ke ChatMessages).
func (c *Client) ChatStream(ctx context.Context, messages []Message, maxTokens int, onDelta func(string)) (string, error) {
	if len(messages) == 0 {
		return "", errors.New("percakapan kosong")
	}
	if maxTokens <= 0 {
		maxTokens = 1200
	}
	modelName := c.provider.Model
	if modelName == "" {
		modelName = "gpt-4o-mini"
	}
	reqBody := map[string]interface{}{
		"model":       modelName,
		"messages":    messages,
		"temperature": 0.2,
		"max_tokens":  maxTokens,
		"stream":      true,
	}
	b, err := json.Marshal(reqBody)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint(), bytes.NewReader(b))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	if c.provider.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.provider.APIKey)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return "", fmt.Errorf("gagal menghubungi provider AI: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return "", fmt.Errorf("provider AI HTTP %d: %s", resp.StatusCode, string(raw))
	}
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), 1<<20)
	var full strings.Builder
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if data == "[DONE]" {
			break
		}
		var chunk struct {
			Choices []struct {
				Delta struct {
					Content string `json:"content"`
				} `json:"delta"`
			} `json:"choices"`
		}
		if json.Unmarshal([]byte(data), &chunk) != nil {
			continue
		}
		if len(chunk.Choices) > 0 {
			delta := chunk.Choices[0].Delta.Content
			if delta != "" {
				full.WriteString(delta)
				if onDelta != nil {
					onDelta(delta)
				}
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return "", err
	}
	out := strings.TrimSpace(full.String())
	if out == "" {
		return "", errors.New("provider AI mengembalikan jawaban kosong")
	}
	return out, nil
}
