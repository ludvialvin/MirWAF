package ai

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"mirwaf/internal/model"
)

func TestChatMessagesSendsFullConversation(t *testing.T) {
	var got chatRequest
	var gotPath, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("decode request: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"  jawaban  "}}]}`))
	}))
	defer srv.Close()

	client := NewClient(model.AIProvider{BaseURL: srv.URL + "/v1", APIKey: "test-key", Model: "test-model"})
	messages := []Message{
		{Role: "system", Content: "sys"},
		{Role: "user", Content: "halo"},
		{Role: "assistant", Content: "hai"},
		{Role: "user", Content: "kenapa GET diblokir?"},
	}
	reply, err := client.ChatMessages(context.Background(), messages, 321)
	if err != nil {
		t.Fatalf("ChatMessages: %v", err)
	}
	if reply != "jawaban" {
		t.Fatalf("reply = %q, ingin %q", reply, "jawaban")
	}
	if gotPath != "/v1/chat/completions" {
		t.Fatalf("path = %q", gotPath)
	}
	if gotAuth != "Bearer test-key" {
		t.Fatalf("Authorization = %q", gotAuth)
	}
	if got.Model != "test-model" || got.MaxTokens != 321 {
		t.Fatalf("model/max_tokens = %q/%d", got.Model, got.MaxTokens)
	}
	if len(got.Messages) != len(messages) {
		t.Fatalf("jumlah pesan = %d, ingin %d", len(got.Messages), len(messages))
	}
	for i := range messages {
		if got.Messages[i] != messages[i] {
			t.Fatalf("pesan %d = %+v, ingin %+v", i, got.Messages[i], messages[i])
		}
	}
}

func TestChatUsesDefaultModelAndTokenLimit(t *testing.T) {
	var got chatRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"OK"}}]}`))
	}))
	defer srv.Close()

	client := NewClient(model.AIProvider{BaseURL: srv.URL + "/v1"})
	if _, err := client.Chat(context.Background(), "system", "user"); err != nil {
		t.Fatalf("Chat: %v", err)
	}
	if got.Model != "gpt-4o-mini" {
		t.Fatalf("model default = %q", got.Model)
	}
	if got.MaxTokens != 1200 {
		t.Fatalf("max_tokens default = %d", got.MaxTokens)
	}
	if len(got.Messages) != 2 || got.Messages[0].Role != "system" || got.Messages[1].Role != "user" {
		t.Fatalf("messages = %+v", got.Messages)
	}
}
