package egress

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"zap-proto.io/zip"
)

func TestRelayStreamsNvidiaNIMAndScrubsErrors(t *testing.T) {
	const nvKey = "nvapi-live-SecretNvidiaKeyValue99887766"
	var gotAuth, gotPath, gotModel string
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.RequestURI()
		raw, _ := io.ReadAll(r.Body)
		var req struct {
			Model string `json:"model"`
		}
		_ = json.Unmarshal(raw, &req)
		gotModel = req.Model
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		for _, chunk := range []string{
			`data: {"id":"cmpl-1","choices":[{"delta":{"content":"hello "}}]}`,
			`data: {"id":"cmpl-1","choices":[{"delta":{"content":"nim"}}]}`,
			`data: [DONE]`,
		} {
			_, _ = fmt.Fprintf(w, "%s\n\n", chunk)
			if flusher != nil {
				flusher.Flush()
			}
		}
	}))
	defer upstream.Close()

	var logs syncBuf
	st := newStore(map[string]string{
		orgRef(alice, "nvidia", "default"): nvKey,
	})
	s, key := serving(t, st, 100)
	s.log = slog.New(slog.NewJSONHandler(&logs, nil))
	s.cfg.URLs = map[string]string{"nvidia": upstream.URL}
	trust(s, upstream.Client().Transport.(*http.Transport).TLSClientConfig)

	req := httptest.NewRequest(http.MethodPost, "/v1/relay",
		bytes.NewBufferString(`{"model":"qwen/qwen4-35b-a3b","stream":true,"messages":[{"role":"user","content":"hi"}]}`))
	req.Header.Set("Authorization", "Bearer "+token(t, key, nil))
	req.Header.Set(HeaderRelayProvider, "Nvidia")
	req.Header.Set(HeaderRelayPath, "/v1/chat/completions")
	req.Header.Set("X-Hanzo-Run-Id", "run-nim-1")

	resp, err := s.App().Test(req, zip.TestConfig{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d body = %s", resp.StatusCode, body)
	}
	if gotAuth != "Bearer "+nvKey {
		t.Fatalf("upstream Authorization = %q, want Bearer <key>", gotAuth)
	}
	if gotPath != "/v1/chat/completions" || gotModel != "qwen/qwen4-35b-a3b" {
		t.Fatalf("upstream path=%q model=%q", gotPath, gotModel)
	}
	if !strings.Contains(string(body), "hello ") || !strings.Contains(string(body), "[DONE]") {
		t.Fatalf("SSE stream missing chunks: %s", body)
	}
	if strings.Contains(logs.String(), nvKey) || strings.Contains(logs.String(), "99887766") {
		t.Fatalf("audit log leaked nvidia key:\n%s", logs.String())
	}
}

func TestRelayAnthropicUsesXAPIKeyAndForwardsVersion(t *testing.T) {
	const antKey = "sk-ant-api03-SecretAnthropicValue44332211"
	var gotAPIKey, gotAuth, gotVer, gotBeta string
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAPIKey = r.Header.Get("x-api-key")
		gotAuth = r.Header.Get("Authorization")
		gotVer = r.Header.Get("anthropic-version")
		gotBeta = r.Header.Get("anthropic-beta")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"msg_1","type":"message","content":[{"type":"text","text":"ok"}]}`))
	}))
	defer upstream.Close()

	st := newStore(map[string]string{
		orgRef(alice, "anthropic", "default"): antKey,
	})
	s, key := serving(t, st, 100)
	s.cfg.URLs = map[string]string{"anthropic": upstream.URL}
	trust(s, upstream.Client().Transport.(*http.Transport).TLSClientConfig)

	req := httptest.NewRequest(http.MethodPost, "/v1/relay", bytes.NewBufferString(`{"model":"claude-sonnet-4-6"}`))
	req.Header.Set("Authorization", "Bearer "+token(t, key, nil))
	req.Header.Set(HeaderRelayProvider, "Anthropic")
	req.Header.Set(HeaderRelayPath, "/v1/messages")
	req.Header.Set("anthropic-version", "2023-06-01")
	req.Header.Set("anthropic-beta", "prompt-caching-2024-07-31")

	resp, err := s.App().Test(req, zip.TestConfig{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d body = %s", resp.StatusCode, body)
	}
	if gotAPIKey != antKey || gotAuth != "" {
		t.Fatalf("x-api-key=%q Authorization=%q", gotAPIKey, gotAuth)
	}
	if gotVer != "2023-06-01" || gotBeta != "prompt-caching-2024-07-31" {
		t.Fatalf("version=%q beta=%q", gotVer, gotBeta)
	}
}

func TestRelayScrubsUpstreamErrorAndBlocksSSRF(t *testing.T) {
	const keyVal = "sk-proj-4tHhQ2vLm8XnPqRs7WdYbGjK1cZeUfAz9q7x"
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"message":"Incorrect API key: sk-proj-****9q7x"}}`))
	}))
	defer upstream.Close()

	st := newStore(map[string]string{
		orgRef(alice, "openai", "default"): keyVal,
	})
	s, key := serving(t, st, 100)
	s.cfg.URLs = map[string]string{"openai": upstream.URL}
	trust(s, upstream.Client().Transport.(*http.Transport).TLSClientConfig)

	tok := token(t, key, nil)

	// Error body scrubbing
	req := httptest.NewRequest(http.MethodPost, "/v1/relay", bytes.NewBufferString(`{}`))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set(HeaderRelayProvider, "OpenAI")
	req.Header.Set(HeaderRelayPath, "/v1/chat/completions")
	resp, err := s.App().Test(req, zip.TestConfig{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.StatusCode)
	}
	for _, piece := range []string{keyVal, "sk-proj-", "9q7x"} {
		if strings.Contains(string(body), piece) {
			t.Fatalf("error body leaked key piece %q: %s", piece, body)
		}
	}

	// SSRF paths refused
	for _, badPath := range []string{"https://169.254.169.254/latest", "//evil.example/v1", `/\evil.example/v1`, ""} {
		r := httptest.NewRequest(http.MethodPost, "/v1/relay", bytes.NewBufferString(`{}`))
		r.Header.Set("Authorization", "Bearer "+tok)
		r.Header.Set(HeaderRelayProvider, "OpenAI")
		r.Header.Set(HeaderRelayPath, badPath)
		res, err := s.App().Test(r, zip.TestConfig{Timeout: 5 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		if res.StatusCode != http.StatusBadRequest {
			t.Fatalf("bad path %q answered %d, want 400", badPath, res.StatusCode)
		}
	}

	// Anonymous caller refused before touching custody
	anon := httptest.NewRequest(http.MethodPost, "/v1/relay", bytes.NewBufferString(`{}`))
	anon.Header.Set(HeaderRelayProvider, "OpenAI")
	anon.Header.Set(HeaderRelayPath, "/v1/chat/completions")
	res, err := s.App().Test(anon, zip.TestConfig{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous relay answered %d, want 401", res.StatusCode)
	}
}
