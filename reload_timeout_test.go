package egress

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hanzoai/jwt"
	"zap-proto.io/zip"
)

func TestConfigResponseHeaderTimeoutDefaultsAndCapping(t *testing.T) {
	key := issuerKey(t)
	set, err := jwt.BuildJWKS(key)
	if err != nil {
		t.Fatal(err)
	}
	keys := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(set)
	}))
	defer keys.Close()

	baseCfg := func() Config {
		return Config{
			Listen:    ":0",
			Issuer:    issuer,
			JWKS:      keys.URL,
			Audience:  audience,
			KMS:       "zap://kms.invalid:9999",
			KMSOrg:    "hanzo",
			KMSPath:   "hanzo/egress",
			Recipient: aRecipient(),
			RPM:       100,
			Deadline:  5 * time.Minute,
		}
	}

	// Default ResponseHeaderTimeout is 15s (DefaultResponseHeaderTimeout).
	s, err := New(baseCfg(), newStore(nil), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("New default: %v", err)
	}
	defer func() { _ = s.Close() }()
	if got := s.relayer.Transport.(*http.Transport).ResponseHeaderTimeout; got != DefaultResponseHeaderTimeout {
		t.Fatalf("relayer ResponseHeaderTimeout = %v, want %v", got, DefaultResponseHeaderTimeout)
	}
	if got := s.proxyClient.Transport.(*http.Transport).ResponseHeaderTimeout; got != DefaultResponseHeaderTimeout {
		t.Fatalf("proxyClient ResponseHeaderTimeout = %v, want %v", got, DefaultResponseHeaderTimeout)
	}

	// Custom ResponseHeaderTimeout is honored.
	cfgCustom := baseCfg()
	cfgCustom.ResponseHeaderTimeout = 4 * time.Second
	s2, err := New(cfgCustom, newStore(nil), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("New custom: %v", err)
	}
	defer func() { _ = s2.Close() }()
	if got := s2.relayer.Transport.(*http.Transport).ResponseHeaderTimeout; got != 4*time.Second {
		t.Fatalf("custom relayer ResponseHeaderTimeout = %v, want 4s", got)
	}
	if got := s2.proxyClient.Transport.(*http.Transport).ResponseHeaderTimeout; got != 4*time.Second {
		t.Fatalf("custom proxyClient ResponseHeaderTimeout = %v, want 4s", got)
	}

	// When Deadline < DefaultResponseHeaderTimeout, ResponseHeaderTimeout caps at Deadline.
	cfgCap := baseCfg()
	cfgCap.Deadline = 2 * time.Second
	s3, err := New(cfgCap, newStore(nil), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("New capped: %v", err)
	}
	defer func() { _ = s3.Close() }()
	if got := s3.relayer.Transport.(*http.Transport).ResponseHeaderTimeout; got != 2*time.Second {
		t.Fatalf("capped ResponseHeaderTimeout = %v, want 2s", got)
	}

	// Negative ResponseHeaderTimeout is refused by Check().
	cfgBad := baseCfg()
	cfgBad.ResponseHeaderTimeout = -time.Second
	if err := cfgBad.Check(); err == nil {
		t.Fatal("negative ResponseHeaderTimeout was accepted")
	}
}

func TestRelayResponseHeaderTimeoutAbortsHungUpstreamAndAllowsLongStreams(t *testing.T) {
	const apiKey = "sk-test-relay-header-timeout-key"
	var mode atomic.Int32 // 0 = blackhole headers, 1 = fast headers + slow SSE stream
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if mode.Load() == 0 {
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		// Delay body well past ResponseHeaderTimeout (250ms > 100ms).
		time.Sleep(250 * time.Millisecond)
		_, _ = fmt.Fprint(w, "data: {\"ok\":true}\n\ndata: [DONE]\n\n")
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	}))
	defer upstream.Close()

	st := newStore(map[string]string{
		orgRef(alice, "openai", "default"): apiKey,
	})
	s, key := serving(t, st, 100)
	s.cfg.URLs = map[string]string{"openai": upstream.URL}
	tr := upstream.Client().Transport.(*http.Transport).Clone()
	tr.ResponseHeaderTimeout = 100 * time.Millisecond
	s.relayer = &http.Client{Transport: tr, CheckRedirect: blockRedirects}

	tok := token(t, key, nil)

	// 1. Blackholed upstream aborts promptly at ResponseHeaderTimeout and releases slot.
	start := time.Now()
	req := httptest.NewRequest(http.MethodPost, "/v1/relay", bytes.NewBufferString(`{"stream":true}`))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set(HeaderRelayProvider, "OpenAI")
	req.Header.Set(HeaderRelayPath, "/v1/chat/completions")
	resp, err := s.App().Test(req, zip.TestConfig{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("hung upstream status = %d, want 502", resp.StatusCode)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("hung upstream took %v, want fast abort at ResponseHeaderTimeout", took)
	}
	if active := s.flights.active.Load(); active != 0 {
		t.Fatalf("inflight slots active = %d after abort, want 0", active)
	}

	// 2. Long SSE stream whose headers arrive promptly succeeds well past ResponseHeaderTimeout.
	mode.Store(1)
	req2 := httptest.NewRequest(http.MethodPost, "/v1/relay", bytes.NewBufferString(`{"stream":true}`))
	req2.Header.Set("Authorization", "Bearer "+tok)
	req2.Header.Set(HeaderRelayProvider, "OpenAI")
	req2.Header.Set(HeaderRelayPath, "/v1/chat/completions")
	resp2, err := s.App().Test(req2, zip.TestConfig{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || !strings.Contains(string(body), "[DONE]") {
		t.Fatalf("long SSE stream failed: status=%d body=%s", resp2.StatusCode, body)
	}
}

func TestRelayRespectsCallerCancellationWithoutTrippingBreaker(t *testing.T) {
	const apiKey = "sk-test-cancel-key-value"
	var upstreamCancelled atomic.Int32
	var hang atomic.Bool
	hang.Store(true)
	entered := make(chan struct{}, 1)

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if hang.Load() {
			select {
			case entered <- struct{}{}:
			default:
			}
			select {
			case <-r.Context().Done():
				upstreamCancelled.Add(1)
			case <-time.After(5 * time.Second):
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	st := newStore(map[string]string{
		orgRef(alice, "openai", "default"): apiKey,
	})
	s, key := serving(t, st, 100)
	s.cfg.URLs = map[string]string{"openai": upstream.URL}
	s.relayer = upstream.Client()

	// Wrap relay on a test route where we can inject a caller-cancellable context
	// before calling s.relay, simulating a caller cancelling mid-flight.
	var injectedCtx atomic.Pointer[context.Context]
	s.app.Raw(http.MethodPost, "/v1/test-relay-cancel", func(c *zip.Ctx) error {
		if p := injectedCtx.Load(); p != nil {
			parent := *p
			// Preserve principal and run values set by s.gate on top of parent.
			pVal, _ := principalOf(c.Context())
			wcVal, _ := workloadOf(c.Context())
			runVal := runOf(c.Context())
			c.SetContext(withWorkload(withRun(with(parent, pVal), runVal), wcVal))
		}
		return s.relay(c)
	})

	tok := token(t, key, nil)

	// Cancel 10 consecutive in-flight requests once upstream is handling them;
	// upstream must see cancellation immediately and breaker must NOT open.
	for i := range 10 {
		reqCtx, cancel := context.WithCancel(context.Background())
		injectedCtx.Store(&reqCtx)

		go func() {
			<-entered
			cancel()
		}()

		req := httptest.NewRequest(http.MethodPost, "/v1/test-relay-cancel", bytes.NewBufferString(`{}`))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set(HeaderRelayProvider, "OpenAI")
		req.Header.Set(HeaderRelayPath, "/v1/chat/completions")
		resp, err := s.App().Test(req, zip.TestConfig{Timeout: 5 * time.Second})
		cancel()
		if err != nil {
			t.Fatalf("cancel %d: %v", i, err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && upstreamCancelled.Load() < 10 {
		time.Sleep(10 * time.Millisecond)
	}
	if got := upstreamCancelled.Load(); got < 10 {
		t.Fatalf("upstream saw %d cancellations, want 10", got)
	}
	if active := s.flights.active.Load(); active != 0 {
		t.Fatalf("inflight active = %d after cancellations, want 0", active)
	}

	// Switch upstream to healthy and verify circuit breaker is still CLOSED.
	hang.Store(false)
	bg := context.Background()
	injectedCtx.Store(&bg)
	req := httptest.NewRequest(http.MethodPost, "/v1/test-relay-cancel", bytes.NewBufferString(`{}`))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set(HeaderRelayProvider, "OpenAI")
	req.Header.Set(HeaderRelayPath, "/v1/chat/completions")
	resp, err := s.App().Test(req, zip.TestConfig{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"ok":true`) {
		t.Fatalf("after caller cancellations, healthy request got %d body=%s (breaker tripped?)", resp.StatusCode, body)
	}
}

func TestConcurrentPolicyHotReloadFailClosedRaceFree(t *testing.T) {
	const secretVal = "tok-hot-reload-secret-value-9988"
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+secretVal {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"path":%q}`, r.URL.Path)
	}))
	defer upstream.Close()
	host := strings.TrimPrefix(upstream.URL, "https://")

	st := newStore(map[string]string{
		"services/test/token": secretVal,
	})
	s, key := serving(t, st, 10000)
	s.proxyClient = upstream.Client()

	policyDir := t.TempDir()
	policyPath := filepath.Join(policyDir, "policy.yaml")

	policyYAML := func(routes ...string) string {
		var b strings.Builder
		b.WriteString("routes:\n")
		for _, id := range routes {
			fmt.Fprintf(&b, `  - id: %s
    target_host: %q
    allowed_path_prefixes: ["/v1/"]
    allowed_methods: ["GET"]
    matchers:
      - orgs: ["acme"]
    secret_refs: ["services/test/token"]
`, id, host)
		}
		return b.String()
	}

	if err := os.WriteFile(policyPath, []byte(policyYAML("alpha")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.ReloadPolicyFile(policyPath); err != nil {
		t.Fatalf("initial ReloadPolicyFile: %v", err)
	}
	if s.RouteCount() != 1 {
		t.Fatalf("RouteCount = %d, want 1", s.RouteCount())
	}

	tok := token(t, key, nil)

	callRoute := func(routeID string) int {
		req := httptest.NewRequest(http.MethodGet, "/v1/route/"+routeID+"/v1/ping", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := s.App().Test(req, zip.TestConfig{Timeout: 5 * time.Second})
		if err != nil {
			t.Errorf("request %s error: %v", routeID, err)
			return 0
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	if code := callRoute("alpha"); code != http.StatusOK {
		t.Fatalf("alpha before reload = %d, want 200", code)
	}
	if code := callRoute("beta"); code != http.StatusForbidden {
		t.Fatalf("beta before reload = %d, want 403", code)
	}

	// Run concurrent proxy traffic while hot-reloading valid and invalid policies under -race.
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					code := callRoute("alpha")
					if code != http.StatusOK && code != http.StatusForbidden {
						t.Errorf("unexpected status during reload: %d", code)
					}
					_ = s.RouteCount()
				}
			}
		}()
	}

	// Swap in alpha + beta.
	if err := os.WriteFile(policyPath, []byte(policyYAML("alpha", "beta")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.ReloadPolicyFile(policyPath); err != nil {
		t.Fatalf("reload alpha+beta: %v", err)
	}
	if code := callRoute("beta"); code != http.StatusOK {
		t.Fatalf("beta after valid reload = %d, want 200", code)
	}

	// Attempt to reload an INVALID policy (empty matcher -> fail-closed).
	invalidYAML := fmt.Sprintf(`routes:
  - id: broken
    target_host: %q
    allowed_path_prefixes: ["/v1/"]
    allowed_methods: ["GET"]
    matchers:
      - {}
    secret_refs: ["services/test/token"]
`, host)
	if err := os.WriteFile(policyPath, []byte(invalidYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.ReloadPolicyFile(policyPath); err == nil {
		t.Fatal("invalid policy reload succeeded, want fail-closed error")
	}

	// Previous valid policy (alpha + beta) MUST still be intact!
	if s.RouteCount() != 2 {
		t.Fatalf("RouteCount after failed reload = %d, want 2 (previous policy preserved)", s.RouteCount())
	}
	if code := callRoute("alpha"); code != http.StatusOK {
		t.Fatalf("alpha after failed reload = %d, want 200", code)
	}
	if code := callRoute("beta"); code != http.StatusOK {
		t.Fatalf("beta after failed reload = %d, want 200", code)
	}

	// Swap to beta-only via SetPolicy while traffic is running.
	if err := s.SetPolicy(&PolicySet{
		Routes: []RoutePolicy{{
			ID:                  "beta",
			TargetHost:          host,
			AllowedPathPrefixes: []string{"/v1/"},
			AllowedMethods:      []string{http.MethodGet},
			Matchers:            []ClaimMatcher{{Orgs: []string{"acme"}}},
			SecretRefs:          []string{"services/test/token"},
		}},
	}); err != nil {
		t.Fatalf("SetPolicy beta-only: %v", err)
	}

	close(stop)
	wg.Wait()

	if s.RouteCount() != 1 {
		t.Fatalf("final RouteCount = %d, want 1", s.RouteCount())
	}
	if code := callRoute("alpha"); code != http.StatusForbidden {
		t.Fatalf("alpha after removal = %d, want 403", code)
	}
	if code := callRoute("beta"); code != http.StatusOK {
		t.Fatalf("beta after swap = %d, want 200", code)
	}
}
