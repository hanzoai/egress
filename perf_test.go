package egress

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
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
	zaplib "lux.network/zap"
	"zap-proto.io/go/transport"
	"zap-proto.io/zip"
)

func TestSecretScrubberMatchesReferenceExactly(t *testing.T) {
	key := issuerKey(t)
	rawJWT := workloadToken(t, key, "hanzo", "hanzo-cloud")
	jn := newJWTNeedle(rawJWT)
	jwtSig := strings.Split(rawJWT, ".")[2]

	cases := []struct {
		name     string
		secret   string
		injected string
		inputs   []string
	}{
		{
			name:     "standard api key",
			secret:   "nvapi-TestSecretKey0123456789abcdefghijklmnopqrstuvwxyzABCD",
			injected: "Bearer nvapi-TestSecretKey0123456789abcdefghijklmnopqrstuvwxyzABCD",
			inputs: []string{
				"",
				"clean SSE line: data: {\"choices\":[{\"delta\":{\"content\":\"hello world\"}}]}\n",
				"leaked full: nvapi-TestSecretKey0123456789abcdefghijklmnopqrstuvwxyzABCD!",
				"leaked 4-char tail: ...ABCD",
				"leaked 3-char ok: ...ABC",
				"leaked middle span: foo012345bar",
				"leaked jwt: " + rawJWT + " end",
				"leaked jwt sig only: " + jwtSig + " end",
				"leaked both: nvapi-Test and " + jwtSig,
			},
		},
		{
			name:     "repeated 4-byte prefix longest match",
			secret:   "abcdXabcdYZ1234",
			injected: "Bearer abcdXabcdYZ1234",
			inputs: []string{
				"prefix abcdYZ1234 suffix",
				"prefix abcdXabcdYZ suffix",
				"abcd only and abcdYZ",
			},
		},
		{
			name:     "all-zero 4-byte window",
			secret:   "key-\x00\x00\x00\x00-tail",
			injected: "key-\x00\x00\x00\x00-tail",
			inputs: []string{
				"hello \x00\x00\x00\x00 world",
				"hello \x00\x00\x00 world",
			},
		},
		{
			name:     "short secret below span",
			secret:   "xy",
			injected: "xy",
			inputs: []string{
				"clean text",
				"leaked xy inside",
				"x only y only",
			},
		},
		{
			name:     "basic-token transformed secret",
			secret:   "pypi-SuperSecretToken987654321",
			injected: mustFormatSecret(t, "basic-token", "pypi-SuperSecretToken987654321"),
			inputs: []string{
				"clean line",
				"reflected basic: " + strings.TrimPrefix(mustFormatSecret(t, "basic-token", "pypi-SuperSecretToken987654321"), "Basic "),
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sForms := buildSecretForms(tc.secret, tc.injected)
			sc := NewSecretScrubber(sForms)
			var scratch []byte
			for _, in := range tc.inputs {
				want := scrubText(in, sForms, rawJWT)
				gotBytes := string(sc.ScrubBytes([]byte(in), scratch[:0], jn))
				gotStr := sc.ScrubString(in, jn)
				if gotBytes != want {
					t.Errorf("ScrubBytes(%q) = %q, want %q", in, gotBytes, want)
				}
				if gotStr != want {
					t.Errorf("ScrubString(%q) = %q, want %q", in, gotStr, want)
				}
			}
		})
	}

	// Randomized equivalence check across 500 inputs (matching secret fragments + noise).
	rng := rand.New(rand.NewPCG(42, 99))
	secret := "sk-live-AbCdEfGh0123456789AbCdWXYZ-99887766"
	sForms := buildSecretForms(secret, "Bearer "+secret)
	sc := NewSecretScrubber(sForms)
	alphabet := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_:./{}[]\" \n"
	var scratch []byte
	for range 500 {
		var buf bytes.Buffer
		nSegs := rng.IntN(8) + 1
		for range nSegs {
			if rng.IntN(3) == 0 {
				f := sForms[rng.IntN(len(sForms))]
				start := rng.IntN(len(f))
				l := rng.IntN(len(f)-start) + 1
				buf.WriteString(f[start : start+l])
			} else {
				l := rng.IntN(32) + 1
				for range l {
					buf.WriteByte(alphabet[rng.IntN(len(alphabet))])
				}
			}
		}
		in := buf.String()
		want := scrubText(in, sForms, rawJWT)
		got := string(sc.ScrubBytes([]byte(in), scratch[:0], jn))
		if got != want {
			t.Fatalf("random mismatch:\nin:   %q\ngot:  %q\nwant: %q", in, got, want)
		}
	}
}

func TestSecretScrubberZeroAllocOnCleanLine(t *testing.T) {
	key := issuerKey(t)
	rawJWT := workloadToken(t, key, "hanzo", "hanzo-cloud")
	jn := newJWTNeedle(rawJWT)
	secret := "nvapi-BenchmarkSecretKey0123456789abcdefghijklmnopqrstuvwxyzABCD"
	sc := NewSecretScrubber(buildSecretForms(secret, "Bearer "+secret))
	line := []byte(`data: {"id":"chatcmpl-1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"hello "}}]}` + "\n")
	var scratch []byte

	allocs := testing.AllocsPerRun(100, func() {
		out := sc.ScrubBytes(line, scratch[:0], jn)
		if len(out) != len(line) {
			t.Fatalf("unexpected mutation")
		}
	})
	if allocs != 0 {
		t.Fatalf("clean ScrubBytes allocs = %v, want 0", allocs)
	}
}

func FuzzSecretScrubberEquivalence(f *testing.F) {
	f.Add("sk-test-1234567890ABCDEF", "hello 1234567890 world")
	f.Add("abcdXabcdYZ", "prefix abcdYZ suffix")
	f.Add("xy", "contains xy here")
	f.Fuzz(func(t *testing.T, secret, input string) {
		if len(secret) == 0 || len(secret) > 128 || len(input) > 1024 {
			return
		}
		sForms := buildSecretForms(secret, "Bearer "+secret)
		sc := NewSecretScrubber(sForms)
		want := scrubText(input, sForms, "")
		got := string(sc.ScrubBytes([]byte(input), nil, jwtNeedle{}))
		if got != want {
			t.Fatalf("secret=%q input=%q: got %q, want %q", secret, input, got, want)
		}
	})
}

func mustFormatSecret(t *testing.T, format, secret string) string {
	t.Helper()
	v, err := formatSecret(format, secret)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestStreamScrubbedSSE_LongLineOver32KiB(t *testing.T) {
	secret := "nvapi-LongLineSecret9988776655443322"
	sc := NewSecretScrubber(buildSecretForms(secret, "Bearer "+secret))
	// Build a >40 KiB SSE line (exceeds 32 KiB bufio.Reader) containing the secret near the end.
	longLine := "data: " + strings.Repeat("a", 40*1024) + secret + " tail\n\ndata: [DONE]\n\n"
	var out bytes.Buffer
	bw := bufio.NewWriterSize(&out, 4096)
	streamScrubbedSSE(strings.NewReader(longLine), bw, sc, jwtNeedle{})
	got := out.String()
	if strings.Contains(got, secret) || strings.Contains(got, "99887766") {
		t.Fatalf("long SSE line leaked secret")
	}
	if !strings.Contains(got, "[redacted]") || !strings.Contains(got, "data: [DONE]") {
		t.Fatalf("long SSE line truncated or missing expected markers: len=%d", len(got))
	}
}

func TestVerifierTokenCacheInvalidatesOnKeyRotationAndClose(t *testing.T) {
	key1 := issuerKey(t)
	key2 := issuerKey(t)
	jwks1, err := jwt.BuildJWKS(key1)
	if err != nil {
		t.Fatal(err)
	}
	jwks2, err := jwt.BuildJWKS(key2)
	if err != nil {
		t.Fatal(err)
	}

	var curJWKS atomic.Pointer[[]byte]
	curJWKS.Store(&jwks1)
	var fetches atomic.Int32

	v := NewVerifier("https://hanzo.id", audience, "", 50*time.Millisecond)
	v.fetch = func(context.Context) ([]byte, error) {
		fetches.Add(1)
		return *curJWKS.Load(), nil
	}

	tok1 := signWorkloadJWT(t, key1, map[string]any{
		"iss":             "https://hanzo.ai",
		"aud":             []string{audience},
		"sub":             "spiffe://hanzo.ai/ns/hanzo/sa/hanzo-cloud",
		"org":             "hanzo",
		"service_account": "hanzo-cloud",
		"jti":             "jti-rot-1",
		"iat":             time.Now().Unix(),
		"exp":             time.Now().Add(time.Hour).Unix(),
	})
	auth1 := "Bearer " + tok1

	// First call fetches JWKS once and caches verified identity.
	p1, wc1, err := v.VerifyIdentity(context.Background(), auth1)
	if err != nil {
		t.Fatalf("VerifyIdentity(tok1) failed: %v", err)
	}
	if p1.Org != "hanzo" || p1.Name != "hanzo-cloud" || wc1.Issuer != "https://hanzo.ai" {
		t.Fatalf("unexpected identity: p=%+v wc=%+v", p1, wc1)
	}
	if p1.redactedID == "" || p1.whoKey == "" {
		t.Fatalf("expected precomputed redactedID and whoKey on verified Principal")
	}

	// Second call hits verified-token cache with zero extra JWKS fetches.
	for range 10 {
		p2, wc2, err := v.VerifyIdentity(context.Background(), auth1)
		if err != nil || p2.redacted() != p1.redacted() || wc2.JTI != "jti-rot-1" {
			t.Fatalf("cached VerifyIdentity mismatch: p=%+v wc=%+v err=%v", p2, wc2, err)
		}
	}
	if fetches.Load() != 1 {
		t.Fatalf("expected 1 JWKS fetch while fresh, got %d", fetches.Load())
	}

	// Rotate JWKS to key2 and wait past TTL (50ms) so cache TTL expires too.
	curJWKS.Store(&jwks2)
	time.Sleep(70 * time.Millisecond)

	// tok2 triggers JWKS rotation, which invalidates cached tok1 immediately.
	tok2 := workloadToken(t, key2, "hanzo", "hanzo-cloud")
	if _, _, err := v.VerifyIdentity(context.Background(), "Bearer "+tok2); err != nil {
		t.Fatalf("VerifyIdentity(tok2) after rotation failed: %v", err)
	}
	if _, _, err := v.VerifyIdentity(context.Background(), auth1); !errors.Is(err, ErrAnonymous) {
		t.Fatalf("old key tok1 should be rejected after JWKS rotation, got err=%v", err)
	}

	// Close clears token cache.
	v.Close()
}

func TestAsyncAuditLogDrainsAllRecordsWithZeroLeaks(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	al, err := OpenAuditLog(path)
	if err != nil {
		t.Fatal(err)
	}
	secret := "sk-live-AsyncAuditSecret99887766"
	sc := NewSecretScrubber(buildSecretForms(secret, "Bearer "+secret))
	key := issuerKey(t)
	rawJWT := workloadToken(t, key, "hanzo", "hanzo-cloud")
	jn := newJWTNeedle(rawJWT)

	const workers = 16
	const perWorker = 200
	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for range perWorker {
				al.WriteWithScrubber(nil, AuditRecord{
					CallerSub:  "spiffe://hanzo.ai/ns/hanzo/sa/hanzo-cloud",
					Org:        "hanzo",
					Principal:  "workloads/aabbccddeeff",
					RouteID:    "llm",
					TargetHost: "mock.upstream",
					Method:     http.MethodPost,
					Path:       "/v1/chat/completions",
					Status:     http.StatusOK,
					Decision:   "allow",
					Reason:     "echo " + secret + " " + rawJWT,
				}, sc, jn)
			}
		}(w)
	}
	wg.Wait()
	if err := al.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), secret) || strings.Contains(string(raw), "99887766") || strings.Contains(string(raw), rawJWT) {
		t.Fatalf("async audit file leaked secret or JWT")
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != workers*perWorker {
		t.Fatalf("audit lines = %d, want %d", len(lines), workers*perWorker)
	}
	var sample AuditRecord
	if err := json.Unmarshal([]byte(lines[0]), &sample); err != nil {
		t.Fatalf("invalid JSONL line: %v", err)
	}
	if sample.RouteID != "llm" || sample.Timestamp == "" || !strings.Contains(sample.Reason, "[redacted]") {
		t.Fatalf("unexpected sample audit record: %+v", sample)
	}
}

func TestDirectPurePQZAPStreamSSEAndMuxConnCleanup(t *testing.T) {
	pki := makeTestMLDSAPKI(t)
	secret := "nvapi-DirectZAPStreamSecret77665544"

	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+secret {
			http.Error(w, "wrong auth", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		_, _ = w.Write([]byte("data: {\"delta\":\"chunk1\"}\n\n"))
		if flusher != nil {
			flusher.Flush()
		}
		_, _ = w.Write([]byte("data: {\"echo\":\"" + secret + "\"}\n\n"))
		if flusher != nil {
			flusher.Flush()
		}
		_, _ = w.Write([]byte("data: [DONE]\n\n"))
		if flusher != nil {
			flusher.Flush()
		}
	}))
	defer up.Close()

	jwtKey := issuerKey(t)
	jwksJSON, err := jwt.BuildJWKS(jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	st := newStore(map[string]string{"orgs/hanzo/runtime/llm/k0": secret})
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	cfg := Config{
		Listen:      addr,
		TLSCert:     pki.certFile,
		TLSKey:      pki.keyFile,
		TLSCA:       pki.caFile,
		Issuer:      issuer,
		JWKS:        "https://hanzo.id/v1/iam/.well-known/jwks",
		Audience:    audience,
		KMS:         "zap://kms:9999",
		KMSOrg:      "hanzo",
		KMSPath:     "hanzo/egress",
		Recipient:   aRecipient(),
		RPM:         10000,
		Inflight:    256,
		InflightOrg: 128,
		InflightWho: 64,
		Deadline:    5 * time.Second,
		AuditLog:    auditPath,
	}
	s, err := New(cfg, st, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	s.verify.fetch = func(context.Context) ([]byte, error) { return jwksJSON, nil }
	s.proxyClient.Transport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec
	if err := s.SetPolicy(&PolicySet{
		Routes: []RoutePolicy{
			{
				ID:                  "llm",
				TargetHost:          strings.TrimPrefix(up.URL, "https://"),
				AllowedPathPrefixes: []string{"/v1/"},
				AllowedMethods:      []string{http.MethodPost},
				SecretRefs:          []string{"orgs/hanzo/runtime/llm/k0"},
				InjectHeader:        "Authorization",
				InjectFormat:        "bearer",
				Matchers:            []ClaimMatcher{{Orgs: []string{"hanzo"}, ServiceAccounts: []string{"hanzo-cloud"}}},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	errCh := make(chan error, 1)
	go func() { errCh <- s.Listen() }()
	defer func() {
		_ = s.app.Shutdown()
		_ = s.Close()
	}()

	cliTLS := transport.PurePQTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{pki.pair},
		RootCAs:      pki.caPool,
		ServerName:   "localhost",
		NextProtos:   nil,
	})

	var conn *tls.Conn
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		conn, err = tls.DialWithDialer(&net.Dialer{Timeout: 500 * time.Millisecond}, "tcp", addr, cliTLS)
		if err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("dial Pure-PQ ZAP server: %v", err)
	}
	defer func() { _ = conn.Close() }()

	tok := workloadToken(t, jwtKey, "hanzo", "hanzo-cloud")
	reqFrame := buildNativeOpRequest(nativeOpRequest{
		OpID:      http.MethodPost + " /v1/route/llm/v1/chat/completions",
		EdgeFlags: edgeFlagStreaming,
		StreamID:  "s-direct-1",
		Headers: []nativeHeaderPair{
			{Key: "Host", Value: addr},
			{Key: "Authorization", Value: "Bearer " + tok},
			{Key: "Content-Type", Value: "application/json"},
			{Key: "Accept", Value: "text/event-stream"},
		},
		Payload: []byte(`{"model":"zen-4","stream":true}`),
	})
	if _, err := writeNativeZAPFrame(conn, nil, reqFrame); err != nil {
		t.Fatalf("write OpRequest: %v", err)
	}

	br := bufio.NewReader(conn)
	headBytes, err := readNativeZAPFrameInto(br, nil, maxNativeZAPFrame)
	if err != nil {
		t.Fatalf("read OpResponse head: %v", err)
	}
	headMsg, err := zaplib.Parse(headBytes)
	if err != nil {
		t.Fatalf("parse OpResponse head: %v", err)
	}
	opResp, err := readNativeOpResponse(headMsg)
	if err != nil {
		t.Fatalf("readNativeOpResponse: %v", err)
	}
	if opResp.Status != http.StatusOK {
		t.Fatalf("status = %d, want 200", opResp.Status)
	}
	if opResp.EdgeFlags&edgeFlagStreaming == 0 {
		t.Fatalf("expected edgeFlagStreaming on direct SSE OpResponse, got flags=0x%x", opResp.EdgeFlags)
	}
	var body bytes.Buffer
	if len(opResp.Payload) > 0 {
		body.Write(opResp.Payload)
	}
	for {
		chunkBytes, rerr := readNativeZAPFrameInto(br, nil, maxNativeZAPFrame)
		if rerr != nil {
			t.Fatalf("read StreamFrame: %v", rerr)
		}
		cmsg, rerr := zaplib.Parse(chunkBytes)
		if rerr != nil {
			t.Fatalf("parse StreamFrame: %v", rerr)
		}
		sf, rerr := readNativeStreamFrame(cmsg)
		if rerr != nil {
			t.Fatalf("readNativeStreamFrame: %v", rerr)
		}
		if len(sf.Data) > 0 {
			body.Write(sf.Data)
		}
		if sf.Flags&streamFlagEnd != 0 {
			break
		}
	}
	got := body.String()
	if !strings.Contains(got, "chunk1") || !strings.Contains(got, "[DONE]") || !strings.Contains(got, "[redacted]") {
		t.Fatalf("unexpected direct ZAP SSE body: %q", got)
	}
	if strings.Contains(got, secret) || strings.Contains(got, "77665544") {
		t.Fatalf("direct ZAP SSE stream leaked secret: %q", got)
	}
}

func TestConfigurableInflightOverridesDefaultCeiling(t *testing.T) {
	// Release gate lets us hold 24 concurrent streams open for one principal.
	releaseUp := make(chan struct{})
	var inUp atomic.Int32
	allIn := make(chan struct{})
	const wantConcurrent = 24

	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if inUp.Add(1) == wantConcurrent {
			close(allIn)
		}
		<-releaseUp
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer up.Close()

	jwtKey := issuerKey(t)
	jwksJSON, _ := jwt.BuildJWKS(jwtKey)
	st := newStore(map[string]string{"orgs/hanzo/runtime/llm/k0": "sk-inflight-test-123456"})

	cfg := Config{
		Listen:      ":0",
		Issuer:      issuer,
		JWKS:        "https://hanzo.id/v1/iam/.well-known/jwks",
		Audience:    audience,
		KMS:         "zap://kms:9999",
		KMSOrg:      "hanzo",
		KMSPath:     "hanzo/egress",
		Recipient:   aRecipient(),
		RPM:         10000,
		Inflight:    128,
		InflightOrg: 64,
		InflightWho: 32, // Raised above default 16
		Deadline:    5 * time.Second,
	}
	s, err := New(cfg, st, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	s.verify.fetch = func(context.Context) ([]byte, error) { return jwksJSON, nil }
	s.proxyClient.Transport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec
	if err := s.SetPolicy(&PolicySet{
		Routes: []RoutePolicy{
			{
				ID:                  "llm",
				TargetHost:          strings.TrimPrefix(up.URL, "https://"),
				AllowedPathPrefixes: []string{"/v1/"},
				AllowedMethods:      []string{http.MethodPost},
				SecretRefs:          []string{"orgs/hanzo/runtime/llm/k0"},
				Matchers:            []ClaimMatcher{{Orgs: []string{"hanzo"}, ServiceAccounts: []string{"hanzo-cloud"}}},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	tok := workloadToken(t, jwtKey, "hanzo", "hanzo-cloud")
	var wg sync.WaitGroup
	var okCount atomic.Int32
	for range wantConcurrent {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPost, "/v1/route/llm/v1/chat/completions", bytes.NewBufferString(`{}`))
			req.Header.Set("Authorization", "Bearer "+tok)
			resp, err := s.App().Test(req, zip.TestConfig{Timeout: 5 * time.Second})
			if err == nil && resp.StatusCode == http.StatusOK {
				okCount.Add(1)
			}
		}()
	}

	select {
	case <-allIn:
	case <-time.After(3 * time.Second):
		close(releaseUp)
		t.Fatalf("only %d/%d concurrent streams reached upstream (default inflightWho=16 ceiling still active?)", inUp.Load(), wantConcurrent)
	}
	close(releaseUp)
	wg.Wait()
	if okCount.Load() != wantConcurrent {
		t.Fatalf("okCount = %d, want %d", okCount.Load(), wantConcurrent)
	}
}
