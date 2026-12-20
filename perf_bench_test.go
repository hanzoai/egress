package egress

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hanzoai/jwt"
	"lux.network/crypto/mldsa"
	"zap-proto.io/zip"
)

func benchMLDSA65Key(b *testing.B) jwt.Key {
	b.Helper()
	pubPEM, privPEM, err := jwt.GenerateMLDSA65Keys()
	if err != nil {
		b.Fatal(err)
	}
	return jwt.Key{
		Name:            "bench-pq",
		Certificate:     pubPEM,
		PrivateKey:      privPEM,
		CryptoAlgorithm: "MLDSA65",
	}
}

func benchSignWorkloadJWT(b *testing.B, key jwt.Key, iss, org, sa string) string {
	b.Helper()
	headerJSON, _ := json.Marshal(map[string]string{"alg": "MLDSA65", "typ": "JWT", "kid": key.Name})
	now := time.Now()
	payloadJSON, _ := json.Marshal(map[string]any{
		"iss":             iss,
		"aud":             []string{audience},
		"sub":             "spiffe://hanzo.ai/ns/" + org + "/sa/" + sa,
		"org":             org,
		"service_account": sa,
		"jti":             "jti-" + sa,
		"iat":             now.Unix(),
		"exp":             now.Add(time.Hour).Unix(),
	})
	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
		base64.RawURLEncoding.EncodeToString(payloadJSON)
	block, _ := pem.Decode([]byte(key.PrivateKey))
	sk, err := mldsa.PrivateKeyFromBytes(mldsa.MLDSA65, block.Bytes)
	if err != nil {
		b.Fatal(err)
	}
	sig, err := jwt.SigningMethodMLDSA65.Sign(signingInput, sk)
	if err != nil {
		b.Fatal(err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func BenchmarkSSEScrub64Chunks(b *testing.B) {
	key := benchMLDSA65Key(b)
	rawJWT := benchSignWorkloadJWT(b, key, "https://hanzo.ai", "hanzo", "hanzo-cloud")
	secret := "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"
	injected := "Bearer " + secret
	secretForms := buildSecretForms(secret, injected)
	sc := NewSecretScrubber(secretForms)
	jn := newJWTNeedle(rawJWT)
	line := []byte(`data: {"id":"chatcmpl-bench","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"token "}}]}` + "\n")
	blank := []byte("\n")
	var scratch []byte

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for range 64 {
			out := sc.ScrubBytes(line, scratch[:0], jn)
			if len(out) > 0 && &out[0] != &line[0] {
				scratch = out
			}
			_ = sc.ScrubBytes(blank, scratch[:0], jn)
		}
	}
}

func BenchmarkKeyRingAcquirePrepared(b *testing.B) {
	secret := "nvapi-BenchmarkSecretKey0123456789abcdefghijklmnopqrstuvwxyzABCD"
	st := newStore(map[string]string{"orgs/hanzo/runtime/llm/k0": secret})
	cache := NewSecretCache(st, 5*time.Minute)
	ring := NewKeyRing(cache, []string{"orgs/hanzo/runtime/llm/k0"}, 0, 5*time.Minute)
	ctx := context.Background()
	if _, _, err := ring.AcquirePrepared(ctx, "bearer"); err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := ring.AcquirePrepared(ctx, "bearer"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifierMLDSA65_HanzoAI(b *testing.B) {
	key := benchMLDSA65Key(b)
	set, err := jwt.BuildJWKS(key)
	if err != nil {
		b.Fatal(err)
	}
	v := NewVerifier("https://hanzo.id", audience, "", 5*time.Minute)
	v.fetch = func(context.Context) ([]byte, error) { return set, nil }
	auth := "Bearer " + benchSignWorkloadJWT(b, key, "https://hanzo.ai", "hanzo", "hanzo-cloud")
	ctx := context.Background()

	// Warmup JWKS fetch
	if _, _, err := v.VerifyIdentity(ctx, auth); err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, err := v.VerifyIdentity(ctx, auth); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAuditWrite_File(b *testing.B) {
	key := benchMLDSA65Key(b)
	rawJWT := benchSignWorkloadJWT(b, key, "https://hanzo.ai", "hanzo", "hanzo-cloud")
	secret := "nvapi-BenchmarkSecretKey0123456789abcdefghijklmnopqrstuvwxyzABCD"
	auditPath := filepath.Join(b.TempDir(), "audit.jsonl")
	al, err := OpenAuditLog(auditPath)
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = al.Close() }()
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	rec := AuditRecord{
		CallerSub:      "spiffe://hanzo.ai/ns/hanzo/sa/hanzo-cloud",
		ServiceAccount: "hanzo-cloud",
		Actor:          "sa:hanzo-cloud",
		Org:            "hanzo",
		Principal:      "workloads/a1b2c3d4e5f6",
		JTI:            "jti-hanzo-cloud",
		RouteID:        "llm",
		TargetHost:     "mock.upstream.local",
		Method:         http.MethodPost,
		Path:           "/v1/chat/completions",
		Status:         http.StatusOK,
		LatencyMS:      5,
		Decision:       "allow",
		RunID:          "run-bench-1",
	}

	sc := NewSecretScrubber(buildSecretForms(secret, "Bearer "+secret))
	jn := newJWTNeedle(rawJWT)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		al.WriteWithScrubber(logger, rec, sc, jn)
	}
}

func BenchmarkRouteSSE64_App(b *testing.B) {
	const ssePayloadChunk = `data: {"id":"chatcmpl-bench","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"tok "}}]}` + "\n\n"
	var fullSSE bytes.Buffer
	for range 64 {
		fullSSE.WriteString(ssePayloadChunk)
	}
	fullSSE.WriteString("data: [DONE]\n\n")
	sseBytes := fullSSE.Bytes()

	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(sseBytes)
	}))
	defer up.Close()

	key := benchMLDSA65Key(b)
	set, err := jwt.BuildJWKS(key)
	if err != nil {
		b.Fatal(err)
	}
	secret := "nvapi-BenchmarkSecretKey0123456789abcdefghijklmnopqrstuvwxyzABCD"
	st := newStore(map[string]string{"orgs/hanzo/runtime/llm/k0": secret})
	auditPath := filepath.Join(b.TempDir(), "audit.jsonl")

	cfg := Config{
		Listen:    ":0",
		Issuer:    "https://hanzo.id",
		JWKS:      "https://hanzo.id/v1/iam/.well-known/jwks",
		Audience:  audience,
		KMS:       "zap://kms:9999",
		KMSOrg:    "hanzo",
		KMSPath:   "hanzo/egress",
		Recipient: aRecipient(),
		RPM:       10_000_000,
		Deadline:  10 * time.Second,
		AuditLog:  auditPath,
	}
	s, err := New(cfg, st, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	s.verify.fetch = func(context.Context) ([]byte, error) { return set, nil }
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
				SecretTTL:           5 * time.Minute,
				Matchers: []ClaimMatcher{
					{Orgs: []string{"hanzo"}, ServiceAccounts: []string{"hanzo-cloud"}},
				},
			},
		},
	}); err != nil {
		b.Fatal(err)
	}

	tok := benchSignWorkloadJWT(b, key, "https://hanzo.ai", "hanzo", "hanzo-cloud")
	reqBody := []byte(`{"model":"zen-4","stream":true}`)

	// Warmup
	req0 := httptest.NewRequest(http.MethodPost, "/v1/route/llm/v1/chat/completions", bytes.NewReader(reqBody))
	req0.Header.Set("Authorization", "Bearer "+tok)
	resp0, err := s.App().Test(req0, zip.TestConfig{Timeout: 5 * time.Second})
	if err != nil || resp0.StatusCode != http.StatusOK {
		b.Fatalf("warmup failed: resp=%v err=%v", resp0, err)
	}
	_, _ = io.Copy(io.Discard, resp0.Body)
	_ = resp0.Body.Close()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest(http.MethodPost, "/v1/route/llm/v1/chat/completions", bytes.NewReader(reqBody))
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := s.App().Test(req, zip.TestConfig{Timeout: 5 * time.Second})
		if err != nil {
			b.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			b.Fatalf("status=%d", resp.StatusCode)
		}
	}
}
