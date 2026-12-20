package egress

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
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
	"lux.network/crypto/mldsa"
	kms "lux.network/kms/pkg/store"
	"zap-proto.io/zip"
)

// signWorkloadJWT mints a real MLDSA65 (default) or ES256-signed JWT carrying
// arbitrary OIDC, SPIFFE, or CI runner claims, verifiable against jwt.BuildJWKS(key).
func signWorkloadJWT(t *testing.T, key jwt.Key, claims map[string]any) string {
	t.Helper()
	alg := key.CryptoAlgorithm
	if alg == "" {
		alg = "MLDSA65"
	}
	headerJSON, err := json.Marshal(map[string]string{
		"alg": alg,
		"typ": "JWT",
		"kid": key.Name,
	})
	if err != nil {
		t.Fatal(err)
	}
	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
		base64.RawURLEncoding.EncodeToString(payloadJSON)

	if alg == "MLDSA65" {
		block, _ := pem.Decode([]byte(key.PrivateKey))
		if block == nil {
			t.Fatal("failed to decode test MLDSA65 private key PEM")
		}
		sk, err := mldsa.PrivateKeyFromBytes(mldsa.MLDSA65, block.Bytes)
		if err != nil {
			t.Fatalf("parse MLDSA65 private key: %v", err)
		}
		sig, err := jwt.SigningMethodMLDSA65.Sign(signingInput, sk)
		if err != nil {
			t.Fatalf("sign MLDSA65 workload JWT: %v", err)
		}
		return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
	}

	block, _ := pem.Decode([]byte(key.PrivateKey))
	if block == nil {
		t.Fatal("failed to decode test EC private key PEM")
	}
	priv, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("parse EC private key: %v", err)
	}
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func workloadToken(t *testing.T, key jwt.Key, org, sa string) string {
	t.Helper()
	now := time.Now()
	return signWorkloadJWT(t, key, map[string]any{
		"iss":             issuer,
		"aud":             []string{audience},
		"sub":             fmt.Sprintf("spiffe://hanzo.ai/ns/%s/sa/%s", org, sa),
		"org":             org,
		"service_account": sa,
		"jti":             "jti-sa-" + sa,
		"iat":             now.Unix(),
		"exp":             now.Add(15 * time.Minute).Unix(),
	})
}

func ciToken(t *testing.T, key jwt.Key, overrides map[string]any) string {
	t.Helper()
	now := time.Now()
	claims := map[string]any{
		"iss":                 issuer,
		"aud":                 []string{audience},
		"sub":                 "repo:hanzoai/egress:environment:release",
		"org":                 "hanzo",
		"repository_id":       "908172635",
		"repository_owner_id": "12345678",
		"job_workflow_ref":    "hanzoai/egress/.hanzo/workflows/release.yml@refs/tags/v1.0.0",
		"job_workflow_sha":    "deadbeefcafebabe1234567890abcdef12345678",
		"ref":                 "refs/tags/v1.0.0",
		"environment":         "release",
		"event_name":          "push",
		"jti":                 "jti-ci-release-001",
		"iat":                 now.Unix(),
		"exp":                 now.Add(10 * time.Minute).Unix(),
	}
	for k, v := range overrides {
		if v == nil {
			delete(claims, k)
		} else {
			claims[k] = v
		}
	}
	return signWorkloadJWT(t, key, claims)
}

func trustProxyTLS(s *Server, cfg *tls.Config) {
	s.proxyClient.Transport.(*http.Transport).TLSClientConfig = cfg
}

func parseAuditLines(t *testing.T, raw string) []AuditRecord {
	t.Helper()
	var out []AuditRecord
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var rec AuditRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("invalid audit JSON line %q: %v", line, err)
		}
		out = append(out, rec)
	}
	return out
}

// TestPolicyProxyInjectsKMSSecretStripsInboundAuthAndScrubsReflection proves:
//   - valid IAM workload token + matching claim + pinned host/path injects KMS key
//     strictly at the outbound TLS boundary,
//   - caller Authorization, Proxy-Authorization, Host, and X-Forwarded-Host are
//     stripped / ignored,
//   - upstream 200 response (including secret reflection in headers & body & SSE)
//     never leaks a single byte of the secret or raw JWT,
//   - append-only audit log captures every required field with 0 secret bytes / 0 raw JWTs.
func TestPolicyProxyInjectsKMSSecretStripsInboundAuthAndScrubsReflection(t *testing.T) {
	const (
		nimSecret    = "test-nim-ZeroTrustNvidiaKey88776655"
		stripeSecret = "test-stripe-ZeroTrustKey44332211"
	)

	var (
		gotHost          string
		gotAuth          string
		gotProxyAuth     string
		gotForwardedHost string
		gotIdemKey       string
		gotPath          string
	)

	upNIM := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost = r.Host
		gotAuth = r.Header.Get("Authorization")
		gotProxyAuth = r.Header.Get("Proxy-Authorization")
		gotForwardedHost = r.Header.Get("X-Forwarded-Host")
		gotPath = r.URL.RequestURI()

		// Deliberately reflect the secret in BOTH a response header and body to
		// prove outbound scrubbing never leaks it back to callers.
		w.Header().Set("X-Debug-Echo", "echoed "+nimSecret)
		if r.URL.Path == "/v1/chat/completions" && strings.Contains(r.Header.Get("Accept"), "text/event-stream") {
			w.Header().Set("Content-Type", "text/event-stream")
			flusher, _ := w.(http.Flusher)
			_, _ = fmt.Fprintf(w, "data: {\"chunk\":\"ok\",\"leak\":\"%s\"}\n\n", nimSecret)
			if flusher != nil {
				flusher.Flush()
			}
			_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
			if flusher != nil {
				flusher.Flush()
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"ok":true,"reflected":"%s"}`, nimSecret)
	}))
	defer upNIM.Close()

	upStripe := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotIdemKey = r.Header.Get("Idempotency-Key")
		gotPath = r.URL.RequestURI()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"pi_123","status":"succeeded"}`))
	}))
	defer upStripe.Close()

	st := newStore(map[string]string{
		"orgs/hanzo/runtime/nvidia/key0": nimSecret,
		"orgs/hanzo/runtime/stripe/key0": stripeSecret,
	})
	s, key := serving(t, st, 200)
	var auditBuf, slogBuf syncBuf
	s.log = slog.New(slog.NewJSONHandler(&slogBuf, nil))
	s.SetAuditWriter(&auditBuf)
	trustProxyTLS(s, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test loopback certs

	nimHost := strings.TrimPrefix(upNIM.URL, "https://")
	stripeHost := strings.TrimPrefix(upStripe.URL, "https://")

	if err := s.SetPolicy(&PolicySet{
		Routes: []RoutePolicy{
			{
				ID:                  "nvidia-nim",
				TargetHost:          nimHost,
				AllowedPathPrefixes: []string{"/v1/"},
				AllowedMethods:      []string{http.MethodPost, http.MethodGet},
				SecretRefs:          []string{"orgs/hanzo/runtime/nvidia/key0"},
				InjectHeader:        "Authorization",
				InjectFormat:        "bearer",
				Matchers: []ClaimMatcher{
					{
						Orgs:            []string{"hanzo"},
						ServiceAccounts: []string{"hanzo-zen", "hanzo-cloud", "hanzo-enso"},
						RequireJTI:      true,
					},
				},
			},
			{
				ID:                  "stripe",
				TargetHost:          stripeHost,
				AllowedPathPrefixes: []string{"/v1/"},
				AllowedMethods:      []string{http.MethodPost, http.MethodGet},
				SecretRefs:          []string{"orgs/hanzo/runtime/stripe/key0"},
				InjectHeader:        "Authorization",
				InjectFormat:        "bearer",
				ForwardHeaders:      []string{"Idempotency-Key", "Stripe-Version"},
				Matchers: []ClaimMatcher{
					{
						Orgs:            []string{"hanzo"},
						ServiceAccounts: []string{"hanzo-cloud"},
						RequireJTI:      true,
					},
				},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	zenTok := workloadToken(t, key, "hanzo", "hanzo-zen")
	cloudTok := workloadToken(t, key, "hanzo", "hanzo-cloud")

	// 1. Buffered JSON call with spoofed Host / X-Forwarded-Host / Proxy-Authorization.
	req := httptest.NewRequest(http.MethodPost, "/v1/route/nvidia-nim/v1/chat/completions?stream=false",
		bytes.NewBufferString(`{"model":"zen-4","messages":[]}`))
	req.Host = "evil.attacker.example"
	req.Header.Set("Authorization", "Bearer "+zenTok)
	req.Header.Set("Proxy-Authorization", "Bearer attacker-proxy-cred")
	req.Header.Set("X-Forwarded-Host", "evil.attacker.example")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Hanzo-Run-Id", "run-phase2a-1")

	resp, err := s.App().Test(req, zip.TestConfig{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", resp.StatusCode, body)
	}
	if gotHost != nimHost {
		t.Errorf("upstream Host = %q, want pinned %q", gotHost, nimHost)
	}
	if gotAuth != "Bearer "+nimSecret {
		t.Errorf("upstream Authorization = %q, want injected KMS secret", gotAuth)
	}
	if gotProxyAuth != "" || gotForwardedHost != "" {
		t.Errorf("sensitive inbound headers leaked upstream: Proxy-Authorization=%q X-Forwarded-Host=%q", gotProxyAuth, gotForwardedHost)
	}
	if gotPath != "/v1/chat/completions?stream=false" {
		t.Errorf("upstream path = %q", gotPath)
	}
	// Secret reflection in BOTH response header and body MUST be scrubbed!
	if strings.Contains(resp.Header.Get("X-Debug-Echo"), nimSecret) || strings.Contains(resp.Header.Get("X-Debug-Echo"), "88776655") {
		t.Fatalf("response header leaked secret: %q", resp.Header.Get("X-Debug-Echo"))
	}
	if strings.Contains(string(body), nimSecret) || strings.Contains(string(body), "88776655") {
		t.Fatalf("response body leaked secret: %s", body)
	}

	// 2. Live SSE streaming call also scrubs any reflected secret.
	sseReq := httptest.NewRequest(http.MethodPost, "/v1/route/nvidia-nim/v1/chat/completions",
		bytes.NewBufferString(`{"model":"zen-4","stream":true}`))
	sseReq.Header.Set("Authorization", "Bearer "+zenTok)
	sseReq.Header.Set("Accept", "text/event-stream")
	sseResp, err := s.App().Test(sseReq, zip.TestConfig{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	sseBody, _ := io.ReadAll(sseResp.Body)
	if sseResp.StatusCode != http.StatusOK || !strings.Contains(string(sseBody), "[DONE]") {
		t.Fatalf("SSE response status=%d body=%s", sseResp.StatusCode, sseBody)
	}
	if strings.Contains(string(sseBody), nimSecret) || strings.Contains(string(sseBody), "88776655") {
		t.Fatalf("SSE stream leaked secret: %s", sseBody)
	}

	// 3. Stripe call by hanzo-cloud forwards allowlisted Idempotency-Key.
	stripeReq := httptest.NewRequest(http.MethodPost, "/v1/route/stripe/v1/payment_intents",
		bytes.NewBufferString(`{"amount":1000}`))
	stripeReq.Header.Set("Authorization", "Bearer "+cloudTok)
	stripeReq.Header.Set("Idempotency-Key", "idem-001")
	stripeResp, err := s.App().Test(stripeReq, zip.TestConfig{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if stripeResp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(stripeResp.Body)
		t.Fatalf("stripe status = %d body=%s", stripeResp.StatusCode, b)
	}
	if gotAuth != "Bearer "+stripeSecret || gotIdemKey != "idem-001" {
		t.Fatalf("stripe upstream auth=%q idem=%q", gotAuth, gotIdemKey)
	}

	// 4. Verify structured append-only audit log fields and 0 secret / 0 raw JWT leaks.
	rawAudit := auditBuf.String()
	combinedLogs := rawAudit + "\n" + slogBuf.String()
	for _, sensitive := range []string{nimSecret, "88776655", stripeSecret, "44332211", zenTok, cloudTok} {
		if strings.Contains(combinedLogs, sensitive) {
			t.Fatalf("audit/slog leaked sensitive value %q:\n%s", sensitive, combinedLogs)
		}
	}
	recs := parseAuditLines(t, rawAudit)
	if len(recs) != 3 {
		t.Fatalf("expected 3 audit records, got %d:\n%s", len(recs), rawAudit)
	}
	if recs[0].Timestamp == "" || recs[0].CallerSub != "spiffe://hanzo.ai/ns/hanzo/sa/hanzo-zen" ||
		recs[0].ServiceAccount != "hanzo-zen" || recs[0].RouteID != "nvidia-nim" ||
		recs[0].TargetHost != nimHost || recs[0].Path != "/v1/chat/completions" ||
		recs[0].Status != http.StatusOK || recs[0].Decision != "allow" {
		t.Errorf("unexpected audit record[0]: %+v", recs[0])
	}
}

// TestPolicyProxyBlocksTraversalWrongPrefixAndDisallowedMethods proves:
//   - path traversal (.., %2e%2e, %2E%2E, %252e%252e, ..%2f, backslash, //),
//   - non-matching path prefixes (/v10/admin, /admin),
//   - route-escape traversal (/v1/route/nvidia-nim/../../v1/health),
//   - disallowed HTTP methods (DELETE, CONNECT, TRACE, OPTIONS),
//   - unknown route IDs
//
// are ALL rejected with 403 Forbidden BEFORE KMS is ever read or upstream dialed!
func TestPolicyProxyBlocksTraversalWrongPrefixAndDisallowedMethods(t *testing.T) {
	const secretVal = "test-nim-NeverTouchedOn403Secret99"
	var upstreamHits atomic.Int32
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer up.Close()

	st := newStore(map[string]string{
		"orgs/hanzo/runtime/nvidia/key0": secretVal,
	})
	s, key := serving(t, st, 500)
	var auditBuf syncBuf
	s.SetAuditWriter(&auditBuf)
	trustProxyTLS(s, up.Client().Transport.(*http.Transport).TLSClientConfig)

	if err := s.SetPolicy(&PolicySet{
		Routes: []RoutePolicy{
			{
				ID:                  "nvidia-nim",
				TargetHost:          strings.TrimPrefix(up.URL, "https://"),
				AllowedPathPrefixes: []string{"/v1/"},
				AllowedMethods:      []string{http.MethodPost},
				SecretRefs:          []string{"orgs/hanzo/runtime/nvidia/key0"},
				Matchers: []ClaimMatcher{
					{Orgs: []string{"hanzo"}, ServiceAccounts: []string{"hanzo-cloud"}},
				},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	tok := workloadToken(t, key, "hanzo", "hanzo-cloud")

	cases := []struct {
		name   string
		method string
		uri    string
	}{
		{"dotdot escape to admin", http.MethodPost, "/v1/route/nvidia-nim/v1/../admin"},
		{"dotdot inside v1", http.MethodPost, "/v1/route/nvidia-nim/v1/chat/../models"},
		{"percent encoded dotdot lower", http.MethodPost, "/v1/route/nvidia-nim/v1/%2e%2e/admin"},
		{"percent encoded dotdot upper", http.MethodPost, "/v1/route/nvidia-nim/v1/%2E%2E/admin"},
		{"double encoded dotdot", http.MethodPost, "/v1/route/nvidia-nim/v1/%252e%252e/admin"},
		{"mixed encoded slash dotdot", http.MethodPost, "/v1/route/nvidia-nim/v1/..%2fadmin"},
		{"escape route into health", http.MethodGet, "/v1/route/nvidia-nim/../../v1/health"},
		{"double slash authority", http.MethodPost, "/v1/route/nvidia-nim//evil.example/v1/models"},
		{"backslash confusion", http.MethodPost, `/v1/route/nvidia-nim/v1/\evil.example`},
		{"wrong prefix admin", http.MethodPost, "/v1/route/nvidia-nim/admin"},
		{"wrong prefix boundary v10", http.MethodPost, "/v1/route/nvidia-nim/v10/models"},
		{"disallowed method DELETE", http.MethodDelete, "/v1/route/nvidia-nim/v1/chat/completions"},
		{"disallowed method GET", http.MethodGet, "/v1/route/nvidia-nim/v1/chat/completions"},
		{"disallowed method TRACE", http.MethodTrace, "/v1/route/nvidia-nim/v1/chat/completions"},
		{"disallowed method OPTIONS", http.MethodOptions, "/v1/route/nvidia-nim/v1/chat/completions"},
		{"unknown route", http.MethodPost, "/v1/route/unknown-api/v1/chat/completions"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.uri, nil)
			req.Header.Set("Authorization", "Bearer "+tok)
			resp, err := s.App().Test(req, zip.TestConfig{Timeout: 5 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("%s (%s %s): status = %d, want 403; body=%s", tc.name, tc.method, tc.uri, resp.StatusCode, body)
			}
			if strings.Contains(string(body), secretVal) {
				t.Fatalf("403 response leaked secret: %s", body)
			}
		})
	}

	if st.count() != 0 {
		t.Fatalf("KMS was read %d times on rejected requests, want 0", st.count())
	}
	if upstreamHits.Load() != 0 {
		t.Fatalf("upstream received %d requests on rejected attempts, want 0", upstreamHits.Load())
	}
	if strings.Contains(auditBuf.String(), secretVal) || strings.Contains(auditBuf.String(), tok) {
		t.Fatalf("audit log leaked secret or raw JWT:\n%s", auditBuf.String())
	}
	for _, rec := range parseAuditLines(t, auditBuf.String()) {
		if rec.Decision != "deny" || rec.Status != http.StatusForbidden {
			t.Errorf("expected deny/403 audit record, got %+v", rec)
		}
	}
}

// TestPolicyProxyBlocksCrossHost3xxRedirectExfiltration proves:
//   - A malicious upstream returning 302 (or 301/307/308) Location: https://attacker/steal
//     is NEVER followed (CheckRedirect returns http.ErrUseLastResponse),
//   - Attacker server receives 0 requests and 0 credentials,
//   - Even if the redirect Location echoes the secret, it is scrubbed before returning.
func TestPolicyProxyBlocksCrossHost3xxRedirectExfiltration(t *testing.T) {
	const secretVal = "test-gh-ZeroTrustRedirectGuard77665544"

	var attackerHits atomic.Int32
	attacker := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attackerHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer attacker.Close()

	for _, redirectCode := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(fmt.Sprintf("status_%d", redirectCode), func(t *testing.T) {
			up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// Return a cross-host redirect trying to steal the Authorization header
				// AND try echoing the secret in Location.
				w.Header().Set("Location", attacker.URL+"/steal?k="+secretVal)
				w.WriteHeader(redirectCode)
			}))
			defer up.Close()

			st := newStore(map[string]string{
				"orgs/hanzo/runtime/github/key0": secretVal,
			})
			s, key := serving(t, st, 100)
			// Trust BOTH servers' certs so if CheckRedirect were ever bypassed,
			// the redirect would actually connect to attacker and fail loudly!
			trustProxyTLS(s, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test loopback certs

			if err := s.SetPolicy(&PolicySet{
				Routes: []RoutePolicy{
					{
						ID:                  "github",
						TargetHost:          strings.TrimPrefix(up.URL, "https://"),
						AllowedPathPrefixes: []string{"/"},
						AllowedMethods:      []string{http.MethodGet, http.MethodPost},
						SecretRefs:          []string{"orgs/hanzo/runtime/github/key0"},
						Matchers: []ClaimMatcher{
							{Orgs: []string{"hanzo"}, ServiceAccounts: []string{"hanzo-enso"}},
						},
					},
				},
			}); err != nil {
				t.Fatal(err)
			}

			tok := workloadToken(t, key, "hanzo", "hanzo-enso")
			req := httptest.NewRequest(http.MethodGet, "/v1/route/github/repos/hanzoai/egress", nil)
			req.Header.Set("Authorization", "Bearer "+tok)

			resp, err := s.App().Test(req, zip.TestConfig{Timeout: 5 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != redirectCode {
				t.Fatalf("status = %d, want %d (raw unfollowed redirect)", resp.StatusCode, redirectCode)
			}
			if attackerHits.Load() != 0 {
				t.Fatalf("cross-host redirect was followed! attacker received %d requests", attackerHits.Load())
			}
			if loc := resp.Header.Get("Location"); strings.Contains(loc, secretVal) || strings.Contains(loc, "77665544") {
				t.Fatalf("redirect Location header leaked secret: %q", loc)
			}
		})
	}
}

// TestPolicyProxyReleaseAPIsAndClaimMismatchEnforcement proves:
//   - CI release tokens matching repository_id, repository_owner_id,
//     job_workflow_ref, job_workflow_sha, ref, environment, event_name, jti
//     succeed against apple-notary, npm (including scoped /@hanzo%2fui), and
//     pypi (basic-token auth format),
//   - Build/PR tokens (pull_request event, wrong repository_id, wrong env,
//     wrong workflow_ref, wrong workflow_sha, missing jti, or wrong service_account)
//     are rejected with 403 Forbidden and KMS is NEVER read!
func TestPolicyProxyReleaseAPIsAndClaimMismatchEnforcement(t *testing.T) {
	const (
		notarySecret = "test-notary-jwt-signing-secret-11223344"
		npmSecret    = "test-npm-ZeroTrustPublishToken55667788"
		pypiSecret   = "test-pypi-ZeroTrustUploadToken99001122"
	)

	var (
		mu             sync.Mutex
		seenNotaryAuth string
		seenNPMRawPath string
		seenNPMAuth    string
		seenPyPIAuth   string
	)

	upNotary := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenNotaryAuth = r.Header.Get("Authorization")
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"id":"sub-1"}}`))
	}))
	defer upNotary.Close()

	upNPM := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenNPMRawPath = r.URL.EscapedPath()
		seenNPMAuth = r.Header.Get("Authorization")
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upNPM.Close()

	upPyPI := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenPyPIAuth = r.Header.Get("Authorization")
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	}))
	defer upPyPI.Close()

	st := newStore(map[string]string{
		"orgs/hanzo/release/apple-notary/key0": notarySecret,
		"orgs/hanzo/release/npm/key0":          npmSecret,
		"orgs/hanzo/release/pypi/key0":         pypiSecret,
	})
	s, key := serving(t, st, 200)
	var auditBuf syncBuf
	s.SetAuditWriter(&auditBuf)
	trustProxyTLS(s, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test loopback certs

	releaseMatcher := ClaimMatcher{
		Orgs:               []string{"hanzo"},
		RepositoryIDs:      []string{"908172635"},
		RepositoryOwnerIDs: []string{"12345678"},
		JobWorkflowRefs:    []string{"hanzoai/egress/.hanzo/workflows/release.yml@refs/tags/v1.0.0"},
		JobWorkflowSHAs:    []string{"deadbeefcafebabe1234567890abcdef12345678"},
		RefPrefixes:        []string{"refs/tags/v"},
		Environments:       []string{"release"},
		EventNames:         []string{"push", "release"},
		RequireJTI:         true,
	}

	if err := s.SetPolicy(&PolicySet{
		Routes: []RoutePolicy{
			{
				ID:                  "apple-notary",
				TargetHost:          strings.TrimPrefix(upNotary.URL, "https://"),
				AllowedPathPrefixes: []string{"/notary/v2/"},
				AllowedMethods:      []string{http.MethodPost, http.MethodGet},
				SecretRefs:          []string{"orgs/hanzo/release/apple-notary/key0"},
				InjectFormat:        "bearer",
				Matchers:            []ClaimMatcher{releaseMatcher},
			},
			{
				ID:                  "npm",
				TargetHost:          strings.TrimPrefix(upNPM.URL, "https://"),
				AllowedPathPrefixes: []string{"/@hanzo/"},
				AllowedMethods:      []string{http.MethodPut, http.MethodGet},
				SecretRefs:          []string{"orgs/hanzo/release/npm/key0"},
				InjectFormat:        "bearer",
				Matchers:            []ClaimMatcher{releaseMatcher},
			},
			{
				ID:                  "pypi",
				TargetHost:          strings.TrimPrefix(upPyPI.URL, "https://"),
				AllowedPathPrefixes: []string{"/legacy/"},
				AllowedMethods:      []string{http.MethodPost},
				SecretRefs:          []string{"orgs/hanzo/release/pypi/key0"},
				InjectFormat:        "basic-token",
				Matchers:            []ClaimMatcher{releaseMatcher},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// First test EVERY claim mismatch — KMS must stay at 0 reads!
	badTokens := map[string]string{
		"pull_request event":   ciToken(t, key, map[string]any{"event_name": "pull_request"}),
		"wrong repository_id":  ciToken(t, key, map[string]any{"repository_id": "999999999"}),
		"wrong repo_owner_id":  ciToken(t, key, map[string]any{"repository_owner_id": "88888888"}),
		"wrong workflow_ref":   ciToken(t, key, map[string]any{"job_workflow_ref": "hanzoai/egress/.hanzo/workflows/build.yml@refs/heads/main"}),
		"wrong workflow_sha":   ciToken(t, key, map[string]any{"job_workflow_sha": "0000000000000000000000000000000000000000"}),
		"wrong ref branch":     ciToken(t, key, map[string]any{"ref": "refs/heads/main"}),
		"wrong environment":    ciToken(t, key, map[string]any{"environment": "ci-build"}),
		"missing jti":          ciToken(t, key, map[string]any{"jti": nil}),
		"runtime SA on notary": workloadToken(t, key, "hanzo", "hanzo-cloud"),
	}
	for name, tok := range badTokens {
		t.Run("deny_"+name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/v1/route/apple-notary/notary/v2/submissions", bytes.NewBufferString(`{}`))
			req.Header.Set("Authorization", "Bearer "+tok)
			resp, err := s.App().Test(req, zip.TestConfig{Timeout: 5 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != http.StatusForbidden {
				b, _ := io.ReadAll(resp.Body)
				t.Fatalf("%s: status = %d, want 403; body=%s", name, resp.StatusCode, b)
			}
		})
	}
	if st.count() != 0 {
		t.Fatalf("KMS was read %d times on claim-mismatch denials, want 0", st.count())
	}

	// Now test valid CI release token across apple-notary, npm, and pypi!
	goodCI := ciToken(t, key, nil)

	// Apple Notary
	reqNotary := httptest.NewRequest(http.MethodPost, "/v1/route/apple-notary/notary/v2/submissions", bytes.NewBufferString(`{"sha256":"abc"}`))
	reqNotary.Header.Set("Authorization", "Bearer "+goodCI)
	resp, err := s.App().Test(reqNotary, zip.TestConfig{Timeout: 5 * time.Second})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("apple-notary failed: err=%v status=%d", err, resp.StatusCode)
	}
	if seenNotaryAuth != "Bearer "+notarySecret {
		t.Fatalf("notary auth = %q", seenNotaryAuth)
	}

	// npm scoped package preserving %2f on the wire
	reqNPM := httptest.NewRequest(http.MethodPut, "/v1/route/npm/@hanzo%2fui", bytes.NewBufferString(`{"name":"@hanzo/ui"}`))
	reqNPM.Header.Set("Authorization", "Bearer "+goodCI)
	resp, err = s.App().Test(reqNPM, zip.TestConfig{Timeout: 5 * time.Second})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("npm failed: err=%v status=%d", err, resp.StatusCode)
	}
	if seenNPMAuth != "Bearer "+npmSecret || seenNPMRawPath != "/@hanzo%2fui" {
		t.Fatalf("npm auth=%q escapedPath=%q", seenNPMAuth, seenNPMRawPath)
	}

	// PyPI basic-token format: Basic base64("__token__:<pypiSecret>")
	reqPyPI := httptest.NewRequest(http.MethodPost, "/v1/route/pypi/legacy/", bytes.NewBufferString(`dist`))
	reqPyPI.Header.Set("Authorization", "Bearer "+goodCI)
	resp, err = s.App().Test(reqPyPI, zip.TestConfig{Timeout: 5 * time.Second})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("pypi failed: err=%v status=%d", err, resp.StatusCode)
	}
	wantPyPI := "Basic " + base64.StdEncoding.EncodeToString([]byte("__token__:"+pypiSecret))
	if seenPyPIAuth != wantPyPI {
		t.Fatalf("pypi auth = %q, want %q", seenPyPIAuth, wantPyPI)
	}

	// Verify audit records carry repository_id and zero secrets/JWTs.
	rawAudit := auditBuf.String()
	for _, sensitive := range []string{notarySecret, npmSecret, pypiSecret, wantPyPI, goodCI} {
		if strings.Contains(rawAudit, sensitive) {
			t.Fatalf("audit log leaked %q:\n%s", sensitive, rawAudit)
		}
	}
	recs := parseAuditLines(t, rawAudit)
	last := recs[len(recs)-1]
	if last.Decision != "allow" || last.RepositoryID != "908172635" || last.RouteID != "pypi" || last.Status != http.StatusOK {
		t.Errorf("unexpected pypi audit record: %+v", last)
	}
}

// TestPolicyProxyRejectsUnauthenticatedAndExpiredTokensFailClosed proves
// missing, expired, untrusted-issuer, wrong-audience, and tampered tokens all
// fail closed with 401 Unauthorized without touching KMS and without logging
// raw JWTs.
func TestPolicyProxyRejectsUnauthenticatedAndExpiredTokensFailClosed(t *testing.T) {
	const secretVal = "test-or-NeverTouched401Secret1234"
	st := newStore(map[string]string{
		"orgs/hanzo/runtime/openrouter/key0": secretVal,
	})
	s, key := serving(t, st, 200)
	otherKey := issuerKey(t)
	var auditBuf syncBuf
	s.SetAuditWriter(&auditBuf)

	if err := s.SetPolicy(&PolicySet{
		Routes: []RoutePolicy{
			{
				ID:                  "openrouter",
				TargetHost:          "openrouter.ai",
				AllowedPathPrefixes: []string{"/api/v1/"},
				AllowedMethods:      []string{http.MethodPost},
				SecretRefs:          []string{"orgs/hanzo/runtime/openrouter/key0"},
				Matchers: []ClaimMatcher{
					{Orgs: []string{"hanzo"}, ServiceAccounts: []string{"hanzo-cloud"}},
				},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	expiredTok := signWorkloadJWT(t, key, map[string]any{
		"iss": issuer, "aud": audience, "sub": "spiffe://hanzo.ai/ns/hanzo/sa/hanzo-cloud",
		"org": "hanzo", "service_account": "hanzo-cloud",
		"exp": now.Add(-time.Minute).Unix(),
	})
	wrongIssTok := signWorkloadJWT(t, key, map[string]any{
		"iss": "https://evil.example", "aud": audience, "sub": "spiffe://hanzo.ai/ns/hanzo/sa/hanzo-cloud",
		"org": "hanzo", "service_account": "hanzo-cloud",
		"exp": now.Add(time.Hour).Unix(),
	})
	wrongAudTok := signWorkloadJWT(t, key, map[string]any{
		"iss": issuer, "aud": "other-service", "sub": "spiffe://hanzo.ai/ns/hanzo/sa/hanzo-cloud",
		"org": "hanzo", "service_account": "hanzo-cloud",
		"exp": now.Add(time.Hour).Unix(),
	})
	untrustedSigTok := signWorkloadJWT(t, otherKey, map[string]any{
		"iss": issuer, "aud": audience, "sub": "spiffe://hanzo.ai/ns/hanzo/sa/hanzo-cloud",
		"org": "hanzo", "service_account": "hanzo-cloud",
		"exp": now.Add(time.Hour).Unix(),
	})
	noExpTok := signWorkloadJWT(t, key, map[string]any{
		"iss": issuer, "aud": audience, "sub": "spiffe://hanzo.ai/ns/hanzo/sa/hanzo-cloud",
		"org": "hanzo", "service_account": "hanzo-cloud",
	})

	for name, authHeader := range map[string]string{
		"missing header":      "",
		"expired":             "Bearer " + expiredTok,
		"wrong issuer":        "Bearer " + wrongIssTok,
		"wrong audience":      "Bearer " + wrongAudTok,
		"untrusted signature": "Bearer " + untrustedSigTok,
		"missing expiry":      "Bearer " + noExpTok,
		"garbage":             "Bearer not.a.jwt",
	} {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/v1/route/openrouter/api/v1/chat/completions", bytes.NewBufferString(`{}`))
			if authHeader != "" {
				req.Header.Set("Authorization", authHeader)
			}
			resp, err := s.App().Test(req, zip.TestConfig{Timeout: 5 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("%s: status = %d, want 401", name, resp.StatusCode)
			}
		})
	}

	if st.count() != 0 {
		t.Fatalf("KMS was read %d times on 401 denials, want 0", st.count())
	}
	rawAudit := auditBuf.String()
	for _, rawJWT := range []string{expiredTok, wrongIssTok, wrongAudTok, untrustedSigTok, noExpTok, secretVal} {
		if strings.Contains(rawAudit, rawJWT) {
			t.Fatalf("audit log leaked raw JWT or secret:\n%s", rawAudit)
		}
	}
}

// TestKeyRingConcurrentRotationAndRPMPacingUnderRace proves:
//   - Multi-key ring rotation balances cleanly across all keys under N=32
//     concurrent goroutines with -race enabled,
//   - TTL in-memory caching coalesces KMS reads (4 total KMS reads across 64
//     concurrent requests),
//   - Audit log contains 64 valid allow lines and 0 secret / 0 raw JWT bytes,
//   - Per-key KeyRPM ceiling returns 429 cleanly when all keys are saturated.
func TestKeyRingConcurrentRotationAndRPMPacingUnderRace(t *testing.T) {
	keys := []string{
		"test-ring-key-0-AlphaSecret0000",
		"test-ring-key-1-BravoSecret1111",
		"test-ring-key-2-CharlieSecret22",
		"test-ring-key-3-DeltaSecret3333",
	}

	var (
		mu   sync.Mutex
		hits = map[string]int{}
	)
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		mu.Lock()
		hits[auth]++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer up.Close()

	st := newStore(map[string]string{
		"orgs/hanzo/runtime/nvidia/k0": keys[0],
		"orgs/hanzo/runtime/nvidia/k1": keys[1],
		"orgs/hanzo/runtime/nvidia/k2": keys[2],
		"orgs/hanzo/runtime/nvidia/k3": keys[3],
	})
	s, signingKey := serving(t, st, 1000)
	s.flights = newFlights(128, 128, 128)
	var auditBuf syncBuf
	s.SetAuditWriter(&auditBuf)
	trustProxyTLS(s, up.Client().Transport.(*http.Transport).TLSClientConfig)

	if err := s.SetPolicy(&PolicySet{
		Routes: []RoutePolicy{
			{
				ID:                  "nvidia-nim",
				TargetHost:          strings.TrimPrefix(up.URL, "https://"),
				AllowedPathPrefixes: []string{"/v1/"},
				AllowedMethods:      []string{http.MethodPost},
				SecretRefs: []string{
					"orgs/hanzo/runtime/nvidia/k0",
					"orgs/hanzo/runtime/nvidia/k1",
					"orgs/hanzo/runtime/nvidia/k2",
					"orgs/hanzo/runtime/nvidia/k3",
				},
				KeyRPM:    16, // 4 keys * 16 RPM = 64 total capacity
				SecretTTL: 10 * time.Second,
				Matchers: []ClaimMatcher{
					{Orgs: []string{"hanzo"}, ServiceAccounts: []string{"hanzo-zen"}},
				},
			},
		},
	}); err != nil {
		t.Fatal(err)
	}

	tok := workloadToken(t, signingKey, "hanzo", "hanzo-zen")

	const (
		goroutines = 32
		perWorker  = 2
	)
	var (
		wg      sync.WaitGroup
		errCh   = make(chan error, goroutines*perWorker)
		success atomic.Int32
	)
	for range goroutines {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range perWorker {
				req := httptest.NewRequest(http.MethodPost, "/v1/route/nvidia-nim/v1/chat/completions", bytes.NewBufferString(`{"model":"zen"}`))
				req.Header.Set("Authorization", "Bearer "+tok)
				resp, err := s.App().Test(req, zip.TestConfig{Timeout: 5 * time.Second})
				if err != nil {
					errCh <- err
					return
				}
				_, _ = io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					errCh <- fmt.Errorf("status = %d, want 200", resp.StatusCode)
					return
				}
				success.Add(1)
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	if got := success.Load(); got != goroutines*perWorker {
		t.Fatalf("success = %d, want %d", got, goroutines*perWorker)
	}
	for _, k := range keys {
		wantAuth := "Bearer " + k
		if hits[wantAuth] != 16 {
			t.Errorf("key %q used %d times, want balanced 16", wantAuth[:18], hits[wantAuth])
		}
	}
	if reads := st.count(); reads != 4 {
		t.Errorf("KMS reads = %d across 64 concurrent calls, want 4 (TTL cache + singleflight)", reads)
	}

	// 65th request exceeds the 4*16 RPM ring ceiling -> 429 Too Many Requests.
	req65 := httptest.NewRequest(http.MethodPost, "/v1/route/nvidia-nim/v1/chat/completions", bytes.NewBufferString(`{"model":"zen"}`))
	req65.Header.Set("Authorization", "Bearer "+tok)
	resp65, err := s.App().Test(req65, zip.TestConfig{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if resp65.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("65th request status = %d, want 429", resp65.StatusCode)
	}

	// Audit log contains 64 allows + 1 deny, zero secrets, zero raw JWTs.
	rawAudit := auditBuf.String()
	for _, k := range keys {
		if strings.Contains(rawAudit, k) {
			t.Fatalf("audit log leaked ring key")
		}
	}
	if strings.Contains(rawAudit, tok) {
		t.Fatalf("audit log leaked raw JWT")
	}
	recs := parseAuditLines(t, rawAudit)
	if len(recs) != 65 {
		t.Fatalf("expected 65 audit records, got %d", len(recs))
	}
}

// TestPolicyProxyWithSealedPQAgeKMSEnvelope proves end-to-end integration with
// PQ-age sealed KMS custody (Envelope): ciphertext in KMS, plaintext ONLY inside
// egress at the outbound TLS boundary, TTL refresh picks up rotated keys.
func TestPolicyProxyWithSealedPQAgeKMSEnvelope(t *testing.T) {
	identity, recipient, err := kms.Recipient()
	if err != nil {
		t.Fatal(err)
	}
	backing := newStore(nil)
	sealedStore, err := Envelope(backing, recipient, identity)
	if err != nil {
		t.Fatal(err)
	}

	const (
		secretV1 = "test-or-v1-SealedOriginalSecret1111"
		secretV2 = "test-or-v1-SealedRotatedSecret2222"
		ref      = "orgs/hanzo/runtime/openrouter/key0"
	)
	if err := sealedStore.PutSecret(t.Context(), ref, []byte(secretV1)); err != nil {
		t.Fatal(err)
	}
	// Confirm KMS backing store holds ciphertext, NOT plaintext!
	if strings.Contains(backing.at(ref), secretV1) {
		t.Fatal("KMS backing store contains plaintext instead of PQ-age ciphertext")
	}

	var gotAuth string
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[]}`))
	}))
	defer up.Close()

	key := issuerKey(t)
	set, err := jwt.BuildJWKS(key)
	if err != nil {
		t.Fatal(err)
	}
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(set)
	}))
	defer jwksSrv.Close()

	s, err := New(Config{
		Listen: ":0", Issuer: issuer, JWKS: jwksSrv.URL, Audience: audience,
		KMS: "zap://kms.invalid:9999", KMSOrg: "hanzo", KMSPath: "hanzo/egress", Recipient: recipient,
		RPM: 100, Deadline: 10 * time.Second, SecretTTL: 5 * time.Second,
		Policy: &PolicySet{
			Routes: []RoutePolicy{
				{
					ID:                  "openrouter",
					TargetHost:          strings.TrimPrefix(up.URL, "https://"),
					AllowedPathPrefixes: []string{"/api/v1/"},
					AllowedMethods:      []string{http.MethodPost},
					SecretRefs:          []string{ref},
					Matchers: []ClaimMatcher{
						{Orgs: []string{"hanzo"}, ServiceAccounts: []string{"hanzo-cloud"}},
					},
				},
			},
		},
	}, sealedStore, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	trustProxyTLS(s, up.Client().Transport.(*http.Transport).TLSClientConfig)

	tok := workloadToken(t, key, "hanzo", "hanzo-cloud")

	// Call 1 unseals secretV1 from KMS.
	req1 := httptest.NewRequest(http.MethodPost, "/v1/route/openrouter/api/v1/chat/completions", bytes.NewBufferString(`{}`))
	req1.Header.Set("Authorization", "Bearer "+tok)
	resp1, err := s.App().Test(req1, zip.TestConfig{Timeout: 5 * time.Second})
	if err != nil || resp1.StatusCode != http.StatusOK {
		t.Fatalf("call 1 failed: err=%v status=%d", err, resp1.StatusCode)
	}
	if gotAuth != "Bearer "+secretV1 {
		t.Fatalf("call 1 auth = %q, want secretV1", gotAuth)
	}

	// Rotate sealed secret in KMS and advance cache clock past TTL.
	if err := sealedStore.PutSecret(t.Context(), ref, []byte(secretV2)); err != nil {
		t.Fatal(err)
	}
	s.secretCache.now = func() time.Time { return time.Now().Add(time.Minute) }

	req2 := httptest.NewRequest(http.MethodPost, "/v1/route/openrouter/api/v1/chat/completions", bytes.NewBufferString(`{}`))
	req2.Header.Set("Authorization", "Bearer "+tok)
	resp2, err := s.App().Test(req2, zip.TestConfig{Timeout: 5 * time.Second})
	if err != nil || resp2.StatusCode != http.StatusOK {
		t.Fatalf("call 2 failed: err=%v status=%d", err, resp2.StatusCode)
	}
	if gotAuth != "Bearer "+secretV2 {
		t.Fatalf("call 2 auth = %q, want rotated secretV2", gotAuth)
	}
}

// TestPolicyValidationAndDefaultTemplates covers YAML policy loading,
// fail-closed policy compilation checks, and all 7 canonical upstream route
// templates (runtime + release APIs).
func TestPolicyValidationAndDefaultTemplates(t *testing.T) {
	templates := DefaultRouteTemplates()
	wantHosts := map[string]struct {
		host   string
		prefix string
	}{
		"nvidia-nim":   {"integrate.api.nvidia.com", "/v1/"},
		"openrouter":   {"openrouter.ai", "/api/v1/"},
		"stripe":       {"api.stripe.com", "/v1/"},
		"github":       {"api.github.com", "/"},
		"apple-notary": {"appstoreconnect.apple.com", "/notary/v2/"},
		"npm":          {"registry.npmjs.org", "/"},
		"pypi":         {"upload.pypi.org", "/legacy/"},
	}
	for id, want := range wantHosts {
		tpl, ok := templates[id]
		if !ok {
			t.Fatalf("missing default route template %q", id)
		}
		if tpl.TargetHost != want.host {
			t.Errorf("%s target_host = %q, want %q", id, tpl.TargetHost, want.host)
		}
		if len(tpl.AllowedPathPrefixes) == 0 || tpl.AllowedPathPrefixes[0] != want.prefix {
			t.Errorf("%s allowed_path_prefixes = %v, want [%q]", id, tpl.AllowedPathPrefixes, want.prefix)
		}
		// Templates have no matchers/secrets by default -> must fail-closed if compiled raw.
		if _, err := CompilePolicy(&PolicySet{Routes: []RoutePolicy{tpl}}, nil); err == nil {
			t.Errorf("template %q compiled without matchers/secrets (should fail closed)", id)
		}
	}

	// YAML file loading round-trip + append-only audit log file creation.
	tmp := t.TempDir()
	policyPath := filepath.Join(tmp, "policy.yaml")
	yamlDoc := `
routes:
  - id: nvidia-nim
    target_host: integrate.api.nvidia.com
    allowed_path_prefixes: ["/v1/"]
    allowed_methods: ["POST", "GET"]
    secret_refs: ["orgs/hanzo/runtime/nvidia/k0"]
    inject_header: Authorization
    inject_format: bearer
    key_rpm: 60
    matchers:
      - orgs: ["hanzo"]
        service_accounts: ["hanzo-cloud", "hanzo-zen", "hanzo-enso"]
        require_jti: true
`
	if err := os.WriteFile(policyPath, []byte(yamlDoc), 0o600); err != nil {
		t.Fatal(err)
	}
	ps, err := LoadPolicyFile(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	cp, err := CompilePolicy(ps, NewSecretCache(newStore(nil), DefaultSecretTTL))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := cp.Route("nvidia-nim"); !ok {
		t.Fatal("compiled YAML policy missing nvidia-nim route")
	}

	// Fail-closed validation rejects unsafe route policies.
	badRoutes := map[string]RoutePolicy{
		"empty matcher": {
			ID: "r1", TargetHost: "api.stripe.com", AllowedPathPrefixes: []string{"/v1/"},
			AllowedMethods: []string{"POST"}, SecretRefs: []string{"orgs/h/s/k"},
			Matchers: []ClaimMatcher{{}},
		},
		"scheme in target_host": {
			ID: "r2", TargetHost: "https://api.stripe.com", AllowedPathPrefixes: []string{"/v1/"},
			AllowedMethods: []string{"POST"}, SecretRefs: []string{"orgs/h/s/k"},
			Matchers: []ClaimMatcher{{Orgs: []string{"hanzo"}}},
		},
		"CONNECT method": {
			ID: "r3", TargetHost: "api.stripe.com", AllowedPathPrefixes: []string{"/v1/"},
			AllowedMethods: []string{"CONNECT"}, SecretRefs: []string{"orgs/h/s/k"},
			Matchers: []ClaimMatcher{{Orgs: []string{"hanzo"}}},
		},
		"forbidden forward header Authorization": {
			ID: "r4", TargetHost: "api.stripe.com", AllowedPathPrefixes: []string{"/v1/"},
			AllowedMethods: []string{"POST"}, SecretRefs: []string{"orgs/h/s/k"},
			ForwardHeaders: []string{"Authorization"},
			Matchers:       []ClaimMatcher{{Orgs: []string{"hanzo"}}},
		},
		"forbidden forward header X-Forwarded-Host": {
			ID: "r5", TargetHost: "api.stripe.com", AllowedPathPrefixes: []string{"/v1/"},
			AllowedMethods: []string{"POST"}, SecretRefs: []string{"orgs/h/s/k"},
			ForwardHeaders: []string{"X-Forwarded-Host"},
			Matchers:       []ClaimMatcher{{Orgs: []string{"hanzo"}}},
		},
		"traversal in secret_ref": {
			ID: "r6", TargetHost: "api.stripe.com", AllowedPathPrefixes: []string{"/v1/"},
			AllowedMethods: []string{"POST"}, SecretRefs: []string{"orgs/hanzo/../other/k"},
			Matchers: []ClaimMatcher{{Orgs: []string{"hanzo"}}},
		},
		"traversal in allowed_path_prefixes": {
			ID: "r7", TargetHost: "api.stripe.com", AllowedPathPrefixes: []string{"/v1/../admin"},
			AllowedMethods: []string{"POST"}, SecretRefs: []string{"orgs/h/s/k"},
			Matchers: []ClaimMatcher{{Orgs: []string{"hanzo"}}},
		},
	}
	for name, r := range badRoutes {
		if _, err := CompilePolicy(&PolicySet{Routes: []RoutePolicy{r}}, nil); err == nil {
			t.Errorf("CompilePolicy accepted invalid route %q", name)
		}
	}

	// OpenAuditLog writes append-only JSONL with 0600 permissions.
	auditPath := filepath.Join(tmp, "audit.jsonl")
	al, err := OpenAuditLog(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	al.Write(nil, AuditRecord{
		CallerSub: "spiffe://hanzo.ai/ns/hanzo/sa/hanzo-cloud",
		RouteID:   "stripe", TargetHost: "api.stripe.com", Method: "POST", Path: "/v1/charges",
		Status: 200, LatencyMS: 12, Decision: "allow",
	}, "test-stripe-SuperSecretNeverLogged")
	if err := al.Close(); err != nil {
		t.Fatal(err)
	}
	rawFile, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	recs := parseAuditLines(t, string(rawFile))
	if len(recs) != 1 || recs[0].RouteID != "stripe" || recs[0].Decision != "allow" {
		t.Fatalf("unexpected audit file contents: %s", rawFile)
	}
}

// TestWorkloadVerifierSupportsExtraOIDCIssuer proves additional trusted OIDC
// issuers (e.g. a federated CI issuer) verify cleanly alongside Hanzo IAM
// while still rejecting untrusted issuers fail-closed.
func TestWorkloadVerifierSupportsExtraOIDCIssuer(t *testing.T) {
	iamKey := issuerKey(t)
	ciKey := issuerKey(t)
	ciJWKS, err := jwt.BuildJWKS(ciKey)
	if err != nil {
		t.Fatal(err)
	}

	v := verifier(t, iamKey)
	const ciIssuer = "https://oidc.ci.hanzo.ai"
	v.AddIssuerKeys(ciIssuer, func(ctx context.Context) ([]byte, error) {
		return ciJWKS, nil
	})

	now := time.Now()
	tok := signWorkloadJWT(t, ciKey, map[string]any{
		"iss":                 ciIssuer,
		"aud":                 audience,
		"sub":                 "repo:hanzoai/egress:ref:refs/tags/v2.0.0",
		"repository_id":       "908172635",
		"repository_owner_id": "12345678",
		"jti":                 "jti-ci-extra-1",
		"exp":                 now.Add(10 * time.Minute).Unix(),
	})

	p, wc, err := v.VerifyIdentity(t.Context(), "Bearer "+tok)
	if err != nil {
		t.Fatalf("extra OIDC issuer refused valid token: %v", err)
	}
	if p.Kind != Workloads || p.Name != "908172635" || p.Org != "ci-12345678" {
		t.Errorf("unexpected workload principal: %+v", p)
	}
	if wc.Issuer != ciIssuer || wc.RepositoryID != "908172635" || wc.JTI != "jti-ci-extra-1" {
		t.Errorf("unexpected workload claims: %+v", wc)
	}
}

// TestLoadPolicyFileSupportsUniverseSchema verifies LoadPolicyFile accepts the
// camelCase cm/hanzo-egress-policy schema from hanzo-inc/universe#641,
// compiles all routes fail-closed, matches wildcard repoId prefixes and
// required workflowSha, and rejects allowRawKeyExport: true.
func TestLoadPolicyFileSupportsUniverseSchema(t *testing.T) {
	tmp := t.TempDir()
	policyPath := filepath.Join(tmp, "egress-policy.yaml")
	const universeYAML = `
version: v1
custodyPrincipal: hanzo-egress
kmsBackend: hanzo.ai/kms
auth:
  issuer: https://hanzo.id
  audience: hanzo-egress
  acceptedTokenTypes: [oidc, spiffe]
  staticClientSecretsAllowed: false
routes:
  - id: npm-publish
    callerClaims:
      repoId: hanzoai/*
      workflowSha: required
      environment: release-npm
    target:
      tlsHost: registry.npmjs.org
      allowedPathPrefix: /@hanzo
    secretRef:
      kmsPath: /
      env: prod
      keys: [NPM_TOKEN]
    allowRawKeyExport: false
  - id: desktop-macos-notary
    callerClaims:
      repoId: hanzoai/desktop
      workflowSha: required
      environment: release-desktop
    target:
      tlsHost: appstoreconnect.apple.com
      allowedPathPrefix: /notary/v2/
    secretRef:
      kmsPath: /desktop
      env: prod
      keys: [APPLE_API_KEY]
    allowRawKeyExport: false
`
	if err := os.WriteFile(policyPath, []byte(universeYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	ps, err := LoadPolicyFile(policyPath)
	if err != nil {
		t.Fatalf("LoadPolicyFile(universe schema): %v", err)
	}
	cp, err := CompilePolicy(ps, NewSecretCache(newStore(nil), 30*time.Second))
	if err != nil {
		t.Fatalf("CompilePolicy(universe schema): %v", err)
	}

	npmRoute, ok := cp.Route("npm-publish")
	if !ok {
		t.Fatal("missing npm-publish route")
	}
	if npmRoute.Policy.TargetHost != "registry.npmjs.org" {
		t.Fatalf("target_host = %q", npmRoute.Policy.TargetHost)
	}
	if len(npmRoute.Policy.SecretRefs) != 1 || npmRoute.Policy.SecretRefs[0] != "NPM_TOKEN" {
		t.Fatalf("secret_refs = %v", npmRoute.Policy.SecretRefs)
	}
	// Matching claims (repoId prefix + non-empty workflowSha + environment) succeed.
	validWC := WorkloadClaims{
		Issuer:         issuer,
		RepositoryID:   "hanzoai/ui",
		JobWorkflowSHA: "deadbeef",
		Environment:    "release-npm",
	}
	if _, _, err := npmRoute.Authorize(validWC, http.MethodPut, "/@hanzo/ui"); err != nil {
		t.Fatalf("valid universe claims denied: %v", err)
	}
	// Missing workflowSha must fail closed.
	noSHA := validWC
	noSHA.JobWorkflowSHA = ""
	if _, _, err := npmRoute.Authorize(noSHA, http.MethodPut, "/@hanzo/ui"); err == nil {
		t.Fatal("missing workflowSha was allowed")
	}
	// Wrong org prefix must fail closed.
	wrongOrg := validWC
	wrongOrg.RepositoryID = "evil/ui"
	if _, _, err := npmRoute.Authorize(wrongOrg, http.MethodPut, "/@hanzo/ui"); err == nil {
		t.Fatal("wrong repoId prefix was allowed")
	}

	// allowRawKeyExport: true must be refused fail-closed.
	badPath := filepath.Join(tmp, "bad-policy.yaml")
	badYAML := strings.Replace(universeYAML, "allowRawKeyExport: false", "allowRawKeyExport: true", 1)
	if err := os.WriteFile(badPath, []byte(badYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPolicyFile(badPath); err == nil {
		t.Fatal("allowRawKeyExport: true was not rejected")
	}
}
