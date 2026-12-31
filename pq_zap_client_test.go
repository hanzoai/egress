package egress

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hanzoai/jwt"
	"github.com/valyala/fasthttp"
	"hanzo.ai/kms/sdk/go/kmsclient"
	kms "lux.network/kms/pkg/store"
)

func startMockCloudPurePQZAP(t *testing.T, pki testMLDSAPKI, jwks []byte, secretVal string) (addr string, hits *atomic.Int32) {
	t.Helper()
	hits = &atomic.Int32{}
	srvTLS, err := loadPQTLSServerConfig(pki.certFile, pki.keyFile, pki.caFile)
	if err != nil {
		t.Fatal(err)
	}
	if len(srvTLS.NextProtos) != 0 {
		t.Fatalf("loadPQTLSServerConfig NextProtos = %v, want nil", srvTLS.NextProtos)
	}
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr = rawLn.Addr().String()

	zsrv := &pqZAPServer{
		addr:   addr,
		tlsCfg: srvTLS,
		handler: func(ctx *fasthttp.RequestCtx) {
			hits.Add(1)
			path := string(ctx.Path())
			switch {
			case string(ctx.Method()) == http.MethodGet && path == "/v1/iam/.well-known/jwks":
				ctx.SetStatusCode(http.StatusOK)
				ctx.SetContentType("application/json")
				ctx.SetBody(jwks)
			case string(ctx.Method()) == http.MethodPost && path == "/v1/iam/oauth/token":
				if !strings.Contains(string(ctx.PostBody()), "grant_type=client_credentials") {
					ctx.SetStatusCode(http.StatusBadRequest)
					return
				}
				ctx.SetStatusCode(http.StatusOK)
				ctx.SetContentType("application/json")
				ctx.SetBodyString(`{"access_token":"pq-zap-tok-1","expires_in":3600}`)
			case string(ctx.Method()) == http.MethodGet && strings.HasPrefix(path, "/v1/kms/secrets/"):
				if string(ctx.Request.Header.Peek("Authorization")) != "Bearer pq-zap-tok-1" {
					ctx.SetStatusCode(http.StatusUnauthorized)
					return
				}
				ctx.SetStatusCode(http.StatusOK)
				ctx.SetContentType("application/json")
				b, _ := json.Marshal(map[string]any{"secret": map[string]any{"value": secretVal}})
				ctx.SetBody(b)
			case string(ctx.Method()) == http.MethodGet && path == "/v1/echo-host":
				ctx.SetStatusCode(http.StatusOK)
				ctx.SetContentType("text/plain")
				ctx.SetBody(ctx.Host())
			case string(ctx.Method()) == http.MethodPost && path == "/v1/stream":
				ctx.SetStatusCode(http.StatusOK)
				ctx.Response.Header.SetContentType("text/event-stream")
				ctx.Response.Header.Set("X-Stream-Host", string(ctx.Host()))
				ctx.SetBodyStreamWriter(func(w *bufio.Writer) {
					for i := 0; i < 4; i++ {
						_, _ = fmt.Fprintf(w, "data: tok-%d\n\n", i)
						_ = w.Flush()
					}
					_, _ = w.WriteString("data: [DONE]\n\n")
					_ = w.Flush()
				})
			default:
				ctx.SetStatusCode(http.StatusNotFound)
			}
		},
	}
	go func() { _ = zsrv.serve(rawLn) }()
	t.Cleanup(func() { _ = zsrv.Close() })
	return addr, hits
}

func TestPurePQZAPClient_JWKS_KMS_IAM(t *testing.T) {
	pki := makeTestMLDSAPKI(t)
	key := issuerKey(t)
	jwks, err := jwt.BuildJWKS(key)
	if err != nil {
		t.Fatal(err)
	}
	addr, hits := startMockCloudPurePQZAP(t, pki, jwks, "sealed-secret-value")

	// 1. Server.New wires Verifier JWKS fetch over Pure Native Binary PQ ZAP (0x82/0x83/0x84).
	cfg := Config{
		Listen:    ":0",
		Issuer:    issuer,
		JWKS:      "zap+pq://" + addr + "/v1/iam/.well-known/jwks",
		Audience:  audience,
		KMS:       "zap+pq://" + addr,
		KMSOrg:    "hanzo",
		KMSEnv:    "prod",
		KMSPath:   "hanzo/egress",
		Recipient: aRecipient(),
		IAM:       "zap+native+pq://" + addr,
		ClientID:  "hanzo-egress",
		TLSCert:   pki.certFile,
		TLSKey:    pki.keyFile,
		TLSCA:     pki.caFile,
		RPM:       60,
		Deadline:  5 * time.Second,
	}
	srv, err := New(cfg, newStore(nil), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("New with zap+pq JWKS: %v", err)
	}
	defer func() { _ = srv.Close() }()

	tok := token(t, key, nil)
	p, err := srv.verify.Verify(context.Background(), "Bearer "+tok)
	if err != nil {
		t.Fatalf("Verify over zap+pq JWKS: %v", err)
	}
	if p.Org == "" {
		t.Fatalf("empty org from verified principal: %+v", p)
	}

	// 2. kmsclient exchanges IAM token (via zap+native+pq://) + fetches KMS secret
	// (via zap+pq://) over Pure Native Binary PQ ZAP.
	zapHosts := map[string]bool{}
	kmsEP, err := rewriteZAPPQToHTTP(cfg.KMS, zapHosts)
	if err != nil {
		t.Fatal(err)
	}
	iamEP, err := rewriteZAPPQToHTTP(cfg.IAM, zapHosts)
	if err != nil {
		t.Fatal(err)
	}
	rt, err := newPurePQZAPTransport(pki.certFile, pki.keyFile, pki.caFile, zapHosts)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.CloseIdleConnections()
	if len(rt.baseTLS.NextProtos) != 0 {
		t.Fatalf("client baseTLS.NextProtos = %v, want nil", rt.baseTLS.NextProtos)
	}

	kc, err := kmsclient.New(kmsclient.Config{
		Endpoint:     kmsEP,
		IAMEndpoint:  iamEP,
		ClientID:     "hanzo-egress",
		ClientSecret: "test-secret",
		Org:          "hanzo",
		Env:          "prod",
		HTTPClient:   &http.Client{Timeout: 5 * time.Second, Transport: rt},
	})
	if err != nil {
		t.Fatalf("kmsclient.New: %v", err)
	}
	val, err := kc.Get(context.Background(), "cloud/openrouter", "default")
	if err != nil {
		t.Fatalf("kmsclient.Get over zap+pq: %v", err)
	}
	if val != "sealed-secret-value" {
		t.Fatalf("got %q, want %q", val, "sealed-secret-value")
	}
	// Second read exercises pooled Pure-PQ mTLS connection reuse.
	val2, err := kc.Get(context.Background(), "cloud/openrouter", "default")
	if err != nil || val2 != "sealed-secret-value" {
		t.Fatalf("pooled kmsclient.Get = %q, %v", val2, err)
	}

	// 3. Explicit req.Host is preserved in OpRequest Host header and NextProtos is nil.
	hc := &http.Client{Timeout: 5 * time.Second, Transport: rt}
	hostReq, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "zap+native+pq://"+addr+"/v1/echo-host", nil)
	if err != nil {
		t.Fatal(err)
	}
	hostReq.Host = "kms.hanzo.internal"
	hostResp, err := hc.Do(hostReq)
	if err != nil {
		t.Fatalf("zap+native+pq Host round-trip: %v", err)
	}
	hostBody, _ := io.ReadAll(hostResp.Body)
	_ = hostResp.Body.Close()
	if hostResp.StatusCode != http.StatusOK || string(hostBody) != "kms.hanzo.internal" {
		t.Fatalf("echo-host = %d %q, want 200 %q", hostResp.StatusCode, string(hostBody), "kms.hanzo.internal")
	}
	if hostResp.TLS == nil || hostResp.TLS.CurveID != tls.MLKEM1024 || hostResp.TLS.NegotiatedProtocol != "" {
		t.Fatalf("unexpected TLS state: %+v (want MLKEM1024, NegotiatedProtocol empty)", hostResp.TLS)
	}

	// 4. Streaming OpResponse(edgeFlagStreaming) + StreamFrame(0x84) + pooled reuse after EOF.
	streamReq, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "zap+pq://"+addr+"/v1/stream", strings.NewReader(`{"stream":true}`))
	if err != nil {
		t.Fatal(err)
	}
	streamReq.Host = "stream.hanzo.internal"
	streamReq.Header.Set("Accept", "text/event-stream")
	streamResp, err := hc.Do(streamReq)
	if err != nil {
		t.Fatalf("zap+pq stream round-trip: %v", err)
	}
	streamBody, err := io.ReadAll(streamResp.Body)
	_ = streamResp.Body.Close()
	if err != nil {
		t.Fatalf("read stream body: %v", err)
	}
	if streamResp.StatusCode != http.StatusOK {
		t.Fatalf("stream status = %d, want 200", streamResp.StatusCode)
	}
	if got := streamResp.Header.Get("X-Stream-Host"); got != "stream.hanzo.internal" {
		t.Fatalf("X-Stream-Host = %q, want %q", got, "stream.hanzo.internal")
	}
	for i := 0; i < 4; i++ {
		want := fmt.Sprintf("data: tok-%d", i)
		if !strings.Contains(string(streamBody), want) {
			t.Fatalf("stream body missing %q: %q", want, string(streamBody))
		}
	}
	if !strings.Contains(string(streamBody), "data: [DONE]") {
		t.Fatalf("stream body missing [DONE]: %q", string(streamBody))
	}

	// Follow-up unary request reuses the pooled connection cleanly after StreamFlagEnd.
	afterReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "zap+pq://"+addr+"/v1/echo-host", nil)
	afterReq.Host = "reused.hanzo.internal"
	afterResp, err := hc.Do(afterReq)
	if err != nil {
		t.Fatalf("post-stream pooled request: %v", err)
	}
	afterBody, _ := io.ReadAll(afterResp.Body)
	_ = afterResp.Body.Close()
	if afterResp.StatusCode != http.StatusOK || string(afterBody) != "reused.hanzo.internal" {
		t.Fatalf("post-stream echo-host = %d %q", afterResp.StatusCode, string(afterBody))
	}

	if hits.Load() < 7 {
		t.Fatalf("expected >=7 ZAP hits (JWKS + IAM token + 2x KMS + echo + stream + post-stream), got %d", hits.Load())
	}
}

func TestPlainZAPSchemeDefaultsToPureNativeBinaryPQZAP(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{"zap://cloud.zt:9653", true},
		{"ZAP://cloud.zt:9653/v1/iam/.well-known/jwks", true},
		{"zap+pq://cloud.zt:9653", true},
		{"zap+native+pq://cloud.zt:9653", true},
		{"zap+purepq://cloud.zt:9653", true},
		{"zap+mdns://_kms._tcp", false},
		{"https://cloud.hanzo.ai", false},
		{"http://127.0.0.1:9653", false},
	} {
		if got := isZAPPQURL(tc.raw); got != tc.want {
			t.Errorf("isZAPPQURL(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}

	pki := makeTestMLDSAPKI(t)
	key := issuerKey(t)
	jwks, err := jwt.BuildJWKS(key)
	if err != nil {
		t.Fatal(err)
	}

	id, recipient, err := kms.Recipient()
	if err != nil {
		t.Fatalf("kms.Recipient: %v", err)
	}
	sealedRec, err := kms.SealTo(recipient, "orgs/hanzo/cloud/openrouter", "default", sealEnv, []byte("sk-live-pq-zap"))
	if err != nil {
		t.Fatalf("kms.SealTo: %v", err)
	}
	sealedJSON, err := json.Marshal(sealedRec)
	if err != nil {
		t.Fatalf("marshal sealed record: %v", err)
	}

	addr, hits := startMockCloudPurePQZAP(t, pki, jwks, string(sealedJSON))

	credDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(credDir, "client-secret"), []byte("test-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(credDir, "identity"), []byte(id+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", credDir)

	// 1. Vault(cfg) with plain zap:// for EGRESS_KMS and EGRESS_IAM (+ ClientID)
	// traverses Pure Native Binary PQ ZAP (0x82/0x83, ML-KEM-1024 + ML-DSA-65, NextProtos: nil).
	cfg := Config{
		Listen:    ":0",
		Issuer:    issuer,
		JWKS:      "zap://" + addr + "/v1/iam/.well-known/jwks",
		Audience:  audience,
		KMS:       "zap://" + addr,
		KMSOrg:    "hanzo",
		KMSEnv:    "prod",
		KMSPath:   "hanzo/egress",
		Recipient: recipient,
		IAM:       "zap://" + addr,
		ClientID:  "hanzo-egress",
		TLSCert:   pki.certFile,
		TLSKey:    pki.keyFile,
		TLSCA:     pki.caFile,
		RPM:       60,
		Deadline:  5 * time.Second,
	}
	vaultStore, closeVault, err := Vault(cfg)
	if err != nil {
		t.Fatalf("Vault(zap:// KMS+IAM): %v", err)
	}
	defer closeVault()

	gotSecret, err := vaultStore.GetSecret(context.Background(), "orgs/hanzo/cloud/openrouter/default")
	if err != nil {
		t.Fatalf("vaultStore.GetSecret over zap://: %v", err)
	}
	if string(gotSecret) != "sk-live-pq-zap" {
		t.Fatalf("GetSecret = %q, want %q", string(gotSecret), "sk-live-pq-zap")
	}

	// 2. Server.New wires Verifier JWKS fetch over plain zap:// Pure Native Binary PQ ZAP.
	srv, err := New(cfg, vaultStore, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("New with zap:// JWKS: %v", err)
	}
	defer func() { _ = srv.Close() }()

	tok := token(t, key, nil)
	p, err := srv.verify.Verify(context.Background(), "Bearer "+tok)
	if err != nil || p.Org == "" {
		t.Fatalf("Verify over zap:// JWKS: principal=%+v err=%v", p, err)
	}

	// 3. Direct unary and streaming round-trips over zap:// and zap+purepq:// verify
	// ML-KEM-1024 + NextProtos nil + 0x82/0x83/0x84 framing.
	rt, err := newPurePQZAPTransport(pki.certFile, pki.keyFile, pki.caFile, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.CloseIdleConnections()
	hc := &http.Client{Timeout: 5 * time.Second, Transport: rt}

	for _, scheme := range []string{"zap", "zap+purepq"} {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, scheme+"://"+addr+"/v1/echo-host", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = scheme + ".hanzo.internal"
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatalf("%s:// echo-host: %v", scheme, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != scheme+".hanzo.internal" {
			t.Fatalf("%s:// echo-host = %d %q", scheme, resp.StatusCode, string(body))
		}
		if resp.Proto != "ZAP/1.0" || resp.TLS == nil || resp.TLS.CurveID != tls.MLKEM1024 || resp.TLS.NegotiatedProtocol != "" {
			t.Fatalf("%s:// unexpected proto/TLS state: proto=%q tls=%+v", scheme, resp.Proto, resp.TLS)
		}
	}

	streamReq, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "zap://"+addr+"/v1/stream", strings.NewReader(`{"stream":true}`))
	if err != nil {
		t.Fatal(err)
	}
	streamReq.Header.Set("Accept", "text/event-stream")
	streamResp, err := hc.Do(streamReq)
	if err != nil {
		t.Fatalf("zap:// stream: %v", err)
	}
	streamBody, err := io.ReadAll(streamResp.Body)
	_ = streamResp.Body.Close()
	if err != nil || streamResp.StatusCode != http.StatusOK || !strings.Contains(string(streamBody), "data: [DONE]") {
		t.Fatalf("zap:// stream = %d %q err=%v", streamResp.StatusCode, string(streamBody), err)
	}

	if hits.Load() < 6 {
		t.Fatalf("expected >=6 Pure-PQ ZAP hits (IAM + KMS + JWKS + 2x echo + stream), got %d", hits.Load())
	}

	// 4. Vault auth-mode separation: partial IAM flags refuse rather than falling back to mnemonic;
	// standalone zap:// with empty IAM and ClientID keeps the mnemonic path.
	partialNoClientID := cfg
	partialNoClientID.ClientID = ""
	if _, _, err := Vault(partialNoClientID); err == nil || !strings.Contains(err.Error(), "-iam and -client-id") {
		t.Fatalf("Vault with zap:// IAM and empty ClientID = %v, want -iam and -client-id error", err)
	}
	partialNoIAM := cfg
	partialNoIAM.IAM = ""
	if _, _, err := Vault(partialNoIAM); err == nil || !strings.Contains(err.Error(), "-iam and -client-id") {
		t.Fatalf("Vault with zap:// KMS + ClientID and empty IAM = %v, want -iam and -client-id error", err)
	}
	mnemonicOnly := cfg
	mnemonicOnly.IAM = ""
	mnemonicOnly.ClientID = ""
	if _, _, err := Vault(mnemonicOnly); err == nil || !strings.Contains(err.Error(), "mnemonic") {
		t.Fatalf("Vault with standalone zap:// (empty IAM & ClientID) = %v, want mnemonic credential error", err)
	}
}

func TestPurePQZAPClient_FailsClosedWithoutCertsAndRejectsP256(t *testing.T) {
	// 1. Missing certs must fail closed for zap://, zap+pq://, zap+native+pq://,
	// and zap+purepq:// JWKS in New() and KMS/IAM in Vault().
	for _, scheme := range []string{"zap", "zap+pq", "zap+native+pq", "zap+purepq"} {
		cfg := Config{
			Listen:    ":0",
			Issuer:    issuer,
			JWKS:      scheme + "://127.0.0.1:9653/v1/iam/.well-known/jwks",
			Audience:  audience,
			KMS:       scheme + "://127.0.0.1:9653",
			KMSOrg:    "hanzo",
			KMSPath:   "hanzo/egress",
			Recipient: aRecipient(),
			IAM:       scheme + "://127.0.0.1:9653",
			ClientID:  "hanzo-egress",
			RPM:       60,
			Deadline:  5 * time.Second,
		}
		if _, err := New(cfg, newStore(nil), slog.New(slog.DiscardHandler)); err == nil {
			t.Fatalf("New accepted %s:// JWKS without EGRESS_TLS_CERT/KEY/CA; must fail closed", scheme)
		}

		credDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(credDir, "client-secret"), []byte("s"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("CREDENTIALS_DIRECTORY", credDir)
		if _, _, err := Vault(cfg); err == nil {
			t.Fatalf("Vault accepted %s:// KMS without EGRESS_TLS_CERT/KEY/CA; must fail closed", scheme)
		}
	}

	// 2. Client config loader must reject classical ECDSA P-256 client certs and CA certs.
	p256Cert, p256Key := makeECDSAP256CertFiles(t)
	pki := makeTestMLDSAPKI(t)
	if _, err := loadPurePQClientTLSConfig(p256Cert, p256Key, pki.caFile); err == nil {
		t.Fatal("loadPurePQClientTLSConfig accepted P-256 client cert; must fail closed")
	}
	if _, err := loadPurePQClientTLSConfig(pki.certFile, pki.keyFile, p256Cert); err == nil {
		t.Fatal("loadPurePQClientTLSConfig accepted P-256 CA cert; must fail closed")
	}

	// 3. Client must reject classical ECDSA P-256 server cert for both zap:// and zap+pq://.
	pair, err := tls.LoadX509KeyPair(p256Cert, p256Key)
	if err != nil {
		t.Fatal(err)
	}
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tln := tls.NewListener(rawLn, &tls.Config{Certificates: []tls.Certificate{pair}})
	go func() {
		for {
			c, err := tln.Accept()
			if err != nil {
				return
			}
			_ = c.(*tls.Conn).Handshake()
			_ = c.Close()
		}
	}()
	t.Cleanup(func() { _ = tln.Close() })

	rt, err := newPurePQZAPTransport(pki.certFile, pki.keyFile, pki.caFile, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.CloseIdleConnections()

	for _, scheme := range []string{"zap", "zap+pq"} {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, scheme+"://"+rawLn.Addr().String()+"/v1/iam/.well-known/jwks", nil)
		if resp, err := (&http.Client{Timeout: 3 * time.Second, Transport: rt}).Do(req); err == nil {
			_ = resp.Body.Close()
			t.Fatalf("Pure-PQ ZAP client accepted classical P-256 server on %s://; must fail closed", scheme)
		}
	}
}

func TestPortlessZAPDefaultsTo9999AndPreservesExplicitPort(t *testing.T) {
	if defaultZAPPQPort != "9999" {
		t.Fatalf("defaultZAPPQPort = %q, want 9999", defaultZAPPQPort)
	}

	for _, tc := range []struct {
		raw      string
		wantAddr string
	}{
		{"zap://cloud.zt", "cloud.zt:9999"},
		{"zap://cloud.zt/v1/iam/.well-known/jwks", "cloud.zt:9999"},
		{"zap+pq://cloud.zt", "cloud.zt:9999"},
		{"zap+native+pq://cloud.zt", "cloud.zt:9999"},
		{"zap+purepq://cloud.zt", "cloud.zt:9999"},
		{"zap://[::1]", "[::1]:9999"},
		{"zap://cloud.zt:9653", "cloud.zt:9653"},
		{"zap://cloud.zt:9653/v1/iam/.well-known/jwks", "cloud.zt:9653"},
		{"zap+pq://cloud.zt:9653", "cloud.zt:9653"},
		{"zap://[::1]:9653", "[::1]:9653"},
	} {
		if !isZAPPQURL(tc.raw) {
			t.Errorf("isZAPPQURL(%q) = false, want true", tc.raw)
		}
		u, err := url.Parse(tc.raw)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", tc.raw, err)
		}
		got, err := resolveZAPPQAddr(u)
		if err != nil {
			t.Fatalf("resolveZAPPQAddr(%q): %v", tc.raw, err)
		}
		if got != tc.wantAddr {
			t.Errorf("resolveZAPPQAddr(%q) = %q, want %q", tc.raw, got, tc.wantAddr)
		}
	}

	// Port-less zap://cloud.zt rewrites to http://cloud.zt:9999 and registers
	// both cloud.zt and cloud.zt:9999 in zapHosts so Pure-PQ ZAP intercepts both.
	portlessHosts := map[string]bool{}
	gotPortless, err := rewriteZAPPQToHTTP("zap://cloud.zt", portlessHosts)
	if err != nil {
		t.Fatalf("rewriteZAPPQToHTTP(zap://cloud.zt): %v", err)
	}
	if gotPortless != "http://cloud.zt:9999" {
		t.Fatalf("rewriteZAPPQToHTTP(zap://cloud.zt) = %q, want http://cloud.zt:9999", gotPortless)
	}
	if !portlessHosts["cloud.zt"] || !portlessHosts["cloud.zt:9999"] {
		t.Fatalf("portless zapHosts = %v, want both cloud.zt and cloud.zt:9999", portlessHosts)
	}
	rt := &purePQZAPTransport{zapHosts: portlessHosts}
	for _, checkURL := range []string{"http://cloud.zt/v1/kms/secrets/a", "http://cloud.zt:9999/v1/kms/secrets/a"} {
		u, _ := url.Parse(checkURL)
		if !rt.shouldUseZAP(u) {
			t.Errorf("shouldUseZAP(%q) = false, want true", checkURL)
		}
	}

	// Explicit :9653 is preserved verbatim and does not register :9999 or port-less host.
	explicitHosts := map[string]bool{}
	gotExplicit, err := rewriteZAPPQToHTTP("zap://cloud.zt:9653", explicitHosts)
	if err != nil {
		t.Fatalf("rewriteZAPPQToHTTP(zap://cloud.zt:9653): %v", err)
	}
	if gotExplicit != "http://cloud.zt:9653" {
		t.Fatalf("rewriteZAPPQToHTTP(zap://cloud.zt:9653) = %q, want http://cloud.zt:9653", gotExplicit)
	}
	if !explicitHosts["cloud.zt:9653"] || explicitHosts["cloud.zt"] || explicitHosts["cloud.zt:9999"] {
		t.Fatalf("explicit zapHosts = %v, want only cloud.zt:9653", explicitHosts)
	}
}
