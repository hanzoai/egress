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
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hanzoai/jwt"
	"github.com/valyala/fasthttp"
	"hanzo.ai/kms/sdk/go/kmsclient"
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

func TestPurePQZAPClient_FailsClosedWithoutCertsAndRejectsP256(t *testing.T) {
	// 1. Missing certs must fail closed for zap+pq:// and zap+native+pq:// JWKS in New() and KMS/IAM in Vault().
	for _, scheme := range []string{"zap+pq", "zap+native+pq"} {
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

	// 3. Client must reject classical ECDSA P-256 server cert.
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

	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "zap+pq://"+rawLn.Addr().String()+"/v1/iam/.well-known/jwks", nil)
	if resp, err := (&http.Client{Timeout: 3 * time.Second, Transport: rt}).Do(req); err == nil {
		_ = resp.Body.Close()
		t.Fatal("Pure-PQ ZAP client accepted classical P-256 server; must fail closed")
	}
}
