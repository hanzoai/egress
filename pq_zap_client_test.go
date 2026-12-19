package egress

import (
	"context"
	"crypto/tls"
	"encoding/json"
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
	"zap-proto.io/go/transport"
	zaphttp "zap-proto.io/http"
)

func startMockCloudPurePQZAP(t *testing.T, pki testMLDSAPKI, jwks []byte, secretVal string) (addr string, hits *atomic.Int32) {
	t.Helper()
	hits = &atomic.Int32{}
	srvTLS, err := loadPQTLSServerConfig(pki.certFile, pki.keyFile, pki.caFile)
	if err != nil {
		t.Fatal(err)
	}
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := transport.WrapPurePQListener(rawLn, srvTLS)

	zsrv := &zaphttp.Server{
		Handler: func(ctx *fasthttp.RequestCtx) {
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
			default:
				ctx.SetStatusCode(http.StatusNotFound)
			}
		},
	}
	go func() { _ = zsrv.Serve(ln) }()
	t.Cleanup(func() { _ = zsrv.Close() })
	return rawLn.Addr().String(), hits
}

func TestPurePQZAPClient_JWKS_KMS_IAM(t *testing.T) {
	pki := makeTestMLDSAPKI(t)
	key := issuerKey(t)
	jwks, err := jwt.BuildJWKS(key)
	if err != nil {
		t.Fatal(err)
	}
	addr, hits := startMockCloudPurePQZAP(t, pki, jwks, "sealed-secret-value")

	// 1. Server.New wires Verifier JWKS fetch over Pure-PQ mTLS 1.3 ZAP.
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
		IAM:       "zap+pq://" + addr,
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

	// 2. kmsclient exchanges IAM token + fetches KMS secret over Pure-PQ mTLS 1.3 ZAP.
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
	if hits.Load() < 4 {
		t.Fatalf("expected >=4 ZAP hits (JWKS + IAM token + 2x KMS), got %d", hits.Load())
	}
}

func TestPurePQZAPClient_FailsClosedWithoutCertsAndRejectsP256(t *testing.T) {
	// 1. Missing certs must fail closed for zap+pq:// JWKS in New() and KMS/IAM in Vault().
	cfg := Config{
		Listen:    ":0",
		Issuer:    issuer,
		JWKS:      "zap+pq://127.0.0.1:9653/v1/iam/.well-known/jwks",
		Audience:  audience,
		KMS:       "zap+pq://127.0.0.1:9653",
		KMSOrg:    "hanzo",
		KMSPath:   "hanzo/egress",
		Recipient: aRecipient(),
		IAM:       "zap+pq://127.0.0.1:9653",
		ClientID:  "hanzo-egress",
		RPM:       60,
		Deadline:  5 * time.Second,
	}
	if _, err := New(cfg, newStore(nil), slog.New(slog.DiscardHandler)); err == nil {
		t.Fatal("New accepted zap+pq:// JWKS without EGRESS_TLS_CERT/KEY/CA; must fail closed")
	}

	credDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(credDir, "client-secret"), []byte("s"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", credDir)
	if _, _, err := Vault(cfg); err == nil {
		t.Fatal("Vault accepted zap+pq:// KMS without EGRESS_TLS_CERT/KEY/CA; must fail closed")
	}

	// 2. Client must reject classical ECDSA P-256 server cert.
	p256Cert, p256Key := makeECDSAP256CertFiles(t)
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

	pki := makeTestMLDSAPKI(t)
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
