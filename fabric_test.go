package egress

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hanzoai/jwt"
	sdkzt "github.com/hanzozt/sdk-golang/zt"
	"github.com/hanzozt/sdk-golang/zt/edge"
	"hanzo.ai/fabric"
	kms "lux.network/kms/pkg/store"
)

type fabricTestEdgeConn struct {
	edge.Conn
	nc net.Conn
}

func (c fabricTestEdgeConn) Read(p []byte) (int, error)         { return c.nc.Read(p) }
func (c fabricTestEdgeConn) Write(p []byte) (int, error)        { return c.nc.Write(p) }
func (c fabricTestEdgeConn) Close() error                       { return c.nc.Close() }
func (c fabricTestEdgeConn) LocalAddr() net.Addr                { return c.nc.LocalAddr() }
func (c fabricTestEdgeConn) RemoteAddr() net.Addr               { return c.nc.RemoteAddr() }
func (c fabricTestEdgeConn) SetDeadline(t time.Time) error      { return c.nc.SetDeadline(t) }
func (c fabricTestEdgeConn) SetReadDeadline(t time.Time) error  { return c.nc.SetReadDeadline(t) }
func (c fabricTestEdgeConn) SetWriteDeadline(t time.Time) error { return c.nc.SetWriteDeadline(t) }

type fabricTestContext struct {
	sdkzt.Context
	mu       sync.Mutex
	dialed   []string
	backends map[string]string
}

func (f *fabricTestContext) Authenticate() error { return nil }
func (f *fabricTestContext) Close()              {}
func (f *fabricTestContext) Dial(service string) (edge.Conn, error) {
	return f.DialWithOptions(service, nil)
}

func (f *fabricTestContext) DialWithOptions(service string, _ *sdkzt.DialOptions) (edge.Conn, error) {
	f.mu.Lock()
	f.dialed = append(f.dialed, service)
	addr := f.backends[service]
	f.mu.Unlock()
	if addr == "" {
		return nil, &net.DNSError{Err: "unexpected service", Name: service}
	}
	nc, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		return nil, err
	}
	return fabricTestEdgeConn{nc: nc}, nil
}

func (f *fabricTestContext) services() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.dialed))
	copy(out, f.dialed)
	return out
}

func makeFabricMeshMLDSAPKI(t *testing.T) testMLDSAPKI {
	t.Helper()
	dir := t.TempDir()

	caKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("generate ML-DSA-65 CA key: %v", err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Egress Fabric Test ML-DSA-65 CA"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}

	leafKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("generate ML-DSA-65 leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: fabric.MeshInternalSNI},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:     []string{fabric.MeshInternalSNI, "localhost", "cloud.zt"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, leafKey.Public(), caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	leafKeyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatalf("marshal leaf key: %v", err)
	}

	caFile := filepath.Join(dir, "ca.crt")
	certFile := filepath.Join(dir, "tls.crt")
	keyFile := filepath.Join(dir, "tls.key")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: leafKeyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return testMLDSAPKI{caFile: caFile, certFile: certFile, keyFile: keyFile}
}

func TestFabricDial_ZAPPQAndHTTPJWKSZeroDNS(t *testing.T) {
	pki := makeFabricMeshMLDSAPKI(t)
	key := issuerKey(t)
	jwks, err := jwt.BuildJWKS(key)
	if err != nil {
		t.Fatal(err)
	}

	zapAddr, zapHits := startMockCloudPurePQZAP(t, pki, jwks, "fabric-secret")
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/iam/.well-known/jwks" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(jwks)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(httpSrv.Close)

	fctx := &fabricTestContext{
		backends: map[string]string{
			"cloud":      zapAddr,
			"cloud-http": httpSrv.Listener.Addr().String(),
		},
	}
	restore := fabric.SetOpenerForTest(func() (sdkzt.Context, error) {
		return fctx, nil
	})
	t.Cleanup(restore)

	// 1. Both plain zap://cloud.zt:9653 and zap+pq://cloud.zt:9653 route via
	// fabric.DialContext("cloud") with zero DNS lookup over Pure Native Binary PQ ZAP.
	tok := token(t, key, nil)
	for _, scheme := range []string{"zap", "zap+pq"} {
		cfgZAP := Config{
			Listen:    ":0",
			Issuer:    issuer,
			JWKS:      scheme + "://cloud.zt:9653/v1/iam/.well-known/jwks",
			Audience:  audience,
			KMS:       scheme + "://cloud.zt:9653",
			KMSOrg:    "hanzo",
			KMSPath:   "hanzo/egress",
			Recipient: aRecipient(),
			IAM:       scheme + "://cloud.zt:9653",
			ClientID:  "hanzo-egress",
			TLSCert:   pki.certFile,
			TLSKey:    pki.keyFile,
			TLSCA:     pki.caFile,
			RPM:       60,
			Deadline:  5 * time.Second,
		}
		srvZAP, err := New(cfgZAP, newStore(nil), slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatalf("New(%s://cloud.zt): %v", scheme, err)
		}
		if p, err := srvZAP.verify.Verify(context.Background(), "Bearer "+tok); err != nil || p.Org == "" {
			_ = srvZAP.Close()
			t.Fatalf("Verify over %s://cloud.zt:9653 failed: principal=%+v err=%v", scheme, p, err)
		}
		_ = srvZAP.Close()
	}
	if zapHits.Load() < 2 {
		t.Fatalf("expected >=2 ZAP hits over fabric (zap:// and zap+pq://), got %d", zapHits.Load())
	}

	// 2. HTTP JWKS via http://cloud-http.zt and zt://cloud-http routes via fabric.HTTPTransport with zero DNS lookup.
	for _, jwksURL := range []string{
		"http://cloud-http.zt/v1/iam/.well-known/jwks",
		"zt://cloud-http/v1/iam/.well-known/jwks",
	} {
		cfgHTTP := Config{
			Listen:    ":0",
			Issuer:    issuer,
			JWKS:      jwksURL,
			Audience:  audience,
			KMS:       "http://cloud-http.zt",
			KMSOrg:    "hanzo",
			KMSPath:   "hanzo/egress",
			Recipient: aRecipient(),
			IAM:       "http://cloud-http.zt",
			ClientID:  "hanzo-egress",
			RPM:       60,
			Deadline:  5 * time.Second,
		}
		srvHTTP, err := New(cfgHTTP, newStore(nil), slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatalf("New(%s): %v", jwksURL, err)
		}
		if p, err := srvHTTP.verify.Verify(context.Background(), "Bearer "+tok); err != nil || p.Org == "" {
			_ = srvHTTP.Close()
			t.Fatalf("Verify(%s) failed: principal=%+v err=%v", jwksURL, p, err)
		}
		_ = srvHTTP.Close()
	}

	got := fctx.services()
	var sawCloud, sawCloudHTTP bool
	for _, s := range got {
		if s == "cloud" {
			sawCloud = true
		}
		if s == "cloud-http" {
			sawCloudHTTP = true
		}
	}
	if !sawCloud || !sawCloudHTTP {
		t.Fatalf("expected fabric dials for both cloud and cloud-http, got %v", got)
	}
}

func TestFabricDial_PortlessZAPDefaultsTo9999AndPreservesExplicit9653(t *testing.T) {
	pki := makeFabricMeshMLDSAPKI(t)
	key := issuerKey(t)
	jwks, err := jwt.BuildJWKS(key)
	if err != nil {
		t.Fatal(err)
	}

	id, recipient, err := kms.Recipient()
	if err != nil {
		t.Fatalf("kms.Recipient: %v", err)
	}
	sealedRec, err := kms.SealTo(recipient, "orgs/hanzo/cloud/openrouter", "default", sealEnv, []byte("sk-portless-9999"))
	if err != nil {
		t.Fatalf("kms.SealTo: %v", err)
	}
	sealedJSON, err := json.Marshal(sealedRec)
	if err != nil {
		t.Fatalf("marshal sealed record: %v", err)
	}

	zapAddr, zapHits := startMockCloudPurePQZAP(t, pki, jwks, string(sealedJSON))
	fctx := &fabricTestContext{
		backends: map[string]string{
			"cloud": zapAddr,
		},
	}
	restore := fabric.SetOpenerForTest(func() (sdkzt.Context, error) {
		return fctx, nil
	})
	t.Cleanup(restore)

	credDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(credDir, "client-secret"), []byte("test-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(credDir, "identity"), []byte(id+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", credDir)

	// 1. Port-less EGRESS_KMS=zap://cloud.zt, EGRESS_IAM=zap://cloud.zt, and
	// EGRESS_JWKS=zap://cloud.zt/v1/iam/.well-known/jwks work end-to-end over
	// Pure-PQ mTLS 1.3 ZAP via fabric.DialContext("cloud").
	cfg := Config{
		Listen:    ":0",
		Issuer:    issuer,
		JWKS:      "zap://cloud.zt/v1/iam/.well-known/jwks",
		Audience:  audience,
		KMS:       "zap://cloud.zt",
		KMSOrg:    "hanzo",
		KMSEnv:    "prod",
		KMSPath:   "hanzo/egress",
		Recipient: recipient,
		IAM:       "zap://cloud.zt",
		ClientID:  "hanzo-egress",
		TLSCert:   pki.certFile,
		TLSKey:    pki.keyFile,
		TLSCA:     pki.caFile,
		RPM:       60,
		Deadline:  5 * time.Second,
	}
	vaultStore, closeVault, err := Vault(cfg)
	if err != nil {
		t.Fatalf("Vault(port-less zap://cloud.zt): %v", err)
	}
	defer closeVault()
	secret, err := vaultStore.GetSecret(context.Background(), "orgs/hanzo/cloud/openrouter/default")
	if err != nil || string(secret) != "sk-portless-9999" {
		t.Fatalf("GetSecret(zap://cloud.zt) = %q, %v", string(secret), err)
	}

	srv, err := New(cfg, vaultStore, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("New(port-less zap://cloud.zt JWKS): %v", err)
	}
	defer func() { _ = srv.Close() }()
	tok := token(t, key, nil)
	if p, err := srv.verify.Verify(context.Background(), "Bearer "+tok); err != nil || p.Org == "" {
		t.Fatalf("Verify over port-less zap://cloud.zt failed: principal=%+v err=%v", p, err)
	}
	if zapHits.Load() < 3 {
		t.Fatalf("expected >=3 ZAP hits (IAM + KMS + JWKS), got %d", zapHits.Load())
	}

	// 2. Verify exact dial target addresses: port-less zap:// defaults to :9999
	// while explicit :9653 is preserved verbatim.
	zapHosts := map[string]bool{}
	rewrittenPortless, err := rewriteZAPPQToHTTP("zap://portcheck.zt", zapHosts)
	if err != nil {
		t.Fatal(err)
	}
	rewrittenExplicit, err := rewriteZAPPQToHTTP("zap://portcheck.zt:9653", zapHosts)
	if err != nil {
		t.Fatal(err)
	}
	rt, err := newPurePQZAPTransport(pki.certFile, pki.keyFile, pki.caFile, zapHosts)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.CloseIdleConnections()
	hc := &http.Client{Timeout: 3 * time.Second, Transport: rt}

	for _, tc := range []struct {
		raw      string
		wantAddr string
	}{
		{"zap://portcheck.zt/v1/iam/.well-known/jwks", "portcheck.zt:9999"},
		{rewrittenPortless + "/v1/kms/secrets/a", "portcheck.zt:9999"},
		{"http://portcheck.zt/v1/kms/secrets/a", "portcheck.zt:9999"},
		{"zap://portcheck.zt:9653/v1/iam/.well-known/jwks", "portcheck.zt:9653"},
		{rewrittenExplicit + "/v1/kms/secrets/a", "portcheck.zt:9653"},
	} {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, tc.raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := hc.Do(req)
		if err == nil {
			_ = resp.Body.Close()
			t.Fatalf("unexpected success dialing unmapped %q", tc.raw)
		}
		wantSubstr := "egress: zap+pq dial " + tc.wantAddr + ":"
		if !strings.Contains(err.Error(), wantSubstr) {
			t.Errorf("dial(%q) err = %v, want substring %q", tc.raw, err, wantSubstr)
		}
	}
}
