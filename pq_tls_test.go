package egress

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/valyala/fasthttp"
	"zap-proto.io/go/transport"
	zaphttp "zap-proto.io/http"
)

type testMLDSAPKI struct {
	caFile   string
	certFile string
	keyFile  string
	caPool   *x509.CertPool
	pair     tls.Certificate
}

func makeTestMLDSAPKI(t *testing.T) testMLDSAPKI {
	t.Helper()
	dir := t.TempDir()

	caKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("generate ML-DSA-65 CA key: %v", err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Egress Test ML-DSA-65 CA"},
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
		Subject:      pkix.Name{CommonName: "egress.internal"},
		DNSNames:     []string{"localhost", "egress.internal"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, leafKey.Public(), caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	leafKeyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatalf("marshal leaf key: %v", err)
	}

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: leafKeyDER})

	caFile := filepath.Join(dir, "ca.crt")
	certFile := filepath.Join(dir, "tls.crt")
	keyFile := filepath.Join(dir, "tls.key")
	for path, data := range map[string][]byte{caFile: caPEM, certFile: certPEM, keyFile: keyPEM} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return testMLDSAPKI{caFile: caFile, certFile: certFile, keyFile: keyFile, caPool: pool, pair: pair}
}

func makeECDSAP256CertFiles(t *testing.T) (certFile, keyFile string) {
	t.Helper()
	dir := t.TempDir()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(10),
		Subject:               pkix.Name{CommonName: "p256.invalid"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	certFile = filepath.Join(dir, "p256.crt")
	keyFile = filepath.Join(dir, "p256.key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

func freeTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestPQTLSRejectsClassicalP256CertAtStartup(t *testing.T) {
	p256Cert, p256Key := makeECDSAP256CertFiles(t)
	if _, err := loadPQTLSServerConfig(p256Cert, p256Key, ""); err == nil {
		t.Fatal("ECDSA P-256 server cert was accepted; must fail closed and require ML-DSA")
	}

	pki := makeTestMLDSAPKI(t)
	if _, err := loadPQTLSServerConfig(pki.certFile, pki.keyFile, p256Cert); err == nil {
		t.Fatal("ECDSA P-256 CA cert was accepted; must fail closed and require ML-DSA")
	}
}

func TestPQTLSConfigRejectsPartialSettings(t *testing.T) {
	base := func() Config {
		return Config{
			Listen: ":0", Issuer: issuer, JWKS: "https://hanzo.id/jwks", Audience: audience,
			KMS: "zap://kms:9999", KMSOrg: "hanzo", KMSPath: "hanzo/egress", Recipient: aRecipient(),
			RPM: 10, Deadline: time.Second,
		}
	}
	c1 := base()
	c1.TLSCert = "/tmp/cert.pem"
	if err := c1.Check(); err == nil {
		t.Fatal("TLSCert without TLSKey must fail closed")
	}
	c2 := base()
	c2.TLSCA = "/tmp/ca.pem"
	if err := c2.Check(); err == nil {
		t.Fatal("TLSCA without TLSCert+TLSKey must fail closed")
	}
}

func TestPQTLSListenersEnforceMLKEMAndMLDSAOnZAPAndHTTPS(t *testing.T) {
	pki := makeTestMLDSAPKI(t)
	zapAddr := freeTCPAddr(t)
	httpsAddr := freeTCPAddr(t)

	s, key := serving(t, newStore(nil), 100)
	tlsCfg, err := loadPQTLSServerConfig(pki.certFile, pki.keyFile, pki.caFile)
	if err != nil {
		t.Fatal(err)
	}
	s.cfg.Listen = zapAddr
	s.cfg.HTTPListen = httpsAddr
	s.tlsCfg = tlsCfg

	go func() { _ = s.Listen() }()
	t.Cleanup(func() { _ = s.App().Shutdown() })
	waitFor(t, zapAddr)
	waitFor(t, httpsAddr)

	jwtTok := token(t, key, nil)

	// 1. Pure-PQ MLKEM1024 + ML-DSA-65 mTLS succeeds over HTTPS listener.
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				ServerName:       "egress.internal",
				RootCAs:          pki.caPool,
				Certificates:     []tls.Certificate{pki.pair},
				MinVersion:       tls.VersionTLS13,
				MaxVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tls.MLKEM1024},
			},
		},
	}
	httpReq, _ := http.NewRequest(http.MethodGet, "https://"+httpsAddr+"/v1/health", nil)
	httpReq.Header.Set("Authorization", "Bearer "+jwtTok)
	resp, err := client.Do(httpReq)
	if err != nil {
		t.Fatalf("HTTPS Pure-PQ mTLS (MLKEM1024) failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"ready":true`) {
		t.Fatalf("HTTPS Pure-PQ mTLS (MLKEM1024) = %d %s", resp.StatusCode, body)
	}
	if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 || resp.TLS.CurveID != tls.MLKEM1024 {
		t.Fatalf("unexpected TLS state: %+v", resp.TLS)
	}

	// 2. Pure-PQ MLKEM1024 + ML-DSA-65 mTLS succeeds over ZAP listener.
	zapClientTLS := &tls.Config{
		ServerName:       "egress.internal",
		RootCAs:          pki.caPool,
		Certificates:     []tls.Certificate{pki.pair},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", zapAddr, zapClientTLS)
	if err != nil {
		t.Fatalf("ZAP PQ-mTLS dial failed: %v", err)
	}
	if st := conn.ConnectionState(); st.CurveID != tls.MLKEM1024 || st.Version != tls.VersionTLS13 {
		_ = conn.Close()
		t.Fatalf("ZAP negotiated %v / 0x%x, want MLKEM1024 / TLS 1.3", st.CurveID, st.Version)
	}
	var req fasthttp.Request
	req.SetRequestURI("http://egress/v1/health")
	req.Header.SetMethod(http.MethodGet)
	req.Header.Set("Authorization", "Bearer "+jwtTok)
	frame, err := zaphttp.MarshalRequest(&req)
	if err != nil {
		_ = conn.Close()
		t.Fatalf("marshal ZAP request: %v", err)
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(frame)))
	if _, err := conn.Write(append(hdr[:], frame...)); err != nil {
		_ = conn.Close()
		t.Fatalf("write ZAP frame: %v", err)
	}
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		_ = conn.Close()
		t.Fatalf("read ZAP response length: %v", err)
	}
	respBuf := make([]byte, binary.BigEndian.Uint32(hdr[:]))
	if _, err := io.ReadFull(conn, respBuf); err != nil {
		_ = conn.Close()
		t.Fatalf("read ZAP response frame: %v", err)
	}
	_ = conn.Close()
	var zresp fasthttp.Response
	if err := zaphttp.UnmarshalResponse(respBuf, &zresp); err != nil {
		t.Fatalf("unmarshal ZAP response: %v", err)
	}
	if zresp.StatusCode() != http.StatusOK || !strings.Contains(string(zresp.Body()), `"ready":true`) {
		t.Fatalf("ZAP /v1/health = %d %s", zresp.StatusCode(), zresp.Body())
	}

	// 3. Classical curves AND hybrid curves (including X25519MLKEM768) MUST be rejected fail-closed.
	for _, tc := range []struct {
		name   string
		curves []tls.CurveID
	}{
		{"hybrid_X25519MLKEM768", []tls.CurveID{tls.X25519MLKEM768}},
		{"classical_and_pcurve_hybrids", []tls.CurveID{
			tls.CurveP256, tls.CurveP384, tls.CurveP521, tls.X25519,
			tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024,
		}},
	} {
		downgradeCfg := zapClientTLS.Clone()
		downgradeCfg.CurvePreferences = tc.curves
		for _, target := range []string{zapAddr, httpsAddr} {
			cc, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", target, downgradeCfg)
			if err == nil {
				_ = cc.Close()
				t.Fatalf("%s handshake unexpectedly succeeded against %s", tc.name, target)
			}
		}
	}

	// 4. Missing client certificate MUST be rejected when TLSCA is set.
	noCertCfg := zapClientTLS.Clone()
	noCertCfg.Certificates = nil
	nc, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", zapAddr, noCertCfg)
	if err == nil {
		var b [1]byte
		_ = nc.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, err = nc.Read(b[:])
		_ = nc.Close()
	}
	if err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("missing client cert was not rejected with TLS alert: %v", err)
	}
}

func TestPQTLS_ZAP_WithExplicitPlaintextHTTP8080(t *testing.T) {
	pki := makeTestMLDSAPKI(t)
	zapAddr := freeTCPAddr(t)
	httpAddr := freeTCPAddr(t)

	s, key := serving(t, newStore(nil), 100)
	tlsCfg, err := loadPQTLSServerConfig(pki.certFile, pki.keyFile, pki.caFile)
	if err != nil {
		t.Fatal(err)
	}
	s.cfg.Listen = zapAddr
	s.cfg.HTTPListen = "http://" + httpAddr
	s.tlsCfg = tlsCfg

	go func() { _ = s.Listen() }()
	t.Cleanup(func() { _ = s.App().Shutdown() })
	waitFor(t, zapAddr)
	waitFor(t, httpAddr)

	jwtTok := token(t, key, nil)

	// 1. Plaintext HTTP :8080 serves unauthenticated /healthz + authenticated /v1/health.
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Get("http://" + httpAddr + "/healthz")
	if err != nil {
		t.Fatalf("HTTP /healthz failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"status":"ok"`) {
		t.Fatalf("HTTP /healthz = %d %s", resp.StatusCode, body)
	}

	req, _ := http.NewRequest(http.MethodGet, "http://"+httpAddr+"/v1/health", nil)
	req.Header.Set("Authorization", "Bearer "+jwtTok)
	resp, err = (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("HTTP /v1/health failed: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"ready":true`) {
		t.Fatalf("HTTP /v1/health = %d %s", resp.StatusCode, body)
	}

	// 2. ZAP listener simultaneously enforces Pure-PQ mTLS 1.3 (MLKEM1024 + ML-DSA-65).
	zapClientTLS := &tls.Config{
		ServerName:       "egress.internal",
		RootCAs:          pki.caPool,
		Certificates:     []tls.Certificate{pki.pair},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", zapAddr, zapClientTLS)
	if err != nil {
		t.Fatalf("ZAP Pure-PQ mTLS dial failed: %v", err)
	}
	defer conn.Close()
	if st := conn.ConnectionState(); st.CurveID != tls.MLKEM1024 || st.Version != tls.VersionTLS13 {
		t.Fatalf("ZAP negotiated %v / 0x%x, want MLKEM1024 / TLS 1.3", st.CurveID, st.Version)
	}
	var zreq fasthttp.Request
	zreq.SetRequestURI("http://egress/healthz")
	zreq.Header.SetMethod(http.MethodGet)
	frame, err := zaphttp.MarshalRequest(&zreq)
	if err != nil {
		t.Fatalf("marshal ZAP request: %v", err)
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(frame)))
	if _, err := conn.Write(append(hdr[:], frame...)); err != nil {
		t.Fatalf("write ZAP frame: %v", err)
	}
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		t.Fatalf("read ZAP length: %v", err)
	}
	respBuf := make([]byte, binary.BigEndian.Uint32(hdr[:]))
	if _, err := io.ReadFull(conn, respBuf); err != nil {
		t.Fatalf("read ZAP response: %v", err)
	}
	var zresp fasthttp.Response
	if err := zaphttp.UnmarshalResponse(respBuf, &zresp); err != nil {
		t.Fatalf("unmarshal ZAP response: %v", err)
	}
	if zresp.StatusCode() != http.StatusOK || !strings.Contains(string(zresp.Body()), `"status":"ok"`) {
		t.Fatalf("ZAP /healthz = %d %s", zresp.StatusCode(), zresp.Body())
	}

	// 3. Classical P-256 / X25519 still rejected on ZAP listener.
	classicalCfg := zapClientTLS.Clone()
	classicalCfg.CurvePreferences = []tls.CurveID{tls.CurveP256, tls.X25519}
	if cc, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", zapAddr, classicalCfg); err == nil {
		_ = cc.Close()
		t.Fatal("classical P-256/X25519 handshake unexpectedly succeeded on ZAP listener")
	}
}

func TestPQZAPServerALPNMuxStreamCoexistsWithLegacy(t *testing.T) {
	pki := makeTestMLDSAPKI(t)
	tlsCfg, err := loadPQTLSServerConfig(pki.certFile, pki.keyFile, pki.caFile)
	if err != nil {
		t.Fatalf("loadPQTLSServerConfig: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	h := func(ctx *fasthttp.RequestCtx) {
		if string(ctx.Path()) == "/stream" {
			ctx.Response.Header.SetContentType("text/event-stream")
			ctx.SetBodyStreamWriter(func(w *bufio.Writer) {
				for i := 0; i < 8; i++ {
					_, _ = fmt.Fprintf(w, "data: chunk-%d\n\n", i)
					_ = w.Flush()
				}
				_, _ = w.WriteString("data: [DONE]\n\n")
				_ = w.Flush()
			})
			return
		}
		ctx.SetStatusCode(fasthttp.StatusOK)
		ctx.Response.Header.SetContentType("application/json")
		ctx.SetBodyString(`{"ok":true}`)
	}

	srv := &pqZAPServer{
		addr:    addr,
		tlsCfg:  tlsCfg,
		handler: h,
		srv:     &zaphttp.Server{Network: "tcp", Addr: addr, Handler: h},
	}
	go func() { _ = srv.ListenAndServe() }()
	defer func() { _ = srv.Close() }()

	for i := 0; i < 40; i++ {
		if c, derr := net.DialTimeout("tcp", addr, 50*time.Millisecond); derr == nil {
			_ = c.Close()
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	// 1. Modern ALPN "zap-stream/1" multiplexed Pure-PQ client (4 lanes, 32 concurrent streams).
	muxCfg := transport.PurePQTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{pki.pair},
		RootCAs:      pki.caPool,
		ServerName:   "localhost",
		NextProtos:   []string{zapStreamALPN},
	})
	conn, err := transport.DialStripedPurePQ("tcp", addr, muxCfg, 4)
	if err != nil {
		t.Fatalf("DialStripedPurePQ: %v", err)
	}
	defer conn.Close()
	if st := conn.TLS(); st == nil || st.NegotiatedProtocol != zapStreamALPN {
		t.Fatalf("NegotiatedProtocol = %v, want %q", st, zapStreamALPN)
	}

	var req fasthttp.Request
	req.Header.SetMethod(http.MethodPost)
	req.SetRequestURI("/stream")
	req.Header.SetHost("localhost")
	reqBytes, err := zaphttp.MarshalRequest(&req)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 32)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, err := conn.OpenStream(1, reqBytes)
			if err != nil {
				errCh <- err
				return
			}
			defer func() { _ = st.CloseSend() }()
			head, err := st.Recv()
			if err != nil {
				errCh <- err
				return
			}
			var fresp fasthttp.Response
			if err := zaphttp.UnmarshalResponseHead(head, &fresp); err != nil {
				errCh <- err
				return
			}
			var buf bytes.Buffer
			for {
				chunk, err := st.Recv()
				if err == io.EOF {
					break
				}
				if err != nil {
					errCh <- err
					return
				}
				buf.Write(chunk)
			}
			if bytes.Count(buf.Bytes(), []byte("chunk-")) != 8 || !bytes.Contains(buf.Bytes(), []byte("[DONE]")) {
				errCh <- fmt.Errorf("truncated stream: %q", buf.String())
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("mux stream error: %v", err)
	}

	// 2. Legacy zaphttp client (no ALPN) still works on the exact same port.
	legacyCfg := transport.PurePQTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{pki.pair},
		RootCAs:      pki.caPool,
		ServerName:   "localhost",
	})
	tr := zaphttp.Dial("tcp", addr)
	tr.SetDialContext(func(ctx context.Context, network, a string) (net.Conn, error) {
		return (&tls.Dialer{Config: legacyCfg}).DialContext(ctx, network, a)
	})
	defer tr.CloseIdleConnections()
	var lreq fasthttp.Request
	lreq.Header.SetMethod(http.MethodGet)
	lreq.SetRequestURI("/healthz")
	lreq.Header.SetHost("localhost")
	var lresp fasthttp.Response
	if err := tr.Do(&lreq, &lresp); err != nil {
		t.Fatalf("legacy zaphttp Do failed: %v", err)
	}
	if lresp.StatusCode() != http.StatusOK || string(lresp.Body()) != `{"ok":true}` {
		t.Fatalf("legacy zaphttp resp = %d %q", lresp.StatusCode(), string(lresp.Body()))
	}
}
