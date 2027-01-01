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
	"encoding/pem"
	"errors"
	"fmt"
	"io"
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

	"github.com/valyala/fasthttp"
	zaplib "lux.network/zap"
	"zap-proto.io/go/transport"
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

func sendNativeUnaryZAP(conn net.Conn, opReq nativeOpRequest) (nativeOpResponse, error) {
	raw := buildNativeOpRequest(opReq)
	if _, err := writeNativeZAPFrame(conn, nil, raw); err != nil {
		return nativeOpResponse{}, err
	}
	br := bufio.NewReader(conn)
	rbuf, err := readNativeZAPFrameInto(br, nil, maxNativeZAPFrame)
	if err != nil {
		return nativeOpResponse{}, err
	}
	msg, err := zaplib.Parse(rbuf)
	if err != nil {
		return nativeOpResponse{}, err
	}
	return readNativeOpResponse(msg)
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

	cfg, err := loadPQTLSServerConfig(pki.certFile, pki.keyFile, pki.caFile)
	if err != nil {
		t.Fatalf("loadPQTLSServerConfig valid ML-DSA: %v", err)
	}
	if len(cfg.NextProtos) != 0 {
		t.Fatalf("NextProtos = %v, want nil", cfg.NextProtos)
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

	// 2. Pure-PQ MLKEM1024 + ML-DSA-65 mTLS succeeds over native 0x82/0x83 ZAP listener (NextProtos: nil).
	zapClientTLS := transport.PurePQTLSConfig(&tls.Config{
		ServerName:       "egress.internal",
		RootCAs:          pki.caPool,
		Certificates:     []tls.Certificate{pki.pair},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
		NextProtos:       nil,
	})
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", zapAddr, zapClientTLS)
	if err != nil {
		t.Fatalf("ZAP PQ-mTLS dial failed: %v", err)
	}
	if st := conn.ConnectionState(); st.CurveID != tls.MLKEM1024 || st.Version != tls.VersionTLS13 || st.NegotiatedProtocol != "" {
		_ = conn.Close()
		t.Fatalf("ZAP negotiated %v / 0x%x / alpn=%q, want MLKEM1024 / TLS 1.3 / empty ALPN",
			st.CurveID, st.Version, st.NegotiatedProtocol)
	}
	zresp, err := sendNativeUnaryZAP(conn, nativeOpRequest{
		OpID: "GET /v1/health",
		Headers: []nativeHeaderPair{
			{Key: "Host", Value: "egress.internal"},
			{Key: "Authorization", Value: "Bearer " + jwtTok},
		},
	})
	_ = conn.Close()
	if err != nil {
		t.Fatalf("native ZAP /v1/health exchange: %v", err)
	}
	if zresp.Status != http.StatusOK || !strings.Contains(string(zresp.Payload), `"ready":true`) {
		t.Fatalf("ZAP /v1/health = %d %s", zresp.Status, zresp.Payload)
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
		downgradeCfg := &tls.Config{
			ServerName:       "egress.internal",
			RootCAs:          pki.caPool,
			Certificates:     []tls.Certificate{pki.pair},
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: tc.curves,
		}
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

	// 2. ZAP listener simultaneously enforces Pure-PQ mTLS 1.3 (MLKEM1024 + ML-DSA-65, NextProtos nil).
	zapClientTLS := transport.PurePQTLSConfig(&tls.Config{
		ServerName:       "egress.internal",
		RootCAs:          pki.caPool,
		Certificates:     []tls.Certificate{pki.pair},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
		NextProtos:       nil,
	})
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", zapAddr, zapClientTLS)
	if err != nil {
		t.Fatalf("ZAP Pure-PQ mTLS dial failed: %v", err)
	}
	defer conn.Close()
	if st := conn.ConnectionState(); st.CurveID != tls.MLKEM1024 || st.Version != tls.VersionTLS13 || st.NegotiatedProtocol != "" {
		t.Fatalf("ZAP negotiated %v / 0x%x / alpn=%q, want MLKEM1024 / TLS 1.3 / empty ALPN",
			st.CurveID, st.Version, st.NegotiatedProtocol)
	}
	zresp, err := sendNativeUnaryZAP(conn, nativeOpRequest{
		OpID:    "GET /healthz",
		Headers: []nativeHeaderPair{{Key: "Host", Value: "egress.internal"}},
	})
	if err != nil {
		t.Fatalf("native ZAP /healthz: %v", err)
	}
	if zresp.Status != http.StatusOK || !strings.Contains(string(zresp.Payload), `"status":"ok"`) {
		t.Fatalf("ZAP /healthz = %d %s", zresp.Status, zresp.Payload)
	}

	// 3. Classical P-256 / X25519 still rejected on ZAP listener.
	classicalCfg := &tls.Config{
		ServerName:       "egress.internal",
		RootCAs:          pki.caPool,
		Certificates:     []tls.Certificate{pki.pair},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.CurveP256, tls.X25519},
	}
	if cc, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", zapAddr, classicalCfg); err == nil {
		_ = cc.Close()
		t.Fatal("classical P-256/X25519 handshake unexpectedly succeeded on ZAP listener")
	}
}

func TestPQZAPServerNativeBinaryUnaryAndStreaming(t *testing.T) {
	pki := makeTestMLDSAPKI(t)
	tlsCfg, err := loadPQTLSServerConfig(pki.certFile, pki.keyFile, pki.caFile)
	if err != nil {
		t.Fatalf("loadPQTLSServerConfig: %v", err)
	}
	if len(tlsCfg.NextProtos) != 0 {
		t.Fatalf("NextProtos = %v, want nil", tlsCfg.NextProtos)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()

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
		ctx.SetBodyString(`{"ok":true,"host":"` + string(ctx.Host()) + `"}`)
	}

	srv := &pqZAPServer{
		addr:    addr,
		tlsCfg:  tlsCfg,
		handler: h,
	}
	go func() { _ = srv.serve(ln) }()
	defer func() { _ = srv.Close() }()

	// 1. Concurrent Pure Native Binary PQ ZAP streaming + unary clients via purePQZAPTransport.
	rt, err := newPurePQZAPTransport(pki.certFile, pki.keyFile, pki.caFile, nil)
	if err != nil {
		t.Fatalf("newPurePQZAPTransport: %v", err)
	}
	defer rt.CloseIdleConnections()
	hc := &http.Client{Timeout: 5 * time.Second, Transport: rt}

	var wg sync.WaitGroup
	errCh := make(chan error, 32)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			scheme := "zap+pq"
			if idx%2 == 1 {
				scheme = "zap+native+pq"
			}
			req, _ := http.NewRequest(http.MethodPost, scheme+"://"+addr+"/stream", nil)
			req.Host = "localhost"
			req.Header.Set("Accept", "text/event-stream")
			resp, err := hc.Do(req)
			if err != nil {
				errCh <- err
				return
			}
			body, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil {
				errCh <- err
				return
			}
			if resp.StatusCode != http.StatusOK {
				errCh <- fmt.Errorf("stream status = %d", resp.StatusCode)
				return
			}
			if resp.TLS == nil || resp.TLS.CurveID != tls.MLKEM1024 || resp.TLS.NegotiatedProtocol != "" {
				errCh <- fmt.Errorf("unexpected TLS state: %+v", resp.TLS)
				return
			}
			if bytes.Count(body, []byte("chunk-")) != 8 || !bytes.Contains(body, []byte("[DONE]")) {
				errCh <- fmt.Errorf("truncated stream: %q", string(body))
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("native stream error: %v", err)
	}

	// 2. Unary request preserves Host and rejects non-0x82 frames cleanly.
	req, _ := http.NewRequest(http.MethodGet, "zap+native+pq://"+addr+"/healthz", nil)
	req.Host = "egress.zt"
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("unary zap+native+pq: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != `{"ok":true,"host":"egress.zt"}` {
		t.Fatalf("unary resp = %d %q", resp.StatusCode, string(body))
	}

	// 3. Raw non-ZAP / malformed frame returns 400 Bad Request fail-closed.
	rawTLS := transport.PurePQTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{pki.pair},
		RootCAs:      pki.caPool,
		ServerName:   "localhost",
		NextProtos:   nil,
	})
	cc, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", addr, rawTLS)
	if err != nil {
		t.Fatalf("dial raw Pure-PQ: %v", err)
	}
	defer cc.Close()
	if _, err := writeNativeZAPFrame(cc, nil, []byte("not-a-valid-zap-frame")); err != nil {
		t.Fatalf("write malformed frame: %v", err)
	}
	br := bufio.NewReader(cc)
	rbuf, err := readNativeZAPFrameInto(br, nil, maxNativeZAPFrame)
	if err != nil {
		t.Fatalf("read error OpResponse: %v", err)
	}
	errMsg, err := zaplib.Parse(rbuf)
	if err != nil {
		t.Fatalf("parse error OpResponse: %v", err)
	}
	errResp, err := readNativeOpResponse(errMsg)
	if err != nil {
		t.Fatalf("readNativeOpResponse: %v", err)
	}
	if errResp.Status != http.StatusBadRequest {
		t.Fatalf("malformed frame status = %d, want 400", errResp.Status)
	}
}

// A caller that hangs up before its answer ends the upstream call, gives its
// slot back, and has shown nothing about the model.
func TestACallerWhoLeavesEndsTheUpstreamCall(t *testing.T) {
	entered, ended := make(chan struct{}), make(chan struct{})
	vendor := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(body), "wait") {
			_, _ = io.WriteString(w, `{"ok":true}`)
			return
		}
		entered <- struct{}{}
		<-r.Context().Done()
		ended <- struct{}{}
	}))
	defer vendor.Close()

	pki := makeTestMLDSAPKI(t)
	tlsCfg, err := loadPQTLSServerConfig(pki.certFile, pki.keyFile, pki.caFile)
	if err != nil {
		t.Fatal(err)
	}
	s, key := serving(t, newStore(map[string]string{
		orgRef(alice, "nvidia", "default"): "nvapi-test",
	}), 1000)
	s.cfg.URLs = map[string]string{"nvidia": vendor.URL}
	trust(s, vendor.Client().Transport.(*http.Transport).TLSClientConfig)
	s.cfg.Listen = freeTCPAddr(t)
	s.tlsCfg = tlsCfg
	go func() { _ = s.Listen() }()
	t.Cleanup(func() { _ = s.App().Shutdown() })
	waitFor(t, s.cfg.Listen)

	rt, err := newPurePQZAPTransport(pki.certFile, pki.keyFile, pki.caFile, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.CloseIdleConnections()
	bearer := token(t, key, nil)
	relay := func(ctx context.Context, prompt string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "zap://"+s.cfg.Listen+"/v1/relay",
			strings.NewReader(`{"model":"m","prompt":"`+prompt+`"}`))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set(HeaderRelayProvider, "Nvidia")
		req.Header.Set(HeaderRelayPath, "/v1/chat/completions")
		return rt.RoundTrip(req)
	}

	for range trip + 1 {
		ctx, leave := context.WithCancel(t.Context())
		left := make(chan error, 1)
		go func() {
			_, err := relay(ctx, "wait")
			left <- err
		}()
		<-entered
		leave()
		if err := <-left; !errors.Is(err, context.Canceled) {
			t.Fatalf("the caller that left got %v, want its own cancel", err)
		}
		select {
		case <-ended:
		case <-time.After(5 * time.Second):
			t.Fatal("the upstream call went on without its caller")
		}
	}

	resp, err := relay(t.Context(), "answer")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != `{"ok":true}` {
		t.Fatalf("after %d callers left the model answered %d %s, want 200", trip+1, resp.StatusCode, body)
	}
	for end := time.Now().Add(5 * time.Second); s.flights.active.Load() != 0; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d slots still held", s.flights.active.Load())
		}
	}
}

// What a caller sends while it is served is its next request: no sign that it
// left, and still there to read.
func TestAttendKeepsTheNextRequest(t *testing.T) {
	conn, far := net.Pipe()
	defer func() { _ = conn.Close() }()
	br := bufio.NewReader(conn)
	for _, next := range []string{"one", "two"} {
		caller, settle := attend(conn, br)
		if _, err := io.WriteString(far, next); err != nil { // returns once it was read
			t.Fatal(err)
		}
		if err := caller.Err(); err != nil {
			t.Fatalf("a caller that sent %q counts as gone: %v", next, err)
		}
		settle()
		got := make([]byte, len(next))
		if _, err := io.ReadFull(br, got); err != nil || string(got) != next {
			t.Fatalf("read %q, %v; want %q", got, err, next)
		}
	}

	caller, settle := attend(conn, br)
	_ = far.Close()
	select {
	case <-caller.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("a caller that closed its connection still counts as waiting")
	}
	settle()
}
