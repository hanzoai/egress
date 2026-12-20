package egress

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/valyala/fasthttp"
	"zap-proto.io/go/transport"
	zaphttp "zap-proto.io/http"
	"zap-proto.io/zip"
)

const (
	schemeZAPPQTLS         = "egress-zap-pqtls"
	schemeHTTPSPQTLS       = "egress-https-pqtls"
	zapStreamALPN          = "zap-stream/1"
	zapTCPBufBytes         = 4 << 20
	zapDirectStreamKey     = "_egress_zap_stream"
	zapDirectStreamDoneKey = "_egress_zap_stream_done"
)

func tuneTCPConn(nc net.Conn) {
	tc, ok := nc.(*net.TCPConn)
	if !ok {
		return
	}
	_ = tc.SetNoDelay(true)
	_ = tc.SetReadBuffer(zapTCPBufBytes)
	_ = tc.SetWriteBuffer(zapTCPBufBytes)
}

type tcpTuningListener struct {
	net.Listener
}

func (l tcpTuningListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	tuneTCPConn(c)
	return c, nil
}

var (
	pqTransportOnce sync.Once
	pqTLSByAddr     sync.Map // string (scheme+"://"+addr) -> *tls.Config

	muxCtxPool = sync.Pool{
		New: func() any { return &fasthttp.RequestCtx{} },
	}
)

func ensurePQTransports() {
	pqTransportOnce.Do(func() {
		zip.RegisterTransport(schemeZAPPQTLS, zip.Transport{
			Serve: func(addr string, h fasthttp.RequestHandler) zip.Server {
				cfg, _ := pqTLSByAddr.Load(schemeZAPPQTLS + "://" + addr)
				tlsCfg, _ := cfg.(*tls.Config)
				return &pqZAPServer{
					addr:    addr,
					tlsCfg:  tlsCfg,
					handler: h,
					srv: &zaphttp.Server{
						Network: zip.NetworkOf(addr),
						Addr:    addr,
						Handler: h,
					},
				}
			},
		})
		zip.RegisterTransport(schemeHTTPSPQTLS, zip.Transport{
			Serve: func(addr string, h fasthttp.RequestHandler) zip.Server {
				cfg, _ := pqTLSByAddr.Load(schemeHTTPSPQTLS + "://" + addr)
				tlsCfg, _ := cfg.(*tls.Config)
				return &pqHTTPServer{
					addr:   addr,
					tlsCfg: tlsCfg,
					srv: &fasthttp.Server{
						Handler:        h,
						ReadBufferSize: 16 * 1024,
					},
				}
			},
		})
	})
}

func registerPQTLSAddr(scheme, addr string, tlsCfg *tls.Config, cleanups *[]func()) string {
	ensurePQTransports()
	full := scheme + "://" + addr
	pqTLSByAddr.Store(full, tlsCfg)
	*cleanups = append(*cleanups, func() { pqTLSByAddr.Delete(full) })
	return full
}

// loadPQTLSServerConfig builds a fail-closed pure post-quantum TLS 1.3 server config:
//   - TLS 1.3 only (MinVersion = MaxVersion = VersionTLS13)
//   - Key exchange: FIPS 203 MLKEM1024 exclusively (zero hybrid, zero classical curves)
//   - Certificates: FIPS 204 ML-DSA (ML-DSA-44/65/87) required on server chain,
//     and on CA + client chains when caFile is provided for mTLS.
func loadPQTLSServerConfig(certFile, keyFile, caFile string) (*tls.Config, error) {
	if certFile == "" || keyFile == "" {
		return nil, errors.New("egress: PQ-TLS requires both -tls-cert and -tls-key")
	}
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("egress: load PQ-TLS keypair: %w", err)
	}
	if len(pair.Certificate) == 0 {
		return nil, errors.New("egress: empty PQ-TLS certificate chain")
	}
	for i, der := range pair.Certificate {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("egress: parse PQ-TLS cert[%d]: %w", i, err)
		}
		if !transport.IsPQCert(c) {
			return nil, fmt.Errorf("egress: PQ-TLS cert[%d] uses %v/%v, require FIPS 204 ML-DSA", i, c.PublicKeyAlgorithm, c.SignatureAlgorithm)
		}
	}

	base := &tls.Config{
		Certificates:           []tls.Certificate{pair},
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{tls.MLKEM1024},
		SessionTicketsDisabled: true,
		NextProtos:             []string{zapStreamALPN, "zap-http/1"},
	}

	requireClientCert := caFile != ""
	if requireClientCert {
		caData, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("egress: read PQ-TLS CA %q: %w", caFile, err)
		}
		pool, err := parsePQCertPool(caData)
		if err != nil {
			return nil, fmt.Errorf("egress: parse PQ-TLS CA %q: %w", caFile, err)
		}
		base.ClientCAs = pool
		base.ClientAuth = tls.RequireAndVerifyClientCert
	}

	return transport.PurePQTLSConfig(base), nil
}

func parsePQCertPool(pemBytes []byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	rest := bytes.TrimSpace(pemBytes)
	count := 0
	for len(rest) > 0 {
		block, next := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, errors.New("invalid PEM certificate block in CA bundle")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse CA cert: %w", err)
		}
		if !cert.IsCA || !transport.IsPQCert(cert) {
			return nil, fmt.Errorf("CA cert %q must be a FIPS 204 ML-DSA CA (got IsCA=%v, %v/%v)",
				cert.Subject.CommonName, cert.IsCA, cert.PublicKeyAlgorithm, cert.SignatureAlgorithm)
		}
		pool.AddCert(cert)
		count++
		rest = bytes.TrimSpace(next)
	}
	if count == 0 {
		return nil, errors.New("empty CA bundle")
	}
	return pool, nil
}

type pqZAPServer struct {
	addr    string
	tlsCfg  *tls.Config
	handler fasthttp.RequestHandler
	srv     *zaphttp.Server

	mu       sync.Mutex
	ln       net.Listener
	legacyLn *chanListener
	muxConns map[transport.Conn]struct{}
	closed   bool
}

func (z *pqZAPServer) ListenAndServe() error {
	rawLn, err := net.Listen(zip.NetworkOf(z.addr), z.addr)
	if err != nil {
		return err
	}
	ln := transport.WrapPurePQListener(tcpTuningListener{Listener: rawLn}, z.tlsCfg)
	legacyLn := newChanListener(rawLn.Addr())

	z.mu.Lock()
	z.ln = ln
	z.legacyLn = legacyLn
	if z.muxConns == nil {
		z.muxConns = make(map[transport.Conn]struct{})
	}
	z.mu.Unlock()

	go func() { _ = z.srv.Serve(legacyLn) }()
	defer func() { _ = legacyLn.Close() }()

	for {
		conn, err := ln.Accept()
		if err != nil {
			z.mu.Lock()
			closed := z.closed
			z.mu.Unlock()
			if closed {
				return nil
			}
			var nerr net.Error
			if errors.As(err, &nerr) && nerr.Timeout() {
				continue
			}
			return err
		}
		go z.dispatchConn(conn, legacyLn)
	}
}

func (z *pqZAPServer) dispatchConn(conn net.Conn, legacyLn *chanListener) {
	tc, ok := conn.(*tls.Conn)
	if !ok {
		_ = conn.Close()
		return
	}
	_ = tc.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tc.Handshake(); err != nil {
		_ = tc.Close()
		return
	}
	_ = tc.SetDeadline(time.Time{})

	if tc.ConnectionState().NegotiatedProtocol == zapStreamALPN {
		var mcRef atomic.Pointer[transport.Conn]
		mc := transport.NewStreamConn(tc, nil, z.streamHandler(tc, &mcRef))
		mcRef.Store(&mc)
		z.mu.Lock()
		if z.closed {
			z.mu.Unlock()
			_ = mc.Close()
			return
		}
		for existing := range z.muxConns {
			if existing.IsClosed() {
				delete(z.muxConns, existing)
			}
		}
		z.muxConns[mc] = struct{}{}
		z.mu.Unlock()
		return
	}
	if !legacyLn.enqueue(tc) {
		_ = tc.Close()
	}
}

func (z *pqZAPServer) streamHandler(tc *tls.Conn, mcRef *atomic.Pointer[transport.Conn]) transport.StreamHandler {
	return func(_ uint32, init []byte, s transport.Stream) {
		ctx := muxCtxPool.Get().(*fasthttp.RequestCtx)
		ctx.Init2(tc, nil, false)
		ctx.Request.Reset()
		ctx.Response.Reset()
		ctx.ResetUserValues()
		defer func() {
			_ = ctx.Response.CloseBodyStream()
			ctx.Request.Reset()
			ctx.Response.Reset()
			ctx.ResetUserValues()
			muxCtxPool.Put(ctx)
			if p := mcRef.Load(); p != nil && (*p).IsClosed() {
				z.mu.Lock()
				delete(z.muxConns, *p)
				z.mu.Unlock()
			}
		}()

		if err := zaphttp.UnmarshalRequest(init, &ctx.Request); err != nil {
			var eresp fasthttp.Response
			eresp.SetStatusCode(fasthttp.StatusBadRequest)
			eresp.Header.SetContentType("text/plain; charset=utf-8")
			eresp.SetBodyString("malformed request frame: " + err.Error())
			if frame, merr := zaphttp.MarshalResponse(&eresp); merr == nil {
				_ = s.Send(frame)
			}
			return
		}

		ctx.SetUserValue(zapDirectStreamKey, s)

		func() {
			defer func() {
				if r := recover(); r != nil {
					ctx.Response.Reset()
					ctx.Response.SetStatusCode(fasthttp.StatusInternalServerError)
					log.Printf("egress pq-zap: handler panic on %s %s: %v", ctx.Method(), ctx.RequestURI(), r)
				}
			}()
			z.handler(ctx)
		}()

		if done, _ := ctx.UserValue(zapDirectStreamDoneKey).(bool); done {
			return
		}

		if ctx.Response.IsBodyStream() {
			head, err := zaphttp.MarshalResponseHead(&ctx.Response)
			if err != nil {
				return
			}
			if err := s.Send(head); err != nil {
				return
			}
			cw := &muxStreamChunkWriter{s: s}
			_ = ctx.Response.BodyWriteTo(cw)
			return
		}

		frame, err := zaphttp.MarshalResponse(&ctx.Response)
		if err != nil {
			return
		}
		_ = s.Send(frame)
	}
}

type muxStreamChunkWriter struct {
	s   transport.Stream
	err error
}

func (w *muxStreamChunkWriter) Write(p []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
	}
	if len(p) == 0 {
		return 0, nil
	}
	if err := w.s.Send(p); err != nil {
		w.err = err
		return 0, err
	}
	return len(p), nil
}

func (z *pqZAPServer) Close() error {
	z.mu.Lock()
	z.closed = true
	ln := z.ln
	legacyLn := z.legacyLn
	conns := make([]transport.Conn, 0, len(z.muxConns))
	for c := range z.muxConns {
		conns = append(conns, c)
	}
	clear(z.muxConns)
	z.mu.Unlock()

	for _, c := range conns {
		_ = c.Close()
	}
	if legacyLn != nil {
		_ = legacyLn.Close()
	}
	_ = z.srv.Close()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

type chanListener struct {
	addr net.Addr
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
}

func newChanListener(addr net.Addr) *chanListener {
	return &chanListener{
		addr: addr,
		ch:   make(chan net.Conn, 64),
		done: make(chan struct{}),
	}
}

func (l *chanListener) enqueue(c net.Conn) bool {
	select {
	case <-l.done:
		return false
	case l.ch <- c:
		return true
	}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *chanListener) Addr() net.Addr { return l.addr }

type pqHTTPServer struct {
	addr   string
	tlsCfg *tls.Config
	srv    *fasthttp.Server
}

func (h *pqHTTPServer) ListenAndServe() error {
	ln, err := net.Listen(zip.NetworkOf(h.addr), h.addr)
	if err != nil {
		return err
	}
	return h.srv.Serve(transport.WrapPurePQListener(ln, h.tlsCfg))
}

func (h *pqHTTPServer) Close() error {
	return h.srv.Shutdown()
}
