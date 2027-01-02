package egress

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/valyala/fasthttp"
	zaplib "lux.network/zap"
	"zap-proto.io/go/transport"
	"zap-proto.io/zip"
)

const (
	schemeZAPPQTLS         = "egress-zap-pqtls"
	schemeHTTPSPQTLS       = "egress-https-pqtls"
	zapHandshakeTimeout    = 10 * time.Second
	zapTCPBufBytes         = 4 << 20
	zapDirectStreamKey     = "_egress_zap_stream"
	zapDirectStreamDoneKey = "_egress_zap_stream_done"
	zapCallerKey           = "_egress_zap_caller"
)

func tuneTCPConn(nc net.Conn) {
	tc, ok := nc.(*net.TCPConn)
	if !ok {
		return
	}
	_ = tc.SetNoDelay(true)
	_ = tc.SetKeepAlive(true)
	_ = tc.SetKeepAlivePeriod(30 * time.Second)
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

	nativeCtxPool = sync.Pool{
		New: func() any { return new(fasthttp.RequestCtx) },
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
//   - Certificates: FIPS 204 ML-DSA-65/87 required on server chain,
//     and on CA + client chains when caFile is provided for mTLS.
//   - NextProtos: nil (Pure Native Binary PQ ZAP 0x82/0x83/0x84)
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
		if err := verifyStrictPQMLDSACert(c, fmt.Sprintf("PQ-TLS cert[%d]", i)); err != nil {
			return nil, err
		}
	}

	base := &tls.Config{
		Certificates:           []tls.Certificate{pair},
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{tls.MLKEM1024},
		SessionTicketsDisabled: true,
		NextProtos:             nil,
	}

	if caFile != "" {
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

	cfg := transport.PurePQTLSConfig(base)
	prevVerify := cfg.VerifyConnection
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if err := checkPQTLSStateNoP256(&cs); err != nil {
			return err
		}
		if prevVerify != nil {
			return prevVerify(cs)
		}
		return nil
	}
	return cfg, nil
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
		if !cert.IsCA {
			return nil, fmt.Errorf("CA cert %q must have IsCA=true", cert.Subject.CommonName)
		}
		if err := verifyStrictPQMLDSACert(cert, fmt.Sprintf("CA cert %q", cert.Subject.CommonName)); err != nil {
			return nil, err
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

// pqZAPServer serves ZAP exclusively over Strict Pure-PQ mTLS 1.3 (ML-KEM-1024
// + FIPS 204 ML-DSA-65/87). Native frames are 0x82 OpRequest, 0x83 OpResponse
// and 0x84 StreamFrame; HTTP-framed callers are answered too (zap_http.go).
type pqZAPServer struct {
	addr    string
	tlsCfg  *tls.Config
	handler fasthttp.RequestHandler

	mu     sync.Mutex
	ln     net.Listener
	conns  map[net.Conn]struct{}
	closed bool
}

func (z *pqZAPServer) ListenAndServe() error {
	rawLn, err := net.Listen(zip.NetworkOf(z.addr), z.addr)
	if err != nil {
		return err
	}
	return z.serve(tcpTuningListener{Listener: rawLn})
}

func (z *pqZAPServer) serve(ln net.Listener) error {
	z.mu.Lock()
	if z.closed {
		z.mu.Unlock()
		_ = ln.Close()
		return nil
	}
	z.ln = ln
	z.tlsCfg = zapCallerTLS(z.tlsCfg)
	if z.conns == nil {
		z.conns = make(map[net.Conn]struct{})
	}
	z.mu.Unlock()

	for {
		raw, err := ln.Accept()
		if err != nil {
			z.mu.Lock()
			closed := z.closed
			z.mu.Unlock()
			if closed || errors.Is(err, net.ErrClosed) {
				return nil
			}
			var nerr net.Error
			if errors.As(err, &nerr) && nerr.Timeout() {
				continue
			}
			return err
		}
		go z.handleConn(raw)
	}
}

func (z *pqZAPServer) handleConn(raw net.Conn) {
	tc := tls.Server(raw, z.tlsCfg)
	ctx, cancel := context.WithTimeout(context.Background(), zapHandshakeTimeout)
	err := tc.HandshakeContext(ctx)
	cancel()
	if err != nil {
		_ = tc.Close()
		return
	}
	st := tc.ConnectionState()
	if err := checkPQTLSStateNoP256(&st); err != nil {
		_ = tc.Close()
		return
	}
	if err := transport.VerifyPurePQTLSState(&st); err != nil {
		_ = tc.Close()
		return
	}

	z.mu.Lock()
	if z.closed {
		z.mu.Unlock()
		_ = tc.Close()
		return
	}
	z.conns[tc] = struct{}{}
	z.mu.Unlock()
	defer func() {
		z.mu.Lock()
		delete(z.conns, tc)
		z.mu.Unlock()
		_ = tc.Close()
	}()

	peer := &peerAddrConn{local: tc.LocalAddr(), remote: tc.RemoteAddr()}
	if st.NegotiatedProtocol == zapStreamALPN {
		z.serveStreams(tc, peer)
		return
	}
	br := bufio.NewReaderSize(tc, zapConnReadBufSize)
	var rbuf, wbuf []byte

	for {
		rbuf, err = readNativeZAPFrameInto(br, rbuf, maxNativeZAPFrame)
		if err != nil {
			return
		}
		if isHTTPFrame(rbuf) {
			caller, settle := attend(tc, br)
			err = z.serveHTTPFrame(caller, peer, rbuf, func(msg []byte) error {
				var werr error
				wbuf, werr = writeNativeZAPFrame(tc, wbuf, msg)
				return werr
			}, true)
			settle()
			if err != nil {
				return
			}
			continue
		}
		msg, err := zaplib.Parse(rbuf)
		if err != nil {
			wbuf, _ = writeNativeZAPFrame(tc, wbuf, buildNativeOpResponse(fasthttp.StatusBadRequest, 0,
				[]nativeHeaderPair{{Key: "Content-Type", Value: "text/plain; charset=utf-8"}},
				[]byte("malformed ZAP frame: "+err.Error())))
			return
		}
		opReq, err := readNativeOpRequest(msg)
		if err != nil {
			wbuf, _ = writeNativeZAPFrame(tc, wbuf, buildNativeOpResponse(fasthttp.StatusBadRequest, 0,
				[]nativeHeaderPair{{Key: "Content-Type", Value: "text/plain; charset=utf-8"}},
				[]byte("malformed OpRequest: "+err.Error())))
			continue
		}
		caller, settle := attend(tc, br)
		var writeErr error
		wbuf, writeErr = z.serveOp(caller, tc, peer, opReq, wbuf)
		settle()
		if writeErr != nil {
			return
		}
	}
}

// attend returns a context that ends when the caller closes conn while its
// request is being served, so a call nobody waits for gives its slot back at
// once. settle ends the watch and leaves what the caller sent next unread in br.
func attend(conn net.Conn, br *bufio.Reader) (caller context.Context, settle func()) {
	caller, leave := context.WithCancel(context.Background())
	over := make(chan struct{})
	go func() {
		defer close(over)
		if _, err := br.Peek(1); err != nil {
			leave()
		}
	}()
	return caller, func() {
		_ = conn.SetReadDeadline(time.Unix(1, 0)) // wakes Peek
		<-over
		_ = conn.SetReadDeadline(time.Time{})
		leave()
	}
}

// callerOf ends when the caller leaves, where the listener can tell.
func callerOf(c *zip.Ctx) context.Context {
	if fctx := c.Fiber().RequestCtx(); fctx != nil {
		if caller, ok := fctx.UserValue(zapCallerKey).(context.Context); ok {
			return caller
		}
	}
	return c.Context()
}

func (z *pqZAPServer) serveOp(caller context.Context, w io.Writer, peer net.Conn, opReq nativeOpRequest, wbuf []byte) ([]byte, error) {
	ctx := nativeCtxPool.Get().(*fasthttp.RequestCtx)
	ctx.Init2(peer, nil, false)
	ctx.Request.Reset()
	ctx.Response.Reset()
	ctx.ResetUserValues()
	defer func() {
		_ = ctx.Response.CloseBodyStream()
		ctx.Request.Reset()
		ctx.Response.Reset()
		ctx.ResetUserValues()
		nativeCtxPool.Put(ctx)
	}()

	method, uri, ok := strings.Cut(opReq.OpID, " ")
	if !ok {
		method = fasthttp.MethodGet
		uri = opReq.OpID
	}
	if method == "" {
		method = fasthttp.MethodGet
	}
	if uri == "" {
		uri = "/"
	}
	ctx.Request.Header.SetMethod(method)
	ctx.Request.SetRequestURI(uri)

	if len(opReq.Headers) > 0 {
		seen := make(map[string]struct{}, len(opReq.Headers))
		for _, kv := range opReq.Headers {
			if strings.EqualFold(kv.Key, "Host") {
				ctx.Request.Header.SetHost(kv.Value)
				continue
			}
			lk := strings.ToLower(kv.Key)
			if _, dup := seen[lk]; !dup {
				seen[lk] = struct{}{}
				ctx.Request.Header.Set(kv.Key, kv.Value)
			} else {
				ctx.Request.Header.Add(kv.Key, kv.Value)
			}
		}
	}
	if len(opReq.Payload) > 0 {
		ctx.Request.SetBodyRaw(opReq.Payload)
	}

	direct := &nativeZAPDirectStream{
		w:        w,
		wbuf:     wbuf,
		streamID: opReq.StreamID,
	}
	ctx.SetUserValue(zapDirectStreamKey, direct)
	ctx.SetUserValue(zapCallerKey, caller)

	z.handle(ctx)

	if done, _ := ctx.UserValue(zapDirectStreamDoneKey).(bool); done {
		if direct.headSent && !direct.finished && direct.err == nil {
			_ = direct.finish()
		}
		return direct.wbuf, direct.err
	}

	wbuf = direct.wbuf
	hdrs := collectFastHTTPRespHeaders(&ctx.Response.Header)
	status := uint32(ctx.Response.StatusCode())
	if status == 0 {
		status = fasthttp.StatusOK
	}

	if ctx.Response.IsBodyStream() {
		if err := direct.sendHead(&ctx.Response); err != nil {
			return direct.wbuf, err
		}
		err := ctx.Response.BodyWriteTo(direct)
		if err != nil {
			return direct.wbuf, err
		}
		if direct.err != nil {
			return direct.wbuf, direct.err
		}
		if err := direct.finish(); err != nil {
			return direct.wbuf, err
		}
		return direct.wbuf, nil
	}

	respBytes := buildNativeOpResponse(status, 0, hdrs, ctx.Response.Body())
	return writeNativeZAPFrame(w, wbuf, respBytes)
}

// handle runs the handler; a panic answers 500.
func (z *pqZAPServer) handle(ctx *fasthttp.RequestCtx) {
	defer func() {
		if r := recover(); r != nil {
			ctx.Response.Reset()
			ctx.Response.SetStatusCode(fasthttp.StatusInternalServerError)
			log.Printf("egress pq-zap: handler panic on %s %s: %v", ctx.Method(), ctx.RequestURI(), r)
		}
	}()
	z.handler(ctx)
}

func (z *pqZAPServer) Close() error {
	z.mu.Lock()
	if z.closed {
		z.mu.Unlock()
		return nil
	}
	z.closed = true
	ln := z.ln
	conns := make([]net.Conn, 0, len(z.conns))
	for c := range z.conns {
		conns = append(conns, c)
	}
	z.conns = nil
	z.mu.Unlock()

	var firstErr error
	if ln != nil {
		if err := ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			firstErr = err
		}
	}
	for _, c := range conns {
		_ = c.Close()
	}
	return firstErr
}

// nativeZAPDirectStream writes one streaming OpResponse (0x83, edgeFlagStreaming)
// followed by incremental StreamFrame (0x84, streamFlagData[|streamFlagSSE])
// chunks and a terminal StreamFrame (0x84, streamFlagEnd) directly onto the
// Pure-PQ TLS connection without an io.Pipe or extra goroutine.
type nativeZAPDirectStream struct {
	w        io.Writer
	wbuf     []byte
	streamID string
	flags    uint32
	seq      uint64
	headSent bool
	finished bool
	err      error
}

func (s *nativeZAPDirectStream) sendHead(resp *fasthttp.Response) error {
	if s.err != nil {
		return s.err
	}
	status := uint32(resp.StatusCode())
	if status == 0 {
		status = fasthttp.StatusOK
	}
	hdrs := collectFastHTTPRespHeaders(&resp.Header)
	s.flags = streamFlagData
	if strings.HasPrefix(strings.ToLower(string(resp.Header.ContentType())), "text/event-stream") {
		s.flags |= streamFlagSSE
	}
	head := buildNativeOpResponse(status, edgeFlagStreaming, hdrs, nil)
	var err error
	s.wbuf, err = writeNativeZAPFrame(s.w, s.wbuf, head)
	if err != nil {
		s.err = err
		return err
	}
	s.headSent = true
	return nil
}

func (s *nativeZAPDirectStream) Write(p []byte) (int, error) {
	if s.err != nil {
		return 0, s.err
	}
	if len(p) == 0 {
		return 0, nil
	}
	s.seq++
	raw := buildNativeStreamFrame(s.streamID, s.seq, s.flags, p)
	var err error
	s.wbuf, err = writeNativeZAPFrame(s.w, s.wbuf, raw)
	if err != nil {
		s.err = err
		return 0, err
	}
	return len(p), nil
}

func (s *nativeZAPDirectStream) finish() error {
	if s.finished || s.err != nil {
		return s.err
	}
	s.finished = true
	s.seq++
	endBytes := buildNativeStreamFrame(s.streamID, s.seq, streamFlagEnd, nil)
	var err error
	s.wbuf, err = writeNativeZAPFrame(s.w, s.wbuf, endBytes)
	if err != nil {
		s.err = err
		return err
	}
	return nil
}

func collectFastHTTPRespHeaders(h *fasthttp.ResponseHeader) []nativeHeaderPair {
	pairs := make([]nativeHeaderPair, 0, 8)
	h.VisitAll(func(k, v []byte) {
		pairs = append(pairs, nativeHeaderPair{Key: string(k), Value: string(v)})
	})
	return pairs
}

// peerAddrConn supplies LocalAddr/RemoteAddr to fasthttp.RequestCtx.Init2
// without touching the underlying TLS connection.
type peerAddrConn struct {
	local  net.Addr
	remote net.Addr
}

func (c *peerAddrConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c *peerAddrConn) Write([]byte) (int, error)        { return 0, io.ErrClosedPipe }
func (c *peerAddrConn) Close() error                     { return nil }
func (c *peerAddrConn) LocalAddr() net.Addr              { return c.local }
func (c *peerAddrConn) RemoteAddr() net.Addr             { return c.remote }
func (c *peerAddrConn) SetDeadline(time.Time) error      { return nil }
func (c *peerAddrConn) SetReadDeadline(time.Time) error  { return nil }
func (c *peerAddrConn) SetWriteDeadline(time.Time) error { return nil }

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
