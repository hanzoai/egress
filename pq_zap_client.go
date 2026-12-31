package egress

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"hanzo.ai/fabric"
	zaplib "lux.network/zap"
	"zap-proto.io/go/transport"
)

const (
	schemeZAP             = "zap"
	schemeZAPPQ           = "zap+pq"
	schemeZAPNativePQ     = "zap+native+pq"
	schemeZAPPurePQ       = "zap+purepq"
	defaultZAPPQPort      = "9999"
	maxIdleZAPPQPerHost   = 8
	defaultZAPPQDialTime  = 5 * time.Second
	defaultZAPPQIORequest = 15 * time.Second
	zapConnReadBufSize    = 16 << 10
	streamCloseDrainLimit = 64 << 10

	// maxNativeZAPFrame bounds a single Pure Native Binary PQ ZAP frame (64 MiB).
	maxNativeZAPFrame uint32 = 64 << 20

	// Pure Native Binary PQ ZAP wire message types (upper byte of ZAP Message
	// Flags), byte-identical to hanzoai/cloud (sdk/zt, sdk/plane) and hanzoai/ingress.
	msgTypeOpRequest   uint16 = 0x82
	msgTypeOpResponse  uint16 = 0x83
	msgTypeStreamFrame uint16 = 0x84

	edgeFlagRateLimitCharged uint32 = 1 << 0
	edgeFlagBillingDecided   uint32 = 1 << 1
	edgeFlagStreaming        uint32 = 1 << 2

	streamFlagData   uint32 = 1 << 0
	streamFlagEnd    uint32 = 1 << 1
	streamFlagCancel uint32 = 1 << 2
	streamFlagSSE    uint32 = 1 << 3

	// Fixed aligned offsets for OpRequest / OpResponse / StreamFrame in lux.network/zap.
	opReqIsAdmin     = 0  // bool   (1)
	opReqEdgeFlags   = 4  // uint32 (4)
	opReqPermissions = 8  // int64  (8)
	opReqOpID        = 16 // text   (8) -- "METHOD /path?query"
	opReqTenantID    = 24 // text   (8)
	opReqUserID      = 32 // text   (8)
	opReqStreamID    = 40 // text   (8)
	opReqHeaders     = 48 // bytes  (8) -- binary KV list
	opReqPayload     = 56 // bytes  (8) -- raw payload bytes
	opReqSlotSize    = 64

	opRespStatus    = 0  // uint32 (4)
	opRespEdgeFlags = 4  // uint32 (4)
	opRespHeaders   = 8  // bytes  (8) -- binary KV list
	opRespPayload   = 16 // bytes  (8) -- raw payload bytes
	opRespSlotSize  = 24

	sfSeq      = 0  // uint64 (8)
	sfFlags    = 8  // uint32 (4)
	sfStreamID = 16 // text   (8)
	sfData     = 24 // bytes  (8)
	sfSlotSize = 32
)

type nativeHeaderPair struct {
	Key   string
	Value string
}

type nativeOpRequest struct {
	OpID        string
	TenantID    string
	UserID      string
	IsAdmin     bool
	Permissions int64
	EdgeFlags   uint32
	StreamID    string
	Headers     []nativeHeaderPair
	Payload     []byte
}

type nativeOpResponse struct {
	Status    uint32
	EdgeFlags uint32
	Headers   []nativeHeaderPair
	Payload   []byte
}

type nativeStreamFrame struct {
	StreamID string
	Seq      uint64
	Flags    uint32
	Data     []byte
}

func encodeNativeHeadersBinary(dst []byte, pairs []nativeHeaderPair) []byte {
	n := len(pairs)
	if n > 0xffff {
		n = 0xffff
	}
	dst = binary.LittleEndian.AppendUint16(dst, uint16(n))
	for i := 0; i < n; i++ {
		k, v := pairs[i].Key, pairs[i].Value
		if len(k) > 0xffff {
			k = k[:0xffff]
		}
		if len(v) > 0xffff {
			v = v[:0xffff]
		}
		dst = binary.LittleEndian.AppendUint16(dst, uint16(len(k)))
		dst = append(dst, k...)
		dst = binary.LittleEndian.AppendUint16(dst, uint16(len(v)))
		dst = append(dst, v...)
	}
	return dst
}

func decodeNativeHeadersBinary(src []byte) ([]nativeHeaderPair, error) {
	if len(src) == 0 {
		return nil, nil
	}
	if len(src) < 2 {
		return nil, errors.New("egress zap: truncated binary headers count")
	}
	count := int(binary.LittleEndian.Uint16(src[:2]))
	off := 2
	out := make([]nativeHeaderPair, 0, count)
	for i := 0; i < count; i++ {
		if off+2 > len(src) {
			return nil, errors.New("egress zap: truncated header key length")
		}
		kl := int(binary.LittleEndian.Uint16(src[off : off+2]))
		off += 2
		if off+kl+2 > len(src) {
			return nil, errors.New("egress zap: truncated header key")
		}
		k := string(src[off : off+kl])
		off += kl
		vl := int(binary.LittleEndian.Uint16(src[off : off+2]))
		off += 2
		if off+vl > len(src) {
			return nil, errors.New("egress zap: truncated header value")
		}
		v := string(src[off : off+vl])
		off += vl
		out = append(out, nativeHeaderPair{Key: k, Value: v})
	}
	return out, nil
}

func buildNativeOpRequest(req nativeOpRequest) []byte {
	hdrBytes := encodeNativeHeadersBinary(make([]byte, 0, len(req.Headers)*32+2), req.Headers)
	b := zaplib.NewBuilder(opReqSlotSize + len(req.OpID) + len(req.TenantID) + len(req.UserID) + len(req.StreamID) + len(hdrBytes) + len(req.Payload) + 64)
	ob := b.StartObject(opReqSlotSize)
	ob.SetBool(opReqIsAdmin, req.IsAdmin)
	ob.SetUint32(opReqEdgeFlags, req.EdgeFlags)
	ob.SetInt64(opReqPermissions, req.Permissions)
	ob.SetText(opReqOpID, req.OpID)
	ob.SetText(opReqTenantID, req.TenantID)
	ob.SetText(opReqUserID, req.UserID)
	ob.SetText(opReqStreamID, req.StreamID)
	if len(hdrBytes) > 0 {
		ob.SetBytes(opReqHeaders, hdrBytes)
	}
	if len(req.Payload) > 0 {
		ob.SetBytes(opReqPayload, req.Payload)
	}
	ob.FinishAsRoot()
	return b.FinishWithFlags(msgTypeOpRequest << 8)
}

func readNativeOpRequest(msg *zaplib.Message) (nativeOpRequest, error) {
	if msg == nil {
		return nativeOpRequest{}, errors.New("egress zap: nil ZAP message")
	}
	if mt := msg.Flags() >> 8; mt != msgTypeOpRequest {
		return nativeOpRequest{}, fmt.Errorf("egress zap: unexpected message type 0x%02x, want 0x%02x", mt, msgTypeOpRequest)
	}
	root := msg.Root()
	hdrs, err := decodeNativeHeadersBinary(root.Bytes(opReqHeaders))
	if err != nil {
		return nativeOpRequest{}, err
	}
	return nativeOpRequest{
		IsAdmin:     root.Bool(opReqIsAdmin),
		EdgeFlags:   root.Uint32(opReqEdgeFlags),
		Permissions: root.Int64(opReqPermissions),
		OpID:        root.Text(opReqOpID),
		TenantID:    root.Text(opReqTenantID),
		UserID:      root.Text(opReqUserID),
		StreamID:    root.Text(opReqStreamID),
		Headers:     hdrs,
		Payload:     root.Bytes(opReqPayload),
	}, nil
}

func buildNativeOpResponse(status, edgeFlags uint32, hdrs []nativeHeaderPair, payload []byte) []byte {
	if status == 0 {
		status = http.StatusOK
	}
	hdrBytes := encodeNativeHeadersBinary(make([]byte, 0, len(hdrs)*32+2), hdrs)
	b := zaplib.NewBuilder(opRespSlotSize + len(hdrBytes) + len(payload) + 64)
	ob := b.StartObject(opRespSlotSize)
	ob.SetUint32(opRespStatus, status)
	ob.SetUint32(opRespEdgeFlags, edgeFlags)
	if len(hdrBytes) > 0 {
		ob.SetBytes(opRespHeaders, hdrBytes)
	}
	if len(payload) > 0 {
		ob.SetBytes(opRespPayload, payload)
	}
	ob.FinishAsRoot()
	return b.FinishWithFlags(msgTypeOpResponse << 8)
}

func readNativeOpResponse(msg *zaplib.Message) (nativeOpResponse, error) {
	if msg == nil {
		return nativeOpResponse{}, errors.New("egress zap: nil ZAP message")
	}
	if mt := msg.Flags() >> 8; mt != msgTypeOpResponse {
		return nativeOpResponse{}, fmt.Errorf("egress zap: unexpected message type 0x%02x, want 0x%02x", mt, msgTypeOpResponse)
	}
	root := msg.Root()
	hdrs, err := decodeNativeHeadersBinary(root.Bytes(opRespHeaders))
	if err != nil {
		return nativeOpResponse{}, err
	}
	return nativeOpResponse{
		Status:    root.Uint32(opRespStatus),
		EdgeFlags: root.Uint32(opRespEdgeFlags),
		Headers:   hdrs,
		Payload:   root.Bytes(opRespPayload),
	}, nil
}

func buildNativeStreamFrame(streamID string, seq uint64, flags uint32, data []byte) []byte {
	b := zaplib.NewBuilder(sfSlotSize + len(streamID) + len(data) + 32)
	ob := b.StartObject(sfSlotSize)
	ob.SetUint64(sfSeq, seq)
	ob.SetUint32(sfFlags, flags)
	ob.SetText(sfStreamID, streamID)
	if len(data) > 0 {
		ob.SetBytes(sfData, data)
	}
	ob.FinishAsRoot()
	return b.FinishWithFlags(msgTypeStreamFrame << 8)
}

func readNativeStreamFrame(msg *zaplib.Message) (nativeStreamFrame, error) {
	if msg == nil {
		return nativeStreamFrame{}, errors.New("egress zap: nil ZAP message")
	}
	if mt := msg.Flags() >> 8; mt != msgTypeStreamFrame {
		return nativeStreamFrame{}, fmt.Errorf("egress zap: unexpected message type 0x%02x, want 0x%02x", mt, msgTypeStreamFrame)
	}
	root := msg.Root()
	return nativeStreamFrame{
		Seq:      root.Uint64(sfSeq),
		Flags:    root.Uint32(sfFlags),
		StreamID: root.Text(sfStreamID),
		Data:     root.Bytes(sfData),
	}, nil
}

func readNativeZAPFrameInto(r *bufio.Reader, buf []byte, maxFrame uint32) ([]byte, error) {
	if maxFrame == 0 {
		maxFrame = maxNativeZAPFrame
	}
	hdr, err := r.Peek(4)
	if err != nil {
		return buf, err
	}
	n := binary.BigEndian.Uint32(hdr)
	if _, err := r.Discard(4); err != nil {
		return buf, err
	}
	if n == 0 {
		return buf, errors.New("egress zap: zero-length frame")
	}
	if n > maxFrame {
		return buf, fmt.Errorf("egress zap: frame size %d exceeds max=%d", n, maxFrame)
	}
	if uint32(cap(buf)) < n {
		buf = make([]byte, n)
	} else {
		buf = buf[:n]
	}
	if _, err := io.ReadFull(r, buf); err != nil {
		return buf, err
	}
	return buf, nil
}

func writeNativeZAPFrame(w io.Writer, wbuf []byte, raw []byte) ([]byte, error) {
	if len(raw) == 0 || uint64(len(raw)) > uint64(maxNativeZAPFrame) {
		return wbuf, fmt.Errorf("egress zap: invalid outgoing frame size %d", len(raw))
	}
	wbuf = wbuf[:0]
	wbuf = binary.BigEndian.AppendUint32(wbuf, uint32(len(raw)))
	wbuf = append(wbuf, raw...)
	_, err := w.Write(wbuf)
	return wbuf, err
}

func isBannedP256PubKey(pub any) bool {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		return k != nil && k.Curve == elliptic.P256()
	case *ecdh.PublicKey:
		return k != nil && k.Curve() == ecdh.P256()
	default:
		return false
	}
}

func checkPQTLSStateNoP256(st *tls.ConnectionState) error {
	if st == nil {
		return nil
	}
	if st.CurveID == tls.CurveP256 || st.CurveID == tls.SecP256r1MLKEM768 {
		return fmt.Errorf("%w: egress zap negotiated banned NIST P-256 curve %v", transport.ErrPurePQRequired, st.CurveID)
	}
	for i, cert := range st.PeerCertificates {
		if cert != nil && isBannedP256PubKey(cert.PublicKey) {
			return fmt.Errorf("%w: egress zap peer cert[%d] uses banned NIST P-256", transport.ErrPurePQRequired, i)
		}
	}
	return nil
}

func verifyStrictPQMLDSACert(cert *x509.Certificate, label string) error {
	if cert == nil {
		return fmt.Errorf("%w: egress: nil %s", transport.ErrPurePQRequired, label)
	}
	if isBannedP256PubKey(cert.PublicKey) {
		return fmt.Errorf("%w: egress: %s uses banned NIST P-256", transport.ErrPurePQRequired, label)
	}
	if cert.PublicKeyAlgorithm != x509.MLDSA || !transport.IsPQCert(cert) {
		return fmt.Errorf("%w: egress: %s uses %v/%v, require FIPS 204 ML-DSA",
			transport.ErrPurePQRequired, label, cert.PublicKeyAlgorithm, cert.SignatureAlgorithm)
	}
	if pub, ok := cert.PublicKey.(*mldsa.PublicKey); ok && pub != nil {
		if pub.Parameters() != mldsa.MLDSA65() && pub.Parameters() != mldsa.MLDSA87() {
			return fmt.Errorf("%w: egress: %s must use ML-DSA-65 or ML-DSA-87", transport.ErrPurePQRequired, label)
		}
	}
	return nil
}

// isZAPPQScheme reports whether scheme names a Pure Native Binary PQ ZAP URL
// scheme. Plain zap:// defaults unconditionally to Pure Native Binary PQ ZAP;
// zap+pq://, zap+native+pq://, and zap+purepq:// remain accepted aliases during
// fleet cutover.
func isZAPPQScheme(scheme string) bool {
	return strings.EqualFold(scheme, schemeZAP) ||
		strings.EqualFold(scheme, schemeZAPPQ) ||
		strings.EqualFold(scheme, schemeZAPNativePQ) ||
		strings.EqualFold(scheme, schemeZAPPurePQ)
}

// isZAPPQURL reports whether raw names a Pure Native Binary PQ ZAP endpoint
// (zap://, zap+pq://, zap+native+pq://, or zap+purepq://).
func isZAPPQURL(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	return strings.HasPrefix(s, schemeZAP+"://") ||
		strings.HasPrefix(s, schemeZAPPQ+"://") ||
		strings.HasPrefix(s, schemeZAPNativePQ+"://") ||
		strings.HasPrefix(s, schemeZAPPurePQ+"://")
}

// loadPurePQClientTLSConfig builds a fail-closed Pure-PQ mTLS 1.3 client config:
//   - TLS 1.3 only (MinVersion = MaxVersion = VersionTLS13)
//   - Key exchange: FIPS 203 MLKEM1024 exclusively (zero hybrid, zero classical curves)
//   - Certificates: FIPS 204 ML-DSA-65/87 client keypair + ML-DSA root CA bundle
//   - NextProtos: nil (Pure Native Binary PQ ZAP 0x82/0x83/0x84)
//   - VerifyConnection enforces P-256 ban + transport.VerifyPurePQTLSState on every dial
func loadPurePQClientTLSConfig(certFile, keyFile, caFile string) (*tls.Config, error) {
	if certFile == "" || keyFile == "" || caFile == "" {
		return nil, errors.New("egress: zap:// requires EGRESS_TLS_CERT, EGRESS_TLS_KEY, and EGRESS_TLS_CA")
	}
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("egress: load Pure-PQ client keypair: %w", err)
	}
	if len(pair.Certificate) == 0 {
		return nil, errors.New("egress: empty Pure-PQ client certificate chain")
	}
	for i, der := range pair.Certificate {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("egress: parse Pure-PQ client cert[%d]: %w", i, err)
		}
		if err := verifyStrictPQMLDSACert(c, fmt.Sprintf("Pure-PQ client cert[%d]", i)); err != nil {
			return nil, err
		}
	}
	caData, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("egress: read Pure-PQ CA %q: %w", caFile, err)
	}
	pool, err := parsePQCertPool(caData)
	if err != nil {
		return nil, fmt.Errorf("egress: parse Pure-PQ CA %q: %w", caFile, err)
	}
	base := &tls.Config{
		Certificates:           []tls.Certificate{pair},
		RootCAs:                pool,
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{tls.MLKEM1024},
		SessionTicketsDisabled: true,
		NextProtos:             nil,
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

type nativePQPooledConn struct {
	c    *tls.Conn
	br   *bufio.Reader
	wbuf []byte
	rbuf []byte
}

// purePQZAPTransport is an http.RoundTripper that speaks Pure Native Binary
// PQ ZAP (0x82 OpRequest / 0x83 OpResponse / 0x84 StreamFrame, NextProtos nil)
// over Strict Pure-PQ mTLS 1.3 (ML-KEM-1024 + FIPS 204 ML-DSA-65/87).
//
// Requests targeting zap://, zap+pq://, zap+native+pq://, or zap+purepq:// URLs
// (or hosts registered in zapHosts for SDKs such as kmsclient that validate an
// http:// scheme before delegating to HTTPClient) ALWAYS traverse Pure-PQ mTLS
// 1.3 ZAP — never downgraded to HTTP.
type purePQZAPTransport struct {
	baseTLS     *tls.Config
	dialTimeout time.Duration
	zapHosts    map[string]bool
	fallback    http.RoundTripper
	streamSeq   atomic.Uint64

	mu   sync.Mutex
	idle map[string][]*nativePQPooledConn
}

func newPurePQZAPTransport(certFile, keyFile, caFile string, zapHosts map[string]bool) (*purePQZAPTransport, error) {
	tlsCfg, err := loadPurePQClientTLSConfig(certFile, keyFile, caFile)
	if err != nil {
		return nil, err
	}
	return &purePQZAPTransport{
		baseTLS:     tlsCfg,
		dialTimeout: defaultZAPPQDialTime,
		zapHosts:    zapHosts,
		fallback:    fabric.HTTPTransport(nil),
		idle:        make(map[string][]*nativePQPooledConn),
	}, nil
}

func (t *purePQZAPTransport) CloseIdleConnections() {
	if t == nil {
		return
	}
	t.mu.Lock()
	conns := t.idle
	t.idle = make(map[string][]*nativePQPooledConn)
	t.mu.Unlock()
	for _, list := range conns {
		for _, pc := range list {
			_ = pc.c.Close()
		}
	}
}

func (t *purePQZAPTransport) shouldUseZAP(u *url.URL) bool {
	if u == nil {
		return false
	}
	if isZAPPQScheme(u.Scheme) {
		return true
	}
	if len(t.zapHosts) > 0 && t.zapHosts[strings.ToLower(u.Host)] {
		return true
	}
	return false
}

// resolveZAPPQAddr resolves the host:port dial target for a Pure Native Binary
// PQ ZAP URL. Port-less hosts default to canonical port 9999 (defaultZAPPQPort);
// explicit :port values (such as :9653 during cutover) are preserved verbatim.
func resolveZAPPQAddr(u *url.URL) (string, error) {
	if u == nil {
		return "", errors.New("egress: zap+pq request missing url")
	}
	host := u.Hostname()
	if host == "" {
		return "", errors.New("egress: zap+pq request missing host")
	}
	port := u.Port()
	if port == "" {
		port = defaultZAPPQPort
	}
	return net.JoinHostPort(host, port), nil
}

func (t *purePQZAPTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !t.shouldUseZAP(req.URL) {
		fb := t.fallback
		if fb == nil {
			fb = fabric.HTTPTransport(nil)
		}
		return fb.RoundTrip(req)
	}

	addr, err := resolveZAPPQAddr(req.URL)
	if err != nil {
		return nil, err
	}
	serverName := req.URL.Hostname()

	ctx := req.Context()
	if err := ctx.Err(); err != nil {
		return nil, context.Cause(ctx)
	}

	opReq, err := t.httpRequestToNativeOp(req, addr)
	if err != nil {
		return nil, err
	}
	wireBytes := buildNativeOpRequest(opReq)
	if len(wireBytes) == 0 || uint64(len(wireBytes)) > uint64(maxNativeZAPFrame) {
		return nil, fmt.Errorf("egress: zap+pq invalid request frame size %d", len(wireBytes))
	}

	// Try a pooled idle connection once; if the server closed an idle socket,
	// flush stale entries and transparently redial a fresh Pure-PQ mTLS 1.3 connection.
	if pc := t.getIdle(addr); pc != nil {
		resp, stale, err := t.exchange(ctx, req, addr, pc, wireBytes)
		if err == nil {
			return resp, nil
		}
		if ctx.Err() != nil {
			return nil, err
		}
		if stale {
			t.flushIdle(addr)
		}
	}

	pc, err := t.dial(ctx, addr, serverName)
	if err != nil {
		return nil, err
	}
	resp, _, err := t.exchange(ctx, req, addr, pc, wireBytes)
	if err != nil {
		return nil, err
	}
	return resp, nil
}

func (t *purePQZAPTransport) dial(ctx context.Context, addr, serverName string) (*nativePQPooledConn, error) {
	cfg := t.baseTLS.Clone()
	cfg.NextProtos = nil
	var (
		rawConn net.Conn
		err     error
	)
	if svc, ok := fabric.ServiceName(addr); ok {
		if len(cfg.Certificates) > 0 {
			cfg.ServerName = fabric.MeshServerName(serverName, cfg.Certificates[0])
		} else if serverName != "" {
			cfg.ServerName = serverName
		}
		dialCtx := ctx
		var cancel context.CancelFunc
		if t.dialTimeout > 0 {
			if _, hasDeadline := ctx.Deadline(); !hasDeadline {
				dialCtx, cancel = context.WithTimeout(ctx, t.dialTimeout)
				defer cancel()
			}
		}
		rawConn, err = fabric.DialContext(dialCtx, svc)
	} else {
		if serverName != "" {
			cfg.ServerName = serverName
		}
		rawConn, err = (&net.Dialer{Timeout: t.dialTimeout, KeepAlive: 30 * time.Second}).DialContext(ctx, "tcp", addr)
		if err == nil {
			if tcp, ok := rawConn.(*net.TCPConn); ok {
				_ = tcp.SetNoDelay(true)
				_ = tcp.SetKeepAlive(true)
				_ = tcp.SetKeepAlivePeriod(30 * time.Second)
			}
		}
	}
	if err != nil {
		return nil, fmt.Errorf("egress: zap+pq dial %s: %w", addr, err)
	}
	tc := tls.Client(rawConn, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = tc.Close()
		return nil, fmt.Errorf("egress: zap+pq handshake %s: %w", addr, err)
	}
	st := tc.ConnectionState()
	if err := checkPQTLSStateNoP256(&st); err != nil {
		_ = tc.Close()
		return nil, fmt.Errorf("egress: zap+pq verify %s: %w", addr, err)
	}
	if err := transport.VerifyPurePQTLSState(&st); err != nil {
		_ = tc.Close()
		return nil, fmt.Errorf("egress: zap+pq verify %s: %w", addr, err)
	}
	return &nativePQPooledConn{
		c:  tc,
		br: bufio.NewReaderSize(tc, zapConnReadBufSize),
	}, nil
}

func (t *purePQZAPTransport) exchange(
	ctx context.Context,
	req *http.Request,
	addr string,
	pc *nativePQPooledConn,
	wireBytes []byte,
) (*http.Response, bool, error) {
	stop := context.AfterFunc(ctx, func() { _ = pc.c.Close() })
	abort := func(err error) (*http.Response, bool, error) {
		stop()
		_ = pc.c.Close()
		if ctx.Err() != nil {
			return nil, false, context.Cause(ctx)
		}
		return nil, isStaleZAPConnErr(err), err
	}

	deadline, hasDeadline := ctx.Deadline()
	if !hasDeadline {
		deadline = time.Now().Add(defaultZAPPQIORequest)
	}
	if err := pc.c.SetDeadline(deadline); err != nil {
		return abort(err)
	}

	var err error
	pc.wbuf, err = writeNativeZAPFrame(pc.c, pc.wbuf, wireBytes)
	if err != nil {
		return abort(fmt.Errorf("egress: zap+pq write op request: %w", err))
	}

	pc.rbuf, err = readNativeZAPFrameInto(pc.br, pc.rbuf, maxNativeZAPFrame)
	if err != nil {
		return abort(fmt.Errorf("egress: zap+pq read op response: %w", err))
	}
	respMsg, err := zaplib.Parse(pc.rbuf)
	if err != nil {
		return abort(fmt.Errorf("egress: zap+pq parse op response: %w", err))
	}
	opResp, err := readNativeOpResponse(respMsg)
	if err != nil {
		return abort(err)
	}

	status := int(opResp.Status)
	if status == 0 {
		status = http.StatusOK
	}
	header := make(http.Header, len(opResp.Headers))
	for _, kv := range opResp.Headers {
		k := textproto.CanonicalMIMEHeaderKey(kv.Key)
		header[k] = append(header[k], kv.Value)
	}
	st := pc.c.ConnectionState()

	if opResp.EdgeFlags&edgeFlagStreaming != 0 {
		if !hasDeadline {
			_ = pc.c.SetDeadline(time.Time{})
		}
		sb := &nativeZAPStreamBody{
			t:       t,
			addr:    addr,
			pc:      pc,
			ctx:     ctx,
			stop:    stop,
			pending: append([]byte(nil), opResp.Payload...),
		}
		return &http.Response{
			StatusCode:    status,
			Status:        fmt.Sprintf("%d %s", status, http.StatusText(status)),
			Proto:         "ZAP/1.0",
			ProtoMajor:    1,
			ProtoMinor:    0,
			Header:        header,
			Body:          sb,
			ContentLength: -1,
			Request:       req,
			TLS:           &st,
		}, false, nil
	}

	var bodyReader io.ReadCloser = http.NoBody
	payloadLen := len(opResp.Payload)
	if payloadLen > 0 {
		payload := make([]byte, payloadLen)
		copy(payload, opResp.Payload)
		bodyReader = io.NopCloser(bytes.NewReader(payload))
	}
	if !stop() {
		_ = pc.c.Close()
		return nil, false, context.Cause(ctx)
	}
	_ = pc.c.SetDeadline(time.Time{})
	t.putIdle(addr, pc)

	return &http.Response{
		StatusCode:    status,
		Status:        fmt.Sprintf("%d %s", status, http.StatusText(status)),
		Proto:         "ZAP/1.0",
		ProtoMajor:    1,
		ProtoMinor:    0,
		Header:        header,
		Body:          bodyReader,
		ContentLength: int64(payloadLen),
		Request:       req,
		TLS:           &st,
	}, false, nil
}

type nativeZAPStreamBody struct {
	t       *purePQZAPTransport
	addr    string
	pc      *nativePQPooledConn
	ctx     context.Context
	stop    func() bool
	pending []byte
	eof     bool
	closed  bool
	mu      sync.Mutex
}

func (b *nativeZAPStreamBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if len(b.pending) > 0 {
		n := copy(p, b.pending)
		b.pending = b.pending[n:]
		return n, nil
	}
	if b.eof {
		return 0, io.EOF
	}
	if b.closed {
		return 0, io.ErrClosedPipe
	}
	if err := b.ctx.Err(); err != nil {
		b.abortLocked()
		return 0, context.Cause(b.ctx)
	}

	for {
		if d, ok := b.ctx.Deadline(); ok {
			_ = b.pc.c.SetReadDeadline(d)
		} else {
			_ = b.pc.c.SetReadDeadline(time.Time{})
		}
		var err error
		b.pc.rbuf, err = readNativeZAPFrameInto(b.pc.br, b.pc.rbuf, maxNativeZAPFrame)
		if err != nil {
			b.abortLocked()
			if b.ctx.Err() != nil {
				return 0, context.Cause(b.ctx)
			}
			return 0, err
		}
		msg, err := zaplib.Parse(b.pc.rbuf)
		if err != nil {
			b.abortLocked()
			return 0, err
		}
		frame, err := readNativeStreamFrame(msg)
		if err != nil {
			b.abortLocked()
			return 0, err
		}
		if frame.Flags&streamFlagCancel != 0 {
			b.abortLocked()
			return 0, context.Canceled
		}
		if len(frame.Data) > 0 {
			n := copy(p, frame.Data)
			if n < len(frame.Data) {
				b.pending = append(b.pending[:0], frame.Data[n:]...)
			}
			if frame.Flags&streamFlagEnd != 0 {
				b.finishCleanLocked()
			}
			return n, nil
		}
		if frame.Flags&streamFlagEnd != 0 {
			b.finishCleanLocked()
			return 0, io.EOF
		}
	}
}

func (b *nativeZAPStreamBody) finishCleanLocked() {
	if b.eof {
		return
	}
	b.eof = true
	if b.pc != nil {
		if b.stop != nil && !b.stop() {
			_ = b.pc.c.Close()
		} else {
			_ = b.pc.c.SetDeadline(time.Time{})
			b.t.putIdle(b.addr, b.pc)
		}
		b.pc = nil
	}
}

func (b *nativeZAPStreamBody) abortLocked() {
	b.closed = true
	b.eof = true
	if b.stop != nil {
		b.stop()
	}
	if b.pc != nil {
		_ = b.pc.c.Close()
		b.pc = nil
	}
}

func (b *nativeZAPStreamBody) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil
	}
	if b.eof {
		b.closed = true
		return nil
	}
	// Drain a small trailing streamFlagEnd so the Pure-PQ mTLS connection
	// returns cleanly to the idle pool instead of forcing a new PQ handshake.
	if b.pc != nil && b.ctx.Err() == nil {
		_ = b.pc.c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		drained := 0
		for drained <= streamCloseDrainLimit {
			var err error
			b.pc.rbuf, err = readNativeZAPFrameInto(b.pc.br, b.pc.rbuf, maxNativeZAPFrame)
			if err != nil {
				break
			}
			msg, err := zaplib.Parse(b.pc.rbuf)
			if err != nil {
				break
			}
			frame, err := readNativeStreamFrame(msg)
			if err != nil {
				break
			}
			drained += len(frame.Data)
			if frame.Flags&streamFlagEnd != 0 {
				b.closed = true
				b.finishCleanLocked()
				return nil
			}
			if frame.Flags&streamFlagCancel != 0 {
				break
			}
		}
	}
	b.abortLocked()
	return nil
}

func (t *purePQZAPTransport) getIdle(addr string) *nativePQPooledConn {
	t.mu.Lock()
	defer t.mu.Unlock()
	list := t.idle[addr]
	if len(list) == 0 {
		return nil
	}
	pc := list[len(list)-1]
	list[len(list)-1] = nil
	t.idle[addr] = list[:len(list)-1]
	return pc
}

func (t *purePQZAPTransport) putIdle(addr string, pc *nativePQPooledConn) {
	t.mu.Lock()
	list := t.idle[addr]
	if len(list) >= maxIdleZAPPQPerHost {
		t.mu.Unlock()
		_ = pc.c.Close()
		return
	}
	t.idle[addr] = append(list, pc)
	t.mu.Unlock()
}

func (t *purePQZAPTransport) flushIdle(addr string) {
	t.mu.Lock()
	list := t.idle[addr]
	delete(t.idle, addr)
	t.mu.Unlock()
	for _, pc := range list {
		_ = pc.c.Close()
	}
}

func (t *purePQZAPTransport) httpRequestToNativeOp(req *http.Request, targetAddr string) (nativeOpRequest, error) {
	maxBody := int64(maxNativeZAPFrame)
	var payload []byte
	if req.Body != nil && req.Body != http.NoBody {
		body, err := io.ReadAll(io.LimitReader(req.Body, maxBody+1))
		_ = req.Body.Close()
		if err != nil {
			return nativeOpRequest{}, fmt.Errorf("egress: zap+pq read request body: %w", err)
		}
		if int64(len(body)) > maxBody {
			return nativeOpRequest{}, errors.New("egress: zap+pq request body exceeds max frame size")
		}
		payload = body
	}

	method := req.Method
	if method == "" {
		method = http.MethodGet
	}
	opID := method + " " + req.URL.RequestURI()

	var edgeFlags uint32
	if strings.Contains(req.Header.Get("Accept"), "text/event-stream") ||
		strings.Contains(req.URL.RawQuery, "stream=true") {
		edgeFlags |= edgeFlagStreaming
	}

	pairs := make([]nativeHeaderPair, 0, len(req.Header)+1)
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	if host == "" {
		host = targetAddr
	}
	if host != "" {
		pairs = append(pairs, nativeHeaderPair{Key: "Host", Value: host})
	}
	for k, vals := range req.Header {
		ck := textproto.CanonicalMIMEHeaderKey(k)
		if ck == "Host" && host != "" {
			continue
		}
		for _, v := range vals {
			pairs = append(pairs, nativeHeaderPair{Key: ck, Value: v})
		}
	}

	var streamID string
	if edgeFlags&edgeFlagStreaming != 0 {
		streamID = "s-" + strconv.FormatUint(t.streamSeq.Add(1), 10)
	}

	return nativeOpRequest{
		OpID:      opID,
		EdgeFlags: edgeFlags,
		StreamID:  streamID,
		Headers:   pairs,
		Payload:   payload,
	}, nil
}

func isStaleZAPConnErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, net.ErrClosed) || errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNRESET) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "EOF") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "use of closed network connection")
}

// rewriteZAPPQToHTTP replaces a zap://, zap+pq://, zap+native+pq://, or
// zap+purepq:// scheme with http:// and records the target host in zapHosts so
// purePQZAPTransport routes it over Pure Native Binary PQ ZAP even through SDKs
// (such as kmsclient) that require an http(s):// scheme. Port-less endpoints
// default to canonical port 9999 (defaultZAPPQPort) while preserving explicit
// :port values verbatim, and register both the original host and resolved
// host:port keys in zapHosts.
func rewriteZAPPQToHTTP(raw string, zapHosts map[string]bool) (string, error) {
	if !isZAPPQURL(raw) {
		return raw, nil
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("egress: invalid zap endpoint %q", raw)
	}
	addr, err := resolveZAPPQAddr(u)
	if err != nil {
		return "", fmt.Errorf("egress: invalid zap endpoint %q", raw)
	}
	origHost := strings.ToLower(u.Host)
	resolvedHost := strings.ToLower(addr)
	if zapHosts != nil {
		zapHosts[origHost] = true
		zapHosts[resolvedHost] = true
	}
	u.Scheme = "http"
	u.Host = addr
	return u.String(), nil
}
