package egress

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/valyala/fasthttp"
	"hanzo.ai/fabric"
	"zap-proto.io/go/transport"
	zaphttp "zap-proto.io/http"
)

const (
	schemeZAPPQ           = "zap+pq"
	defaultZAPPQPort      = "9653"
	maxIdleZAPPQPerHost   = 8
	defaultZAPPQDialTime  = 5 * time.Second
	defaultZAPPQIORequest = 15 * time.Second
)

// isZAPPQURL reports whether raw names a Pure-PQ mTLS 1.3 ZAP endpoint
// (zap+pq://host:port[/path]).
func isZAPPQURL(raw string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(raw)), schemeZAPPQ+"://")
}

// loadPurePQClientTLSConfig builds a fail-closed Pure-PQ mTLS 1.3 client config:
//   - TLS 1.3 only (MinVersion = MaxVersion = VersionTLS13)
//   - Key exchange: FIPS 203 MLKEM1024 exclusively (zero hybrid, zero classical curves)
//   - Certificates: FIPS 204 ML-DSA client keypair + ML-DSA root CA bundle
//   - VerifyConnection enforces transport.VerifyPurePQTLSState on every dial
func loadPurePQClientTLSConfig(certFile, keyFile, caFile string) (*tls.Config, error) {
	if certFile == "" || keyFile == "" || caFile == "" {
		return nil, errors.New("egress: zap+pq:// requires EGRESS_TLS_CERT, EGRESS_TLS_KEY, and EGRESS_TLS_CA")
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
		if !transport.IsPQCert(c) {
			return nil, fmt.Errorf("egress: Pure-PQ client cert[%d] uses %v/%v, require FIPS 204 ML-DSA",
				i, c.PublicKeyAlgorithm, c.SignatureAlgorithm)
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
		Certificates:     []tls.Certificate{pair},
		RootCAs:          pool,
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
	}
	return transport.PurePQTLSConfig(base), nil
}

// purePQZAPTransport is an http.RoundTripper that speaks length-prefixed
// zap-proto.io/http binary frames over Pure-PQ mTLS 1.3 (ML-KEM-1024 + ML-DSA).
//
// Requests targeting zap+pq:// URLs (or hosts registered in zapHosts for SDKs
// such as kmsclient that validate an http:// scheme before delegating to
// HTTPClient) ALWAYS traverse Pure-PQ mTLS 1.3 ZAP — never downgraded to HTTP.
type purePQZAPTransport struct {
	baseTLS     *tls.Config
	dialTimeout time.Duration
	zapHosts    map[string]bool
	fallback    http.RoundTripper

	mu   sync.Mutex
	idle map[string][]*tls.Conn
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
		idle:        make(map[string][]*tls.Conn),
	}, nil
}

func (t *purePQZAPTransport) CloseIdleConnections() {
	if t == nil {
		return
	}
	t.mu.Lock()
	conns := t.idle
	t.idle = make(map[string][]*tls.Conn)
	t.mu.Unlock()
	for _, list := range conns {
		for _, c := range list {
			_ = c.Close()
		}
	}
}

func (t *purePQZAPTransport) shouldUseZAP(u *url.URL) bool {
	if u == nil {
		return false
	}
	if strings.EqualFold(u.Scheme, schemeZAPPQ) {
		return true
	}
	if len(t.zapHosts) > 0 && t.zapHosts[strings.ToLower(u.Host)] {
		return true
	}
	return false
}

func (t *purePQZAPTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !t.shouldUseZAP(req.URL) {
		fb := t.fallback
		if fb == nil {
			fb = fabric.HTTPTransport(nil)
		}
		return fb.RoundTrip(req)
	}

	addr := req.URL.Host
	if addr == "" {
		return nil, errors.New("egress: zap+pq request missing host")
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(addr, defaultZAPPQPort)
	}
	serverName := req.URL.Hostname()

	frame, err := marshalHTTPRequestToZAP(req)
	if err != nil {
		return nil, err
	}
	wire := make([]byte, 4+len(frame))
	binary.BigEndian.PutUint32(wire[:4], uint32(len(frame)))
	copy(wire[4:], frame)

	// Try a pooled idle connection once; if the server closed an idle socket,
	// transparently redial a fresh Pure-PQ mTLS 1.3 connection.
	if conn := t.getIdle(addr); conn != nil {
		resp, err := t.exchange(req.Context(), req, conn, wire)
		if err == nil {
			t.putIdle(addr, conn)
			return resp, nil
		}
		_ = conn.Close()
		if req.Context().Err() != nil {
			return nil, err
		}
	}

	conn, err := t.dial(req.Context(), addr, serverName)
	if err != nil {
		return nil, err
	}
	resp, err := t.exchange(req.Context(), req, conn, wire)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	t.putIdle(addr, conn)
	return resp, nil
}

func (t *purePQZAPTransport) dial(ctx context.Context, addr, serverName string) (*tls.Conn, error) {
	cfg := t.baseTLS.Clone()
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
		rawConn, err = (&net.Dialer{Timeout: t.dialTimeout}).DialContext(ctx, "tcp", addr)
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
	if err := transport.VerifyPurePQTLSState(&st); err != nil {
		_ = tc.Close()
		return nil, fmt.Errorf("egress: zap+pq verify %s: %w", addr, err)
	}
	return tc, nil
}

func (t *purePQZAPTransport) exchange(ctx context.Context, req *http.Request, conn *tls.Conn, wire []byte) (*http.Response, error) {
	deadline, hasDeadline := ctx.Deadline()
	if !hasDeadline {
		deadline = time.Now().Add(defaultZAPPQIORequest)
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	if _, err := conn.Write(wire); err != nil {
		return nil, err
	}
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > zaphttp.MaxFrameSize {
		return nil, fmt.Errorf("egress: zap+pq invalid response frame length %d", n)
	}
	rbuf := make([]byte, n)
	if _, err := io.ReadFull(conn, rbuf); err != nil {
		return nil, err
	}

	var fresp fasthttp.Response
	var body []byte
	ft, ftErr := zaphttp.FrameTypeOf(rbuf)
	if ftErr == nil && ft == zaphttp.FrameResponseHead {
		if err := zaphttp.UnmarshalResponseHead(rbuf, &fresp); err != nil {
			return nil, fmt.Errorf("egress: zap+pq unmarshal head: %w", err)
		}
		var out bytes.Buffer
		for {
			if _, err := io.ReadFull(conn, hdr[:]); err != nil {
				return nil, err
			}
			cn := binary.BigEndian.Uint32(hdr[:])
			if cn == 0 || cn > zaphttp.MaxFrameSize {
				return nil, fmt.Errorf("egress: zap+pq invalid stream frame length %d", cn)
			}
			cbuf := make([]byte, cn)
			if _, err := io.ReadFull(conn, cbuf); err != nil {
				return nil, err
			}
			cft, err := zaphttp.FrameTypeOf(cbuf)
			if err != nil {
				return nil, err
			}
			switch cft {
			case zaphttp.FrameData:
				chunk, err := zaphttp.DataChunkOf(cbuf)
				if err != nil {
					return nil, err
				}
				out.Write(chunk)
			case zaphttp.FrameEnd:
				body = out.Bytes()
				goto done
			default:
				return nil, fmt.Errorf("egress: zap+pq unexpected stream frame type 0x%04x", cft)
			}
		}
	} else {
		if err := zaphttp.UnmarshalResponse(rbuf, &fresp); err != nil {
			return nil, fmt.Errorf("egress: zap+pq unmarshal response: %w", err)
		}
		body = bytes.Clone(fresp.Body())
	}

done:
	header := make(http.Header)
	fresp.Header.VisitAll(func(k, v []byte) {
		header.Add(string(k), string(v))
	})
	st := conn.ConnectionState()
	return &http.Response{
		StatusCode:    fresp.StatusCode(),
		Status:        fmt.Sprintf("%d %s", fresp.StatusCode(), http.StatusText(fresp.StatusCode())),
		Proto:         "ZAP/1.0",
		ProtoMajor:    1,
		ProtoMinor:    0,
		Header:        header,
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
		TLS:           &st,
	}, nil
}

func (t *purePQZAPTransport) getIdle(addr string) *tls.Conn {
	t.mu.Lock()
	defer t.mu.Unlock()
	list := t.idle[addr]
	if len(list) == 0 {
		return nil
	}
	c := list[len(list)-1]
	t.idle[addr] = list[:len(list)-1]
	return c
}

func (t *purePQZAPTransport) putIdle(addr string, conn *tls.Conn) {
	t.mu.Lock()
	list := t.idle[addr]
	if len(list) >= maxIdleZAPPQPerHost {
		t.mu.Unlock()
		_ = conn.Close()
		return
	}
	t.idle[addr] = append(list, conn)
	t.mu.Unlock()
}

func marshalHTTPRequestToZAP(req *http.Request) ([]byte, error) {
	var freq fasthttp.Request
	method := req.Method
	if method == "" {
		method = http.MethodGet
	}
	freq.Header.SetMethod(method)
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	freq.SetRequestURI("http://" + host + req.URL.RequestURI())
	freq.Header.SetHost(host)
	for k, vals := range req.Header {
		for i, v := range vals {
			if i == 0 {
				freq.Header.Set(k, v)
			} else {
				freq.Header.Add(k, v)
			}
		}
	}
	if req.Body != nil {
		defer func() { _ = req.Body.Close() }()
		body, err := io.ReadAll(io.LimitReader(req.Body, zaphttp.MaxFrameSize+1))
		if err != nil {
			return nil, err
		}
		if len(body) > zaphttp.MaxFrameSize {
			return nil, errors.New("egress: zap+pq request body exceeds MaxFrameSize")
		}
		freq.SetBodyRaw(body)
	}
	return zaphttp.MarshalRequest(&freq)
}

// rewriteZAPPQToHTTP replaces a zap+pq:// scheme with http:// and records the
// target host in zapHosts so purePQZAPTransport routes it over Pure-PQ mTLS 1.3
// ZAP even through SDKs (such as kmsclient) that require an http(s):// scheme.
func rewriteZAPPQToHTTP(raw string, zapHosts map[string]bool) (string, error) {
	if !isZAPPQURL(raw) {
		return raw, nil
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("egress: invalid zap+pq endpoint %q", raw)
	}
	zapHosts[strings.ToLower(u.Host)] = true
	u.Scheme = "http"
	return u.String(), nil
}
