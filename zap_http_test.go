package egress

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/valyala/fasthttp"
	"zap-proto.io/go/transport"
	zaphttp "zap-proto.io/http"
)

// zapPort serves h on a loopback ZAP port and returns its address and the
// client side of its TLS, which offers the given protocols.
func zapPort(t *testing.T, h fasthttp.RequestHandler) (string, func(protocols ...string) *tls.Config) {
	t.Helper()
	pki := makeTestMLDSAPKI(t)
	cfg, err := loadPQTLSServerConfig(pki.certFile, pki.keyFile, pki.caFile)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &pqZAPServer{addr: ln.Addr().String(), tlsCfg: cfg, handler: h}
	go func() { _ = srv.serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String(), func(protocols ...string) *tls.Config {
		return transport.PurePQTLSConfig(&tls.Config{
			Certificates: []tls.Certificate{pki.pair},
			RootCAs:      pki.caPool,
			ServerName:   "localhost",
			NextProtos:   protocols,
		})
	}
}

func eightChunks(ctx *fasthttp.RequestCtx) {
	if string(ctx.Path()) != "/stream" {
		ctx.Response.Header.SetContentType("application/json")
		ctx.SetBodyString(`{"host":"` + string(ctx.Host()) + `"}`)
		return
	}
	ctx.Response.Header.SetContentType("text/event-stream")
	ctx.SetBodyStreamWriter(func(w *bufio.Writer) {
		for i := range 8 {
			_, _ = fmt.Fprintf(w, "data: chunk-%d\n\n", i)
			_ = w.Flush()
		}
		_, _ = w.WriteString("data: [DONE]\n\n")
		_ = w.Flush()
	})
}

func httpFrame(t *testing.T, path string) []byte {
	t.Helper()
	var req fasthttp.Request
	req.Header.SetMethod(http.MethodPost)
	req.SetRequestURI(path)
	req.Header.SetHost("egress.zt")
	frame, err := zaphttp.MarshalRequest(&req)
	if err != nil {
		t.Fatal(err)
	}
	return frame
}

func TestHTTPFramesAreAnsweredInKind(t *testing.T) {
	addr, client := zapPort(t, eightChunks)
	cfg := client()
	tr := zaphttp.Dial("tcp", addr)
	tr.SetDialContext(func(ctx context.Context, network, a string) (net.Conn, error) {
		return (&tls.Dialer{Config: cfg}).DialContext(ctx, network, a)
	})
	defer tr.CloseIdleConnections()

	// One connection carries them all, so each answer must end where the next begins.
	for _, path := range []string{"/healthz", "/stream", "/healthz"} {
		var req fasthttp.Request
		var resp fasthttp.Response
		req.Header.SetMethod(http.MethodPost)
		req.SetRequestURI(path)
		req.Header.SetHost("egress.zt")
		if err := tr.Do(&req, &resp); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		body := resp.Body()
		if resp.StatusCode() != http.StatusOK {
			t.Fatalf("%s = %d %q", path, resp.StatusCode(), body)
		}
		if path == "/healthz" && string(body) != `{"host":"egress.zt"}` {
			t.Fatalf("%s body = %q", path, body)
		}
		if path == "/stream" && (bytes.Count(body, []byte("chunk-")) != 8 || !bytes.HasSuffix(body, []byte("[DONE]\n\n"))) {
			t.Fatalf("stream = %q", body)
		}
	}
}

func TestStreamsShareOneConnection(t *testing.T) {
	addr, client := zapPort(t, eightChunks)
	conn, err := transport.DialStripedPurePQ("tcp", addr, client(zapStreamALPN), 2)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if st := conn.TLS(); st == nil || st.NegotiatedProtocol != zapStreamALPN {
		t.Fatalf("negotiated %+v, want %q", st, zapStreamALPN)
	}

	frame := httpFrame(t, "/stream")
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for range 16 {
		wg.Go(func() {
			s, err := conn.OpenStream(1, frame)
			if err != nil {
				errs <- err
				return
			}
			defer func() { _ = s.CloseSend() }()
			head, err := s.Recv()
			if err != nil {
				errs <- err
				return
			}
			var resp fasthttp.Response
			if err := zaphttp.UnmarshalResponseHead(head, &resp); err != nil {
				errs <- err
				return
			}
			var body bytes.Buffer
			for {
				piece, err := s.Recv()
				if errors.Is(err, io.EOF) {
					break
				}
				if err != nil {
					errs <- err
					return
				}
				body.Write(piece)
			}
			if bytes.Count(body.Bytes(), []byte("chunk-")) != 8 || !bytes.HasSuffix(body.Bytes(), []byte("[DONE]\n\n")) {
				errs <- fmt.Errorf("stream = %q", body.String())
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}

	s, err := conn.OpenStream(1, httpFrame(t, "/healthz"))
	if err != nil {
		t.Fatal(err)
	}
	msg, err := s.Recv()
	if err != nil {
		t.Fatal(err)
	}
	var resp fasthttp.Response
	if err := zaphttp.UnmarshalResponse(msg, &resp); err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode() != http.StatusOK || string(resp.Body()) != `{"host":"egress.zt"}` {
		t.Fatalf("unary on a stream = %d %q", resp.StatusCode(), resp.Body())
	}
}

// A caller that hangs up ends its request, in either HTTP-framed form.
func TestAnHTTPFramedCallerWhoLeavesIsSeen(t *testing.T) {
	for _, protocol := range []string{"", zapStreamALPN} {
		t.Run("protocol "+protocol, func(t *testing.T) {
			entered, left := make(chan struct{}), make(chan bool, 1)
			addr, client := zapPort(t, func(ctx *fasthttp.RequestCtx) {
				caller, _ := ctx.UserValue(zapCallerKey).(context.Context)
				close(entered)
				select {
				case <-caller.Done():
					left <- true
				case <-time.After(10 * time.Second):
					left <- false
				}
			})
			var hangUp func() error
			if protocol == "" {
				conn, err := tls.Dial("tcp", addr, client())
				if err != nil {
					t.Fatal(err)
				}
				if _, err := writeNativeZAPFrame(conn, nil, httpFrame(t, "/")); err != nil {
					t.Fatal(err)
				}
				hangUp = conn.Close
			} else {
				conn, err := transport.DialStripedPurePQ("tcp", addr, client(protocol), 1)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := conn.OpenStream(1, httpFrame(t, "/")); err != nil {
					t.Fatal(err)
				}
				hangUp = conn.Close
			}
			<-entered
			if err := hangUp(); err != nil {
				t.Fatal(err)
			}
			if !<-left {
				t.Fatal("the request went on after its caller left")
			}
		})
	}
}
