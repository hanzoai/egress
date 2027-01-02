package egress

import (
	"context"
	"crypto/tls"
	"net"
	"sync"

	"github.com/valyala/fasthttp"
	"zap-proto.io/go/transport"
	zaphttp "zap-proto.io/http"
)

// zapStreamALPN is offered by a caller that sends many HTTP-framed requests
// over one connection, a stream each.
const zapStreamALPN = "zap-stream/1"

// zapCallerTLS is cfg for a port that answers every caller in the form it
// speaks: native frames, zap-proto.io/http frames, and zap-proto.io/http
// requests multiplexed under zapStreamALPN. The first two offer no protocol.
func zapCallerTLS(cfg *tls.Config) *tls.Config {
	cfg = cfg.Clone()
	cfg.NextProtos = []string{zapStreamALPN, "zap-http/1"}
	return cfg
}

// isHTTPFrame reports whether frame is a zap-proto.io/http request.
func isHTTPFrame(frame []byte) bool {
	kind, err := zaphttp.FrameTypeOf(frame)
	return err == nil && kind == zaphttp.FrameRequest
}

// serveHTTPFrame runs one zap-proto.io/http request. send carries one message
// to the caller: the whole response, or its head and then the body as it
// comes. framed marks the pieces of a body and its end, which a connection
// needs and a stream of its own does not.
func (z *pqZAPServer) serveHTTPFrame(caller context.Context, peer net.Conn, frame []byte, send func([]byte) error, framed bool) error {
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

	if err := zaphttp.UnmarshalRequest(frame, &ctx.Request); err != nil {
		ctx.Response.SetStatusCode(fasthttp.StatusBadRequest)
		ctx.Response.Header.SetContentType("text/plain; charset=utf-8")
		ctx.Response.SetBodyString("malformed request frame: " + err.Error())
	} else {
		ctx.SetUserValue(zapCallerKey, caller)
		z.handle(ctx)
	}

	if !ctx.Response.IsBodyStream() {
		msg, err := zaphttp.MarshalResponse(&ctx.Response)
		if err != nil {
			return err
		}
		return send(msg)
	}
	head, err := zaphttp.MarshalResponseHead(&ctx.Response)
	if err != nil {
		return err
	}
	if err := send(head); err != nil {
		return err
	}
	if err := ctx.Response.BodyWriteTo(httpPieces{send, framed}); err != nil {
		return err
	}
	if framed {
		return send(zaphttp.MarshalEnd(nil))
	}
	return nil
}

// httpPieces sends each write of a streamed body as one message.
type httpPieces struct {
	send   func([]byte) error
	framed bool
}

func (h httpPieces) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	msg := p
	if h.framed {
		msg = zaphttp.MarshalData(p)
	}
	if err := h.send(msg); err != nil {
		return 0, err
	}
	return len(p), nil
}

// serveStreams answers the requests multiplexed on conn until it ends.
func (z *pqZAPServer) serveStreams(conn net.Conn, peer net.Conn) {
	ended := &endingConn{Conn: conn, end: make(chan struct{})}
	mux := transport.NewStreamConn(ended, nil, func(_ uint32, frame []byte, s transport.Stream) {
		_ = z.serveHTTPFrame(s.Context(), peer, frame, s.Send, false)
	})
	defer mux.Close()
	<-ended.end
}

// endingConn tells when its connection was closed.
type endingConn struct {
	net.Conn
	once sync.Once
	end  chan struct{}
}

func (c *endingConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.end) })
	return err
}
