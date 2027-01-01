package egress

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"zap-proto.io/zip"
)

// maxRouteResponseBody bounds buffered non-streaming upstream responses read
// into memory for secret scrubbing.
const maxRouteResponseBody = 16 << 20

// zapDirectWriteBufSize keeps each flushed ZAP stream chunk + 9-byte stream
// header strictly <= tlsMaxRecord (16 KiB) so transport.muxConn always takes
// its non-blocking coalesced write-queue fast path.
const zapDirectWriteBufSize = 16*1024 - 64

var (
	sseReaderPool = sync.Pool{
		New: func() any {
			return bufio.NewReaderSize(nil, 32*1024)
		},
	}
	zapStreamWriterPool = sync.Pool{
		New: func() any {
			return bufio.NewWriterSize(nil, zapDirectWriteBufSize)
		},
	}
)

// hopByHopHeaders are stripped on both inbound and outbound hops per RFC 9110.
var hopByHopHeaders = map[string]bool{
	"connection":          true,
	"keep-alive":          true,
	"proxy-authenticate":  true,
	"proxy-authorization": true,
	"te":                  true,
	"trailer":             true,
	"transfer-encoding":   true,
	"upgrade":             true,
}

// blockRedirects is hard-enforced on every outbound policy proxy call so a
// malicious or compromised upstream 3xx redirect (e.g. 302 -> https://evil.com)
// can NEVER cause Go's http.Client to follow the redirect or leak injected
// credentials to another host.
func blockRedirects(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

// route serves ALL /v1/route/:route/* and /v1/route/:route.
//
// Execution order is strictly fail-closed:
//  1. Verified IAM workload identity (backstop after gate)
//  2. Raw unnormalized path traversal check + route lookup
//  3. Declarative claim matcher, HTTP method allowlist, exact path prefix check
//  4. 3-tier concurrency ceiling, then the circuit, before a key is spent
//  5. Sealed KMS secret acquisition via TTL cache + round-robin/RPM KeyRing
//  6. Pinned HTTPS outbound request (caller auth/host stripped; secret injected
//     only at TLS boundary; CheckRedirect ALWAYS returns ErrUseLastResponse),
//     admitted by the circuit last
//  7. Outbound response header & body scrubbing + append-only audit log
func (s *Server) route(c *zip.Ctx) error {
	started := time.Now()
	runID := runOf(c.Context())
	method := strings.ToUpper(strings.TrimSpace(c.Method()))
	routeID := strings.TrimSpace(c.Param("route"))
	rawOrigPath := rawRequestPath(c)
	rawQuery := string(c.Fiber().Request().URI().QueryString())
	rawJWT := bearer(c.Header("Authorization"))
	jn := newJWTNeedle(rawJWT)

	p, ok := principalOf(c.Context())
	wc, wcOK := workloadOf(c.Context())
	if !ok || !wcOK {
		s.emitAuditPrepared(AuditRecord{
			CallerSub: "anonymous",
			Principal: "anonymous",
			RouteID:   clip(routeID),
			Method:    method,
			Path:      rawOrigPath,
			Status:    http.StatusUnauthorized,
			LatencyMS: time.Since(started).Milliseconds(),
			Decision:  "deny",
			Reason:    "not identified",
			RunID:     runID,
		}, nil, jn)
		return zip.ErrUnauthorized("not identified")
	}

	redactedPrincipal := p.redacted()
	sub := wc.Subject
	if sub == "" {
		sub = redactedPrincipal
	}

	deny := func(status int, targetHost, pathVal, reason string, sc *SecretScrubber) error {
		s.emitAuditPrepared(AuditRecord{
			CallerSub:      sub,
			ServiceAccount: wc.ServiceAccount,
			RepositoryID:   wc.RepositoryID,
			Actor:          wc.Actor(),
			Org:            p.Org,
			Principal:      redactedPrincipal,
			JTI:            wc.JTI,
			RouteID:        clip(routeID),
			TargetHost:     targetHost,
			Method:         method,
			Path:           pathVal,
			Status:         status,
			LatencyMS:      time.Since(started).Milliseconds(),
			Decision:       "deny",
			Reason:         reason,
			RunID:          runID,
		}, sc, jn)
		return zip.Errorf(status, "%s", reason)
	}

	// Verify raw unnormalized request path starts with /v1/route/<routeID>
	// before stripping the route prefix, so path-normalization tricks cannot
	// smuggle traversal segments past Fiber's router.
	prefix := "/v1/route/" + routeID
	if routeID == "" || !segment(routeID) || !strings.HasPrefix(rawOrigPath, prefix) {
		return deny(http.StatusForbidden, "", rawOrigPath, ErrPathDenied.Error(), nil)
	}
	rawSubpath := strings.TrimPrefix(rawOrigPath, prefix)
	if rawSubpath == "" {
		rawSubpath = "/"
	} else if !strings.HasPrefix(rawSubpath, "/") {
		return deny(http.StatusForbidden, "", rawOrigPath, ErrPathDenied.Error(), nil)
	}

	cr, found := s.policy.Load().Route(routeID)
	if !found {
		return deny(http.StatusForbidden, "", rawSubpath, ErrRouteNotFound.Error(), nil)
	}
	targetHost := cr.Policy.TargetHost

	decodedPath, rawNormPath, err := cr.Authorize(wc, method, rawSubpath)
	if err != nil {
		return deny(http.StatusForbidden, targetHost, rawSubpath, err.Error(), nil)
	}

	lease, admitted := s.acquireCallLease(p)
	if !admitted {
		return deny(http.StatusTooManyRequests, targetHost, decodedPath, "too many calls in flight", nil)
	}
	held := true
	defer func() {
		if held {
			lease.release()
		}
	}()

	peer := remote{targetHost, routeID}
	if s.circuits.rests(peer) {
		return deny(http.StatusServiceUnavailable, targetHost, decodedPath, "upstream circuit open", nil)
	}

	_, prep, err := cr.ring.AcquirePrepared(c.Context(), cr.Policy.InjectFormat)
	if err != nil {
		if errors.Is(err, ErrKeyRingExhausted) {
			return deny(http.StatusTooManyRequests, targetHost, decodedPath, err.Error(), nil)
		}
		return deny(http.StatusForbidden, targetHost, decodedPath, "credential unavailable", nil)
	}
	scrubber := prep.Scrubber

	targetURL := &url.URL{
		Scheme:   "https",
		Host:     targetHost,
		Path:     decodedPath,
		RawQuery: rawQuery,
	}
	if rawNormPath != decodedPath {
		targetURL.RawPath = rawNormPath
	}

	var bodyReader io.Reader
	if bodyBytes := c.Body(); len(bodyBytes) > 0 {
		bodyReader = bytes.NewReader(bodyBytes)
	}

	caller := callerOf(c)
	ctx, cancel := context.WithTimeout(caller, s.cfg.Deadline)
	req, err := http.NewRequestWithContext(ctx, method, targetURL.String(), bodyReader)
	if err != nil {
		cancel()
		return deny(http.StatusBadRequest, targetHost, decodedPath, "could not build upstream request", scrubber)
	}

	// Hard host pinning: NEVER trust caller Host, X-Forwarded-Host, or URL.
	req.Host = targetHost

	// Build outbound headers strictly from scratch: caller Authorization,
	// Proxy-Authorization, Host, X-Forwarded-*, Cookie, and hop-by-hop headers
	// are NEVER copied.
	if v := strings.TrimSpace(c.Header("Content-Type")); v != "" {
		req.Header.Set("Content-Type", v)
	}
	if v := strings.TrimSpace(c.Header("Accept")); v != "" {
		req.Header.Set("Accept", v)
	}
	if v := strings.TrimSpace(c.Header("User-Agent")); v != "" {
		req.Header.Set("User-Agent", v)
	}
	for _, h := range cr.forwardHeaders {
		if v := strings.TrimSpace(c.Header(h)); v != "" {
			req.Header.Set(h, v)
		}
	}

	// Inject the sealed KMS credential strictly at the outbound TLS boundary.
	req.Header.Set(cr.Policy.InjectHeader, prep.Injected)

	// Always enforce blockRedirects on a shallow client copy so no caller or
	// transport customization can ever follow a 3xx redirect.
	client := *s.client(c.Body())
	client.CheckRedirect = blockRedirects

	if !s.circuits.admit(peer) {
		cancel()
		return deny(http.StatusServiceUnavailable, targetHost, decodedPath, "upstream circuit open", nil)
	}
	resp, err := client.Do(req)
	s.circuits.report(caller, peer, err)
	if err != nil {
		cancel()
		cleanErr := scrubber.ScrubString(err.Error(), jn)
		return deny(http.StatusBadGateway, targetHost, decodedPath, cleanErr, scrubber)
	}

	// Copy non-hop-by-hop response headers, scrubbing any reflected secret or
	// bearer token from EVERY header value (including Location / WWW-Authenticate).
	for k, vals := range resp.Header {
		if hopByHopHeaders[strings.ToLower(k)] {
			continue
		}
		if strings.EqualFold(k, "Content-Length") {
			// Recomputed after response scrubbing.
			continue
		}
		for _, v := range vals {
			cleanVal := scrubber.ScrubString(v, jn)
			c.Fiber().Append(k, cleanVal)
		}
	}

	ct := resp.Header.Get("Content-Type")
	statusCode := resp.StatusCode

	// SSE streaming responses: scrub line-by-line while preserving live flushing.
	if strings.Contains(strings.ToLower(ct), "text/event-stream") && statusCode < 400 {
		c.SetHeader("Cache-Control", "no-cache")
		c.Status(statusCode)
		upBody := resp.Body

		emitAllowAudit := func() {
			s.emitAuditPrepared(AuditRecord{
				CallerSub:      sub,
				ServiceAccount: wc.ServiceAccount,
				RepositoryID:   wc.RepositoryID,
				Actor:          wc.Actor(),
				Org:            p.Org,
				Principal:      redactedPrincipal,
				JTI:            wc.JTI,
				RouteID:        routeID,
				TargetHost:     targetHost,
				Method:         method,
				Path:           decodedPath,
				Status:         statusCode,
				LatencyMS:      time.Since(started).Milliseconds(),
				Decision:       "allow",
				RunID:          runID,
			}, scrubber, jn)
		}

		// Direct ZAP stream fast path: bypass fasthttp.SendStreamWriter's
		// io.Pipe + extra goroutine hop completely by writing straight into
		// the Pure Native Binary PQ ZAP stream (0x83 + 0x84) via a pooled
		// 16 KiB-aligned bufio.Writer.
		if fctx := c.Fiber().RequestCtx(); fctx != nil {
			if rawStream, ok := fctx.UserValue(zapDirectStreamKey).(*nativeZAPDirectStream); ok && rawStream != nil {
				defer cancel()
				defer func() { _ = upBody.Close() }()

				fctx.SetUserValue(zapDirectStreamDoneKey, true)
				if serr := rawStream.sendHead(&fctx.Response); serr != nil {
					emitAllowAudit()
					return nil
				}
				zw := zapStreamWriterPool.Get().(*bufio.Writer)
				zw.Reset(rawStream)
				streamScrubbedSSE(upBody, zw, scrubber, jn)
				zw.Reset(nil)
				zapStreamWriterPool.Put(zw)
				_ = rawStream.finish()
				emitAllowAudit()
				return nil
			}
		}

		held = false
		return c.SendStreamWriter(func(w *bufio.Writer) {
			defer lease.release()
			defer cancel()
			defer func() { _ = upBody.Close() }()

			streamScrubbedSSE(upBody, w, scrubber, jn)
			emitAllowAudit()
		})
	}

	// Buffered upstream response: bound memory and scrub any secret reflection.
	defer cancel()
	defer func() { _ = resp.Body.Close() }()

	rawBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxRouteResponseBody+1))
	if readErr != nil {
		cleanErr := scrubber.ScrubString(readErr.Error(), jn)
		return deny(http.StatusBadGateway, targetHost, decodedPath, cleanErr, scrubber)
	}
	if len(rawBody) > maxRouteResponseBody {
		return deny(http.StatusBadGateway, targetHost, decodedPath, "upstream response exceeded size limit", scrubber)
	}

	var outBody []byte
	if statusCode >= 400 || isTextualContentType(ct) {
		outBody = scrubber.ScrubBytes(rawBody, nil, jn)
	} else {
		outBody = scrubber.ScrubExactBytes(rawBody, jn)
	}

	s.emitAuditPrepared(AuditRecord{
		CallerSub:      sub,
		ServiceAccount: wc.ServiceAccount,
		RepositoryID:   wc.RepositoryID,
		Actor:          wc.Actor(),
		Org:            p.Org,
		Principal:      redactedPrincipal,
		JTI:            wc.JTI,
		RouteID:        routeID,
		TargetHost:     targetHost,
		Method:         method,
		Path:           decodedPath,
		Status:         statusCode,
		LatencyMS:      time.Since(started).Milliseconds(),
		Decision:       "allow",
		RunID:          runID,
	}, scrubber, jn)

	return c.Bytes(statusCode, outBody)
}

// streamScrubbedSSE reads SSE lines from upBody using a pooled 32 KiB
// bufio.Reader (zero-alloc ReadSlice('\n') fast path with ErrBufferFull
// fallback for >32 KiB lines), scrubs each line with sc and jn, and flushes w
// only when the reader buffer drains (eliminating redundant blank-line double
// flushes with zero added TTFT/ITL latency).
func streamScrubbedSSE(upBody io.Reader, w *bufio.Writer, sc *SecretScrubber, jn jwtNeedle) {
	reader := sseReaderPool.Get().(*bufio.Reader)
	reader.Reset(upBody)
	defer func() {
		reader.Reset(nil)
		sseReaderPool.Put(reader)
	}()

	var scratch []byte
	var longLine []byte

	for {
		line, rerr := reader.ReadSlice('\n')
		if errors.Is(rerr, bufio.ErrBufferFull) {
			longLine = append(longLine[:0], line...)
			for errors.Is(rerr, bufio.ErrBufferFull) {
				line, rerr = reader.ReadSlice('\n')
				longLine = append(longLine, line...)
			}
			line = longLine
		}
		if len(line) > 0 {
			clean := sc.ScrubBytes(line, scratch[:0], jn)
			if len(clean) > 0 && &clean[0] != &line[0] {
				scratch = clean
			}
			if _, werr := w.Write(clean); werr != nil {
				return
			}
			if reader.Buffered() == 0 {
				if ferr := w.Flush(); ferr != nil {
					return
				}
			}
		}
		if rerr != nil {
			break
		}
	}
	_ = w.Flush()
}

func (s *Server) emitAudit(rec AuditRecord, secrets ...string) {
	s.audit.Write(s.log, rec, secrets...)
}

func (s *Server) emitAuditPrepared(rec AuditRecord, sc *SecretScrubber, jn jwtNeedle) {
	s.audit.WriteWithScrubber(s.log, rec, sc, jn)
}

// rawRequestPath returns the raw, unnormalized request path from fasthttp
// (preserving `..` and `%2e%2e` before router path cleaning).
func rawRequestPath(c *zip.Ctx) string {
	if c == nil || c.Fiber() == nil {
		return ""
	}
	if orig := string(c.Fiber().Request().URI().PathOriginal()); orig != "" {
		return orig
	}
	origURL := c.Fiber().OriginalURL()
	if i := strings.IndexByte(origURL, '?'); i >= 0 {
		origURL = origURL[:i]
	}
	if origURL != "" {
		return origURL
	}
	return c.Path()
}

// buildSecretForms returns all string representations of the KMS secret (raw,
// base64, basic-auth, url-encoded, plus any transformed injected token value).
func buildSecretForms(secret, injected string) []string {
	out := forms(secret)
	// If InjectFormat produced a transformed credential (e.g. Basic <b64(__token__:secret)>),
	// include the credential payload so reflection of the encoded header is also scrubbed.
	tokenPart := strings.TrimSpace(injected)
	if _, after, ok := strings.Cut(tokenPart, " "); ok && strings.TrimSpace(after) != "" {
		tokenPart = strings.TrimSpace(after)
	}
	if tokenPart != "" && tokenPart != secret {
		dup := false
		for _, existing := range out {
			if existing == tokenPart {
				dup = true
				break
			}
		}
		if !dup {
			out = append(out, tokenPart)
		}
	}
	return out
}

// scrubText redacts all partial and encoded forms of secretForms and exact
// occurrences of rawJWT (and its payload/signature segments).
func scrubText(text string, secretForms []string, rawJWT string) string {
	if text == "" {
		return ""
	}
	if len(secretForms) > 0 {
		text = redact(text, secretForms)
	}
	if rawJWT != "" {
		jn := newJWTNeedle(rawJWT)
		if len(jn.full) > 0 && len(text) >= len(jn.full) && strings.Contains(text, rawJWT) {
			text = strings.ReplaceAll(text, rawJWT, "[redacted]")
		}
		if len(jn.sig) >= 16 && len(text) >= len(jn.sig) {
			sigStr := string(jn.sig)
			if strings.Contains(text, sigStr) {
				text = strings.ReplaceAll(text, sigStr, "[redacted]")
			}
		}
	}
	return text
}

// scrubExactBytes strips exact occurrences of secret forms and rawJWT from
// binary payloads without corrupting unrelated 4-byte binary sequences.
func scrubExactBytes(raw []byte, secretForms []string, rawJWT string) []byte {
	out := raw
	for _, f := range secretForms {
		if len(f) > 0 {
			fb := unsafeStringBytes(f)
			if len(out) >= len(fb) && bytes.Contains(out, fb) {
				out = bytes.ReplaceAll(out, fb, redactedBytes)
			}
		}
	}
	if rawJWT != "" {
		jb := unsafeStringBytes(rawJWT)
		if len(out) >= len(jb) && bytes.Contains(out, jb) {
			out = bytes.ReplaceAll(out, jb, redactedBytes)
		}
	}
	return out
}

func isTextualContentType(ct string) bool {
	ct = strings.ToLower(strings.TrimSpace(ct))
	if ct == "" {
		return true
	}
	if strings.HasPrefix(ct, "text/") {
		return true
	}
	for _, token := range []string{"json", "xml", "javascript", "x-www-form-urlencoded", "graphql", "yaml", "event-stream"} {
		if strings.Contains(ct, token) {
			return true
		}
	}
	return false
}
