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
	"time"

	"zap-proto.io/zip"
)

// maxRouteResponseBody bounds buffered non-streaming upstream responses read
// into memory for secret scrubbing.
const maxRouteResponseBody = 16 << 20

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
//  4. Circuit breaker & 3-tier concurrency ceiling
//  5. Sealed KMS secret acquisition via TTL cache + round-robin/RPM KeyRing
//  6. Pinned HTTPS outbound request (caller auth/host stripped; secret injected
//     only at TLS boundary; CheckRedirect ALWAYS returns ErrUseLastResponse)
//  7. Outbound response header & body scrubbing + append-only audit log
func (s *Server) route(c *zip.Ctx) error {
	started := time.Now()
	runID := runOf(c.Context())
	method := strings.ToUpper(strings.TrimSpace(c.Method()))
	routeID := strings.TrimSpace(c.Param("route"))
	rawOrigPath := rawRequestPath(c)
	rawQuery := string(c.Fiber().Request().URI().QueryString())
	rawJWT := bearer(c.Header("Authorization"))

	p, ok := principalOf(c.Context())
	wc, wcOK := workloadOf(c.Context())
	if !ok || !wcOK {
		s.emitAudit(AuditRecord{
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
		}, rawJWT)
		return zip.ErrUnauthorized("not identified")
	}

	sub := wc.Subject
	if sub == "" {
		sub = p.redacted()
	}

	deny := func(status int, targetHost, pathVal, reason string, secrets ...string) error {
		s.emitAudit(AuditRecord{
			CallerSub:      sub,
			ServiceAccount: wc.ServiceAccount,
			RepositoryID:   wc.RepositoryID,
			Actor:          wc.Actor(),
			Org:            p.Org,
			Principal:      p.redacted(),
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
		}, append(secrets, rawJWT)...)
		return zip.Errorf(status, "%s", reason)
	}

	// Verify raw unnormalized request path starts with /v1/route/<routeID>
	// before stripping the route prefix, so path-normalization tricks cannot
	// smuggle traversal segments past Fiber's router.
	prefix := "/v1/route/" + routeID
	if routeID == "" || !segment(routeID) || !strings.HasPrefix(rawOrigPath, prefix) {
		return deny(http.StatusForbidden, "", rawOrigPath, ErrPathDenied.Error())
	}
	rawSubpath := strings.TrimPrefix(rawOrigPath, prefix)
	if rawSubpath == "" {
		rawSubpath = "/"
	} else if !strings.HasPrefix(rawSubpath, "/") {
		return deny(http.StatusForbidden, "", rawOrigPath, ErrPathDenied.Error())
	}

	cr, found := s.policy.Route(routeID)
	if !found {
		return deny(http.StatusForbidden, "", rawSubpath, ErrRouteNotFound.Error())
	}
	targetHost := cr.Policy.TargetHost

	decodedPath, rawNormPath, err := cr.Authorize(wc, method, rawSubpath)
	if err != nil {
		return deny(http.StatusForbidden, targetHost, rawSubpath, err.Error())
	}

	breaker := s.breaker("route:" + routeID)
	if !breaker.Allow() {
		return deny(http.StatusServiceUnavailable, targetHost, decodedPath, "upstream circuit open")
	}

	release, admitted := s.acquireCall(p)
	if !admitted {
		return deny(http.StatusTooManyRequests, targetHost, decodedPath, "too many calls in flight")
	}
	held := true
	defer func() {
		if held {
			release()
		}
	}()

	_, secret, err := cr.ring.Acquire(c.Context())
	if err != nil {
		if errors.Is(err, ErrKeyRingExhausted) {
			return deny(http.StatusTooManyRequests, targetHost, decodedPath, err.Error())
		}
		return deny(http.StatusForbidden, targetHost, decodedPath, "credential unavailable")
	}

	injected, err := formatSecret(cr.Policy.InjectFormat, secret)
	if err != nil {
		return deny(http.StatusInternalServerError, targetHost, decodedPath, "credential format error", secret)
	}

	secretForms := buildSecretForms(secret, injected)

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
	if bodyBytes := bytes.Clone(c.Body()); len(bodyBytes) > 0 {
		bodyReader = bytes.NewReader(bodyBytes)
	}

	ctx, cancel := context.WithTimeout(context.Background(), s.cfg.Deadline)
	req, err := http.NewRequestWithContext(ctx, method, targetURL.String(), bodyReader)
	if err != nil {
		cancel()
		return deny(http.StatusBadRequest, targetHost, decodedPath, "could not build upstream request", secret)
	}

	// Hard host pinning: NEVER trust caller Host, X-Forwarded-Host, or URL.
	req.Host = targetHost

	// Build outbound headers strictly from scratch: caller Authorization,
	// Proxy-Authorization, Host, X-Forwarded-*, Cookie, and hop-by-hop headers
	// are NEVER copied.
	for _, h := range []string{"Content-Type", "Accept", "User-Agent"} {
		if v := strings.TrimSpace(c.Header(h)); v != "" {
			req.Header.Set(h, v)
		}
	}
	for _, h := range cr.forwardHeaders {
		if v := strings.TrimSpace(c.Header(h)); v != "" {
			req.Header.Set(h, v)
		}
	}

	// Inject the sealed KMS credential strictly at the outbound TLS boundary.
	req.Header.Set(cr.Policy.InjectHeader, injected)

	// Always enforce blockRedirects on a shallow client copy so no caller or
	// transport customization can ever follow a 3xx redirect.
	client := *s.proxyClient
	client.CheckRedirect = blockRedirects

	resp, err := client.Do(req)
	if err != nil {
		cancel()
		breaker.Report(err, 0)
		cleanErr := scrubText(err.Error(), secretForms, rawJWT)
		return deny(http.StatusBadGateway, targetHost, decodedPath, cleanErr, secret)
	}
	breaker.Report(nil, 0)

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
			cleanVal := scrubText(v, secretForms, rawJWT)
			c.Fiber().Append(k, cleanVal)
		}
	}

	ct := resp.Header.Get("Content-Type")
	statusCode := resp.StatusCode

	// SSE streaming responses: scrub line-by-line while preserving live flushing.
	if strings.Contains(strings.ToLower(ct), "text/event-stream") && statusCode < 400 {
		c.SetHeader("Cache-Control", "no-cache")
		c.Status(statusCode)
		held = false
		upBody := resp.Body
		return c.SendStreamWriter(func(w *bufio.Writer) {
			defer release()
			defer cancel()
			defer func() { _ = upBody.Close() }()

			reader := bufio.NewReaderSize(upBody, 32*1024)
			for {
				line, rerr := reader.ReadString('\n')
				if len(line) > 0 {
					cleanLine := scrubText(line, secretForms, rawJWT)
					if _, werr := w.WriteString(cleanLine); werr != nil {
						break
					}
					if ferr := w.Flush(); ferr != nil {
						break
					}
				}
				if rerr != nil {
					break
				}
			}
			s.emitAudit(AuditRecord{
				CallerSub:      sub,
				ServiceAccount: wc.ServiceAccount,
				RepositoryID:   wc.RepositoryID,
				Actor:          wc.Actor(),
				Org:            p.Org,
				Principal:      p.redacted(),
				JTI:            wc.JTI,
				RouteID:        routeID,
				TargetHost:     targetHost,
				Method:         method,
				Path:           decodedPath,
				Status:         statusCode,
				LatencyMS:      time.Since(started).Milliseconds(),
				Decision:       "allow",
				RunID:          runID,
			}, secret, rawJWT)
		})
	}

	// Buffered upstream response: bound memory and scrub any secret reflection.
	defer cancel()
	defer func() { _ = resp.Body.Close() }()

	rawBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxRouteResponseBody+1))
	if readErr != nil {
		cleanErr := scrubText(readErr.Error(), secretForms, rawJWT)
		return deny(http.StatusBadGateway, targetHost, decodedPath, cleanErr, secret)
	}
	if len(rawBody) > maxRouteResponseBody {
		return deny(http.StatusBadGateway, targetHost, decodedPath, "upstream response exceeded size limit", secret)
	}

	var outBody []byte
	if statusCode >= 400 || isTextualContentType(ct) {
		outBody = []byte(scrubText(string(rawBody), secretForms, rawJWT))
	} else {
		outBody = scrubExactBytes(rawBody, secretForms, rawJWT)
	}

	s.emitAudit(AuditRecord{
		CallerSub:      sub,
		ServiceAccount: wc.ServiceAccount,
		RepositoryID:   wc.RepositoryID,
		Actor:          wc.Actor(),
		Org:            p.Org,
		Principal:      p.redacted(),
		JTI:            wc.JTI,
		RouteID:        routeID,
		TargetHost:     targetHost,
		Method:         method,
		Path:           decodedPath,
		Status:         statusCode,
		LatencyMS:      time.Since(started).Milliseconds(),
		Decision:       "allow",
		RunID:          runID,
	}, secret, rawJWT)

	return c.Bytes(statusCode, outBody)
}

func (s *Server) emitAudit(rec AuditRecord, secrets ...string) {
	s.audit.Write(s.log, rec, secrets...)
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
		text = strings.ReplaceAll(text, rawJWT, "[redacted]")
		if parts := strings.Split(rawJWT, "."); len(parts) == 3 {
			if len(parts[2]) >= 16 {
				text = strings.ReplaceAll(text, parts[2], "[redacted]")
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
			out = bytes.ReplaceAll(out, []byte(f), []byte("[redacted]"))
		}
	}
	if rawJWT != "" {
		out = bytes.ReplaceAll(out, []byte(rawJWT), []byte("[redacted]"))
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
