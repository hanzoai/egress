package egress

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/tidwall/gjson"
	"zap-proto.io/zip"
)

// Relay request headers. Notice what is absent: no host, no URL, no org, no
// user, no Authorization credential. The tenant comes from the verified IAM
// JWT; the upstream host comes strictly from relayUpstreams (or host config
// EGRESS_URLS); the credential comes strictly from sealed KMS custody.
const (
	HeaderRelayProvider = "X-Egress-Provider"
	HeaderRelayLabel    = "X-Egress-Label"
	HeaderRelayPath     = "X-Egress-Path"
)

// relayUpstreams is the closed allowlist of AI provider origins egress can
// relay streaming and buffered JSON requests to. Every entry is an HTTPS base
// origin with no path; the caller supplies only a single-slash path validated
// by reference() (rooted + resolve), so a caller can never divert a credential
// to another host.
var relayUpstreams = map[string]string{
	"openai":       "https://api.openai.com",
	"openrouter":   "https://openrouter.ai",
	"anthropic":    "https://api.anthropic.com",
	"claude":       "https://api.anthropic.com",
	"nvidia":       "https://integrate.api.nvidia.com",
	"fireworks":    "https://api.fireworks.ai",
	"digitalocean": "https://inference.do-ai.run",
	"grok":         "https://api.x.ai",
	"gemini":       "https://generativelanguage.googleapis.com",
	"deepseek":     "https://api.deepseek.com",
	"moonshot":     "https://api.moonshot.cn",
	"cohere":       "https://api.cohere.com",
	"jina":         "https://api.jina.ai",
}

// maxRelayErrorBody bounds error bodies read from an upstream for credential
// scrubbing before returning to the caller.
const maxRelayErrorBody = 1 << 20

var relayCopyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

// client is the one that carries a request with this body. A stream sends its
// headers at once and a whole answer sends them when it is complete, so only a
// stream is held to ResponseHeaderTimeout. Deadline bounds both.
func (s *Server) client(body []byte) *http.Client {
	if gjson.GetBytes(body, "stream").Bool() {
		return s.relayer
	}
	return s.fetcher
}

// relay forwards one raw AI HTTP request (OpenAI chat/completions, Anthropic
// messages, NVIDIA NIM, OpenRouter, embeddings, rerank, etc.) with full SSE
// streaming and buffered JSON support, attaching the sealed vendor credential
// inside egress so callers never hold plaintext upstream API keys.
func (s *Server) relay(c *zip.Ctx) error {
	p, ok := principalOf(c.Context())
	if !ok {
		return zip.ErrUnauthorized("not identified")
	}
	runID := runOf(c.Context())
	rawProvider := strings.TrimSpace(c.Header(HeaderRelayProvider))
	rawPath := strings.TrimSpace(c.Header(HeaderRelayPath))
	rawLabel := strings.TrimSpace(c.Header(HeaderRelayLabel))
	model := clip(gjson.GetBytes(c.Body(), "model").String())

	deny := func(dest string, code error, reason string) error {
		s.log.Warn("refused",
			"decision", "deny", "destination", dest, "run", runID,
			"org", p.Org, "principal", p.redacted(), "kind", p.Kind,
			"provider", clip(rawProvider), "model", model, "path", clip(rawPath), "error", reason)
		return code
	}

	provider, ok := slug(rawProvider)
	if !ok {
		return deny(clip(rawProvider), zip.ErrBadRequest("unknown provider"), "unknown provider")
	}
	label := rawLabel
	if label == "" {
		label = "default"
	}
	if !segment(label) {
		return deny(provider, zip.ErrBadRequest("label is not a name"), "label is not a name")
	}

	base, ok := s.upstream(relayUpstreams, provider)
	if !ok {
		return deny(provider, zip.ErrBadRequest(ErrNotCarried.Error()), ErrNotCarried.Error())
	}
	dest := base
	if u, err := url.Parse(base); err == nil && u.Host != "" {
		dest = u.Host
	}
	target, err := reference(base, rawPath)
	if err != nil {
		return deny(dest, zip.ErrBadRequest(err.Error()), err.Error())
	}

	lease, ok := s.acquireCallLease(p)
	if !ok {
		return deny(dest, zip.Errorf(http.StatusTooManyRequests, "egress: too many calls in flight"), "too many calls in flight")
	}
	held := true
	defer func() {
		if held {
			lease.release()
		}
	}()

	key, scope, err := s.custody.resolve(c.Context(), p, provider, label)
	if err != nil {
		return deny(dest, zip.Errorf(http.StatusForbidden, "egress: %s", err.Error()), err.Error())
	}

	bodyCopy := bytes.Clone(c.Body())
	caller := callerOf(c)
	ctx, cancel := context.WithTimeout(caller, s.cfg.Deadline)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(bodyCopy))
	if err != nil {
		cancel()
		return deny(dest, zip.ErrBadRequest("could not build upstream request"), err.Error())
	}

	// Egress writes every security-relevant header itself. Only dialect
	// negotiation headers from a narrow allowlist are forwarded.
	req.Header.Set("Content-Type", "application/json")
	if accept := strings.TrimSpace(c.Header("Accept")); accept != "" {
		req.Header.Set("Accept", accept)
	}
	if provider == "anthropic" || provider == "claude" {
		req.Header.Set("x-api-key", key)
		ver := strings.TrimSpace(c.Header("anthropic-version"))
		if ver == "" {
			ver = "2023-06-01"
		}
		req.Header.Set("anthropic-version", ver)
		if beta := strings.TrimSpace(c.Header("anthropic-beta")); beta != "" {
			req.Header.Set("anthropic-beta", beta)
		}
	} else {
		req.Header.Set("Authorization", "Bearer "+key)
	}

	peer := remote{provider, model}
	if !s.circuits.admit(peer) {
		cancel()
		return deny(dest, zip.Errorf(http.StatusServiceUnavailable, "egress: %s is not answering", rawProvider), "circuit open")
	}
	started := time.Now()
	resp, err := s.client(bodyCopy).Do(req)
	s.circuits.report(caller, peer, err)
	if err != nil {
		cancel()
		clean := scrub(err, key)
		return deny(dest, zip.Errorf(http.StatusBadGateway, "%s", clean.Error()), clean.Error())
	}

	ct := resp.Header.Get("Content-Type")
	if ct == "" {
		ct = "application/json"
	}

	// Non-2xx upstream answers are read and scrubbed before returning so an
	// upstream echoing part of the rejected API key never leaks it to callers.
	if resp.StatusCode >= 400 {
		defer cancel()
		defer func() { _ = resp.Body.Close() }()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxRelayErrorBody))
		cleanBody := redact(string(raw), forms(key))
		millis := time.Since(started).Milliseconds()
		s.log.Info("spend",
			"decision", "allow", "destination", dest, "run", runID,
			"org", p.Org, "principal", p.redacted(), "kind", p.Kind,
			"provider", rawProvider, "model", model, "scope", scope, "path", clip(rawPath),
			"status", resp.StatusCode, "millis", millis)
		c.SetHeader("Content-Type", ct)
		c.Status(resp.StatusCode)
		return c.Fiber().SendString(cleanBody)
	}

	c.SetHeader("Content-Type", ct)
	if strings.Contains(strings.ToLower(ct), "text/event-stream") {
		c.SetHeader("Cache-Control", "no-cache")
	}
	c.Status(resp.StatusCode)

	// Hand body ownership, cancel, and inflight slot release to the stream
	// writer so SSE chunks flush live and the slot is held until EOF.
	upBody := resp.Body
	statusCode := resp.StatusCode

	// Direct ZAP stream fast path: bypass fasthttp's io.Pipe + extra goroutine.
	if fctx := c.Fiber().RequestCtx(); fctx != nil {
		if rawStream, ok := fctx.UserValue(zapDirectStreamKey).(*nativeZAPDirectStream); ok && rawStream != nil {
			defer cancel()
			defer func() { _ = upBody.Close() }()

			fctx.SetUserValue(zapDirectStreamDoneKey, true)
			if serr := rawStream.sendHead(&fctx.Response); serr != nil {
				return nil
			}
			bp := relayCopyBufPool.Get().(*[]byte)
			buf := *bp
			defer relayCopyBufPool.Put(bp)
			if len(buf) > zapDirectWriteBufSize {
				buf = buf[:zapDirectWriteBufSize]
			}
			var total int64
			for {
				n, rerr := upBody.Read(buf)
				if n > 0 {
					total += int64(n)
					if _, serr := rawStream.Write(buf[:n]); serr != nil {
						break
					}
				}
				if rerr != nil {
					break
				}
			}
			_ = rawStream.finish()
			s.log.Info("spend",
				"decision", "allow", "destination", dest, "run", runID,
				"org", p.Org, "principal", p.redacted(), "kind", p.Kind,
				"provider", rawProvider, "model", model, "scope", scope, "path", clip(rawPath),
				"status", statusCode, "bytes", total, "millis", time.Since(started).Milliseconds())
			return nil
		}
	}

	held = false
	return c.SendStreamWriter(func(w *bufio.Writer) {
		defer lease.release()
		defer cancel()
		defer func() { _ = upBody.Close() }()

		bp := relayCopyBufPool.Get().(*[]byte)
		buf := *bp
		defer relayCopyBufPool.Put(bp)
		var total int64
		for {
			n, rerr := upBody.Read(buf)
			if n > 0 {
				total += int64(n)
				if _, werr := w.Write(buf[:n]); werr != nil {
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
		s.log.Info("spend",
			"decision", "allow", "destination", dest, "run", runID,
			"org", p.Org, "principal", p.redacted(), "kind", p.Kind,
			"provider", rawProvider, "model", model, "scope", scope, "path", clip(rawPath),
			"status", statusCode, "bytes", total, "millis", time.Since(started).Milliseconds())
	})
}
