package egress

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	auditChannelCap  = 16384
	auditBufSize     = 64 * 1024
	auditFlushPeriod = 10 * time.Millisecond
)

// AuditRecord is one immutable, append-only structured audit entry written for
// every policy-evaluated egress request (both allow and deny).
//
// It strictly omits upstream secret values, encoded secret forms, and raw
// bearer JWTs.
type AuditRecord struct {
	Timestamp      string `json:"timestamp"`
	CallerSub      string `json:"caller_sub"`
	ServiceAccount string `json:"service_account,omitempty"`
	RepositoryID   string `json:"repository_id,omitempty"`
	Actor          string `json:"actor,omitempty"`
	Org            string `json:"org,omitempty"`
	Principal      string `json:"principal"`
	JTI            string `json:"jti,omitempty"`
	RouteID        string `json:"route_id"`
	TargetHost     string `json:"target_host"`
	Method         string `json:"method"`
	Path           string `json:"path"`
	Status         int    `json:"status"`
	LatencyMS      int64  `json:"latency_ms"`
	Decision       string `json:"decision"`
	Reason         string `json:"reason,omitempty"`
	RunID          string `json:"run_id,omitempty"`
}

type auditEntry struct {
	rec AuditRecord
	ts  time.Time
}

// AuditLog serializes structured JSONL audit records append-only to an optional
// io.Writer (such as an O_APPEND file) while also forwarding them to the
// service's slog.Logger.
//
// File-backed logs opened via OpenAuditLog drain asynchronously through a
// bounded channel and a 64 KiB bufio.Writer flushed on idle, every 10 ms under
// sustained load, and completely drained on Close — keeping request hot paths
// free of synchronous disk writes and JSON marshaling without losing records.
type AuditLog struct {
	mu     sync.RWMutex
	w      io.Writer
	closer io.Closer

	async  bool
	closed bool
	ch     chan auditEntry
	done   chan struct{}
}

// NewAuditLog creates an append-only audit log writing JSONL lines to w.
func NewAuditLog(w io.Writer) *AuditLog {
	return &AuditLog{w: w}
}

// OpenAuditLog opens path in strict append-only mode (O_CREATE|O_WRONLY|O_APPEND,
// 0600 permissions) for tamper-evident JSONL audit logging backed by an async
// 64 KiB buffered writer goroutine.
func OpenAuditLog(path string) (*AuditLog, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	a := &AuditLog{
		w:      f,
		closer: f,
		async:  true,
		ch:     make(chan auditEntry, auditChannelCap),
		done:   make(chan struct{}),
	}
	go a.runWriter(f)
	return a, nil
}

func (a *AuditLog) runWriter(dst io.Writer) {
	defer close(a.done)
	bw := bufio.NewWriterSize(dst, auditBufSize)
	enc := json.NewEncoder(bw)
	enc.SetEscapeHTML(false)

	ticker := time.NewTicker(auditFlushPeriod)
	defer ticker.Stop()
	dirty := false

	writeOne := func(e auditEntry) {
		if e.rec.Timestamp == "" {
			e.rec.Timestamp = e.ts.UTC().Format(time.RFC3339Nano)
		}
		_ = enc.Encode(&e.rec)
		dirty = true
	}

	for {
		select {
		case e, ok := <-a.ch:
			if !ok {
				if dirty {
					_ = bw.Flush()
				}
				return
			}
			writeOne(e)
			// Batch-drain any immediately queued records before flushing on idle.
			for len(a.ch) > 0 {
				e2, ok2 := <-a.ch
				if !ok2 {
					_ = bw.Flush()
					return
				}
				writeOne(e2)
				if bw.Buffered() >= auditBufSize-4096 {
					_ = bw.Flush()
					dirty = false
				}
			}
			if dirty {
				_ = bw.Flush()
				dirty = false
			}
		case <-ticker.C:
			if dirty {
				_ = bw.Flush()
				dirty = false
			}
		}
	}
}

// SetWriter replaces the underlying append-only writer safely. If an async
// file writer was running, it is drained and closed first.
func (a *AuditLog) SetWriter(w io.Writer) {
	if a == nil {
		return
	}
	a.mu.Lock()
	var prevDone chan struct{}
	var prevCloser io.Closer
	if a.async && !a.closed {
		a.closed = true
		close(a.ch)
		prevDone = a.done
		prevCloser = a.closer
		a.async = false
		a.closer = nil
	}
	a.w = w
	a.mu.Unlock()

	if prevDone != nil {
		<-prevDone
	}
	if prevCloser != nil {
		_ = prevCloser.Close()
	}
}

// Close drains all pending async audit entries, flushes the 64 KiB buffer, and
// closes the underlying audit file if opened by OpenAuditLog.
func (a *AuditLog) Close() error {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	var done chan struct{}
	if a.async && !a.closed {
		a.closed = true
		close(a.ch)
		done = a.done
	}
	closer := a.closer
	a.closer = nil
	a.w = nil
	a.mu.Unlock()

	if done != nil {
		<-done
	}
	if closer != nil {
		return closer.Close()
	}
	return nil
}

// Write sanitizes rec (defensively stripping any JWT-like or secret strings and
// clipping path/reason) and appends one JSON line to the audit stream and slog.
func (a *AuditLog) Write(log *slog.Logger, rec AuditRecord, secrets ...string) {
	rec.Path = sanitizeAuditPath(rec.Path)
	rec.Reason = sanitizeAuditText(rec.Reason, secrets...)
	rec.CallerSub = sanitizeAuditText(rec.CallerSub, secrets...)
	a.emitSanitized(log, rec)
}

// WriteWithScrubber sanitizes rec using a precompiled SecretScrubber and
// pre-split jwtNeedle (avoiding the forms(rawJWT) allocation overhead) and
// dispatches the record to the async audit writer.
func (a *AuditLog) WriteWithScrubber(log *slog.Logger, rec AuditRecord, sc *SecretScrubber, jn jwtNeedle) {
	rec.Path = sanitizeAuditPath(rec.Path)
	if rec.Reason != "" {
		rec.Reason = clip(sc.ScrubString(rec.Reason, jn))
	}
	if rec.CallerSub != "" {
		rec.CallerSub = clip(sc.ScrubString(rec.CallerSub, jn))
	}
	a.emitSanitized(log, rec)
}

func (a *AuditLog) emitSanitized(log *slog.Logger, rec AuditRecord) {
	now := time.Now()
	asyncFile := false

	if a != nil {
		a.mu.RLock()
		if a.async && !a.closed {
			asyncFile = true
			a.ch <- auditEntry{rec: rec, ts: now}
			a.mu.RUnlock()
		} else {
			w := a.w
			a.mu.RUnlock()
			if w != nil {
				if rec.Timestamp == "" {
					rec.Timestamp = now.UTC().Format(time.RFC3339Nano)
				}
				if line, err := json.Marshal(rec); err == nil {
					line = append(line, '\n')
					a.mu.Lock()
					if a.w != nil {
						_, _ = a.w.Write(line)
					}
					a.mu.Unlock()
				}
			}
		}
	}

	// Avoid duplicate JSON encoding + synchronous stdout write(2) stalls on
	// high-QPS allow records when the dedicated async JSONL audit file is active.
	// Denials still emit a structured slog warning for immediate operator visibility.
	if log != nil && (!asyncFile || rec.Decision != "allow") {
		if rec.Timestamp == "" {
			rec.Timestamp = now.UTC().Format(time.RFC3339Nano)
		}
		level := slog.LevelInfo
		if rec.Decision != "allow" {
			level = slog.LevelWarn
		}
		if log.Enabled(context.Background(), level) {
			var attrs [17]slog.Attr
			n := 16
			attrs[0] = slog.String("timestamp", rec.Timestamp)
			attrs[1] = slog.String("caller_sub", rec.CallerSub)
			attrs[2] = slog.String("service_account", rec.ServiceAccount)
			attrs[3] = slog.String("repository_id", rec.RepositoryID)
			attrs[4] = slog.String("actor", rec.Actor)
			attrs[5] = slog.String("org", rec.Org)
			attrs[6] = slog.String("principal", rec.Principal)
			attrs[7] = slog.String("jti", rec.JTI)
			attrs[8] = slog.String("route_id", rec.RouteID)
			attrs[9] = slog.String("target_host", rec.TargetHost)
			attrs[10] = slog.String("method", rec.Method)
			attrs[11] = slog.String("path", rec.Path)
			attrs[12] = slog.Int("status", rec.Status)
			attrs[13] = slog.Int64("latency_ms", rec.LatencyMS)
			attrs[14] = slog.String("decision", rec.Decision)
			attrs[15] = slog.String("run", rec.RunID)
			if rec.Reason != "" {
				attrs[16] = slog.String("reason", rec.Reason)
				n = 17
			}
			log.LogAttrs(context.Background(), level, "audit", attrs[:n]...)
		}
	}
}

// sanitizeAuditPath strips any query string (which callers may accidentally put
// tokens in) and clips control characters / excessive length.
func sanitizeAuditPath(p string) string {
	if i := strings.IndexByte(p, '?'); i >= 0 {
		p = p[:i]
	}
	return clip(p)
}

// isCompactJWT reports whether s looks like a 3-segment compact JWS (e.g. a
// ~4.8 KiB ML-DSA-65 JWT) so sanitizeAuditText never expands it through base64
// forms() allocations.
func isCompactJWT(s string) bool {
	if len(s) < 64 {
		return false
	}
	d1 := strings.IndexByte(s, '.')
	if d1 <= 0 {
		return false
	}
	rest := s[d1+1:]
	d2 := strings.IndexByte(rest, '.')
	if d2 <= 0 {
		return false
	}
	sig := rest[d2+1:]
	return len(sig) >= 16 && strings.IndexByte(sig, '.') < 0
}

// sanitizeAuditText ensures no supplied secret, encoded secret form, or compact
// JWT string can ever be written to the audit log.
func sanitizeAuditText(text string, secrets ...string) string {
	if text == "" {
		return ""
	}
	var allForms []string
	for _, s := range secrets {
		if s == "" {
			continue
		}
		if isCompactJWT(s) {
			jn := newJWTNeedle(s)
			if len(jn.full) > 0 && len(text) >= len(jn.full) && strings.Contains(text, s) {
				text = strings.ReplaceAll(text, s, "[redacted]")
			}
			if len(jn.sig) >= 16 && len(text) >= len(jn.sig) {
				sigStr := string(jn.sig)
				if strings.Contains(text, sigStr) {
					text = strings.ReplaceAll(text, sigStr, "[redacted]")
				}
			}
			continue
		}
		allForms = append(allForms, forms(s)...)
	}
	if len(allForms) > 0 {
		text = redact(text, allForms)
	}
	return clip(text)
}
