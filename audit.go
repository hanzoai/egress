package egress

import (
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"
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

// AuditLog serializes structured JSONL audit records append-only to an optional
// io.Writer (such as an O_APPEND file) while also forwarding them to the
// service's slog.Logger.
type AuditLog struct {
	mu     sync.Mutex
	w      io.Writer
	closer io.Closer
}

// NewAuditLog creates an append-only audit log writing JSONL lines to w.
func NewAuditLog(w io.Writer) *AuditLog {
	return &AuditLog{w: w}
}

// OpenAuditLog opens path in strict append-only mode (O_CREATE|O_WRONLY|O_APPEND,
// 0600 permissions) for tamper-evident JSONL audit logging.
func OpenAuditLog(path string) (*AuditLog, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	return &AuditLog{w: f, closer: f}, nil
}

// SetWriter replaces the underlying append-only writer safely.
func (a *AuditLog) SetWriter(w io.Writer) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.w = w
}

// Close closes the underlying audit file if opened by OpenAuditLog.
func (a *AuditLog) Close() error {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closer != nil {
		err := a.closer.Close()
		a.closer = nil
		a.w = nil
		return err
	}
	return nil
}

// Write sanitizes rec (defensively stripping any JWT-like or secret strings and
// clipping path/reason) and appends one JSON line to the audit stream and slog.
func (a *AuditLog) Write(log *slog.Logger, rec AuditRecord, secrets ...string) {
	if rec.Timestamp == "" {
		rec.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	rec.Path = sanitizeAuditPath(rec.Path)
	rec.Reason = sanitizeAuditText(rec.Reason, secrets...)
	rec.CallerSub = sanitizeAuditText(rec.CallerSub, secrets...)

	if a != nil {
		if line, err := json.Marshal(rec); err == nil {
			line = append(line, '\n')
			a.mu.Lock()
			if a.w != nil {
				_, _ = a.w.Write(line)
			}
			a.mu.Unlock()
		}
	}

	if log != nil {
		attrs := []any{
			"timestamp", rec.Timestamp,
			"caller_sub", rec.CallerSub,
			"service_account", rec.ServiceAccount,
			"repository_id", rec.RepositoryID,
			"actor", rec.Actor,
			"org", rec.Org,
			"principal", rec.Principal,
			"jti", rec.JTI,
			"route_id", rec.RouteID,
			"target_host", rec.TargetHost,
			"method", rec.Method,
			"path", rec.Path,
			"status", rec.Status,
			"latency_ms", rec.LatencyMS,
			"decision", rec.Decision,
			"run", rec.RunID,
		}
		if rec.Reason != "" {
			attrs = append(attrs, "reason", rec.Reason)
		}
		if rec.Decision == "allow" {
			log.Info("audit", attrs...)
		} else {
			log.Warn("audit", attrs...)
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
		allForms = append(allForms, forms(s)...)
	}
	if len(allForms) > 0 {
		text = redact(text, allForms)
	}
	return clip(text)
}
