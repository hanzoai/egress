package egress

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
	"zap-proto.io/zip/middleware"
)

// Policy evaluation errors. All policy refusals map to 403 Forbidden before
// KMS is ever contacted.
var (
	ErrRouteNotFound   = errors.New("egress: route not found")
	ErrClaimMismatch   = errors.New("egress: caller claims do not match route policy")
	ErrMethodDenied    = errors.New("egress: HTTP method denied by route policy")
	ErrPathDenied      = errors.New("egress: path denied by route policy")
	ErrPolicyMalformed = errors.New("egress: invalid route policy")
)

// PolicySet is the declarative set of zero-trust egress credential-injection
// routes. Every route is explicit and fail-closed: an unmatched route, claim,
// HTTP method, or path prefix is refused with 403 before KMS is read.
type PolicySet struct {
	AllowLegacyClassicalCrypto bool          `json:"allow_legacy_classical_crypto,omitempty" yaml:"allow_legacy_classical_crypto,omitempty"`
	Routes                     []RoutePolicy `json:"routes" yaml:"routes"`
}

// RoutePolicy binds one logical route ID (/v1/route/{id}/...) to its caller
// claim matchers, pinned HTTPS host, exact allowed path prefixes, allowed HTTP
// methods, sealed KMS secret reference(s), credential injection format, and
// optional per-key RPM pacing.
type RoutePolicy struct {
	ID                  string         `json:"id" yaml:"id"`
	TargetHost          string         `json:"target_host" yaml:"target_host"`
	AllowedPathPrefixes []string       `json:"allowed_path_prefixes" yaml:"allowed_path_prefixes"`
	AllowedMethods      []string       `json:"allowed_methods" yaml:"allowed_methods"`
	Matchers            []ClaimMatcher `json:"matchers" yaml:"matchers"`
	SecretRefs          []string       `json:"secret_refs" yaml:"secret_refs"`
	InjectHeader        string         `json:"inject_header,omitempty" yaml:"inject_header,omitempty"`
	InjectFormat        string         `json:"inject_format,omitempty" yaml:"inject_format,omitempty"`
	KeyRPM              int            `json:"key_rpm,omitempty" yaml:"key_rpm,omitempty"`
	SecretTTL           time.Duration  `json:"secret_ttl,omitempty" yaml:"secret_ttl,omitempty"`
	ForwardHeaders      []string       `json:"forward_headers,omitempty" yaml:"forward_headers,omitempty"`
}

// ClaimMatcher evaluates a verified WorkloadClaims identity. Within a single
// matcher, every specified (non-empty) constraint must match (AND). Across a
// route's Matchers slice, any matching entry authorizes the caller (OR).
//
// An empty matcher with zero constraints is rejected at compile time
// (fail-closed).
type ClaimMatcher struct {
	Issuers            []string `json:"issuers,omitempty" yaml:"issuers,omitempty"`
	Audiences          []string `json:"audiences,omitempty" yaml:"audiences,omitempty"`
	Subjects           []string `json:"subjects,omitempty" yaml:"subjects,omitempty"`
	SubjectPrefixes    []string `json:"subject_prefixes,omitempty" yaml:"subject_prefixes,omitempty"`
	Orgs                 []string `json:"orgs,omitempty" yaml:"orgs,omitempty"`
	Azps                 []string `json:"azps,omitempty" yaml:"azps,omitempty"`
	ServiceAccounts      []string `json:"service_accounts,omitempty" yaml:"service_accounts,omitempty"`
	RepositoryIDs        []string `json:"repository_ids,omitempty" yaml:"repository_ids,omitempty"`
	RepositoryIDPrefixes []string `json:"repository_id_prefixes,omitempty" yaml:"repository_id_prefixes,omitempty"`
	RepositoryOwnerIDs   []string `json:"repository_owner_ids,omitempty" yaml:"repository_owner_ids,omitempty"`
	JobWorkflowRefs      []string `json:"job_workflow_refs,omitempty" yaml:"job_workflow_refs,omitempty"`
	JobWorkflowSHAs      []string `json:"job_workflow_shas,omitempty" yaml:"job_workflow_shas,omitempty"`
	RequireWorkflowSHA   bool     `json:"require_workflow_sha,omitempty" yaml:"require_workflow_sha,omitempty"`
	Refs                 []string `json:"refs,omitempty" yaml:"refs,omitempty"`
	RefPrefixes        []string `json:"ref_prefixes,omitempty" yaml:"ref_prefixes,omitempty"`
	Environments       []string `json:"environments,omitempty" yaml:"environments,omitempty"`
	EventNames         []string `json:"event_names,omitempty" yaml:"event_names,omitempty"`
	RequireJTI         bool     `json:"require_jti,omitempty" yaml:"require_jti,omitempty"`
}

// isEmpty reports whether m specifies zero identity constraints.
func (m ClaimMatcher) isEmpty() bool {
	return len(m.Issuers) == 0 &&
		len(m.Audiences) == 0 &&
		len(m.Subjects) == 0 &&
		len(m.SubjectPrefixes) == 0 &&
		len(m.Orgs) == 0 &&
		len(m.Azps) == 0 &&
		len(m.ServiceAccounts) == 0 &&
		len(m.RepositoryIDs) == 0 &&
		len(m.RepositoryIDPrefixes) == 0 &&
		len(m.RepositoryOwnerIDs) == 0 &&
		len(m.JobWorkflowRefs) == 0 &&
		len(m.JobWorkflowSHAs) == 0 &&
		!m.RequireWorkflowSHA &&
		len(m.Refs) == 0 &&
		len(m.RefPrefixes) == 0 &&
		len(m.Environments) == 0 &&
		len(m.EventNames) == 0
}

// Match reports whether verified caller claims wc satisfy all constraints of m.
func (m ClaimMatcher) Match(wc WorkloadClaims) bool {
	if m.isEmpty() {
		return false
	}
	if m.RequireJTI && strings.TrimSpace(wc.JTI) == "" {
		return false
	}
	if len(m.Issuers) > 0 && !slices.Contains(m.Issuers, wc.Issuer) {
		return false
	}
	if len(m.Audiences) > 0 && !anyAudience(wc.Audience, m.Audiences) {
		return false
	}
	if len(m.Subjects) > 0 && !slices.Contains(m.Subjects, wc.Subject) {
		return false
	}
	if len(m.SubjectPrefixes) > 0 && !hasAnyPrefix(wc.Subject, m.SubjectPrefixes) {
		return false
	}
	if len(m.Orgs) > 0 && !slices.Contains(m.Orgs, wc.Tenant()) {
		return false
	}
	if len(m.Azps) > 0 && !slices.Contains(m.Azps, wc.Azp) {
		return false
	}
	if len(m.ServiceAccounts) > 0 && !slices.Contains(m.ServiceAccounts, wc.ServiceAccount) {
		return false
	}
	if len(m.RepositoryIDs) > 0 && !slices.Contains(m.RepositoryIDs, wc.RepositoryID) {
		return false
	}
	if len(m.RepositoryIDPrefixes) > 0 && !hasAnyPrefix(wc.RepositoryID, m.RepositoryIDPrefixes) {
		return false
	}
	if len(m.RepositoryOwnerIDs) > 0 && !slices.Contains(m.RepositoryOwnerIDs, wc.RepositoryOwnerID) {
		return false
	}
	if len(m.JobWorkflowRefs) > 0 && !slices.Contains(m.JobWorkflowRefs, wc.JobWorkflowRef) {
		return false
	}
	if len(m.JobWorkflowSHAs) > 0 && !slices.Contains(m.JobWorkflowSHAs, wc.JobWorkflowSHA) {
		return false
	}
	if m.RequireWorkflowSHA && strings.TrimSpace(wc.JobWorkflowSHA) == "" {
		return false
	}
	if len(m.Refs) > 0 && !slices.Contains(m.Refs, wc.Ref) {
		return false
	}
	if len(m.RefPrefixes) > 0 && !hasAnyPrefix(wc.Ref, m.RefPrefixes) {
		return false
	}
	if len(m.Environments) > 0 && !slices.Contains(m.Environments, wc.Environment) {
		return false
	}
	if len(m.EventNames) > 0 && !slices.Contains(m.EventNames, wc.EventName) {
		return false
	}
	return true
}

func anyAudience(got, want []string) bool {
	for _, a := range got {
		if slices.Contains(want, a) {
			return true
		}
	}
	return false
}

func hasAnyPrefix(s string, prefixes []string) bool {
	if s == "" {
		return false
	}
	for _, p := range prefixes {
		if p != "" && strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// forbiddenForwardHeaders lists inbound headers that a route policy may NEVER
// allowlist for forwarding upstream.
var forbiddenForwardHeaders = map[string]bool{
	"authorization":       true,
	"proxy-authorization": true,
	"host":                true,
	"x-forwarded-host":    true,
	"x-forwarded-for":     true,
	"x-forwarded-proto":   true,
	"x-forwarded-port":    true,
	"forwarded":           true,
	"x-original-url":      true,
	"x-rewrite-url":       true,
	"cookie":              true,
	"set-cookie":          true,
	"connection":          true,
	"keep-alive":          true,
	"proxy-connection":    true,
	"te":                  true,
	"trailer":             true,
	"transfer-encoding":   true,
	"upgrade":             true,
	"accept-encoding":     true,
}

// CompiledRoute is a validated, immutable route policy ready for concurrent
// request evaluation and key-ring acquisition.
type CompiledRoute struct {
	Policy         RoutePolicy
	methods        map[string]bool
	forwardHeaders []string
	ring           *KeyRing
	breaker        *middleware.Breaker
}

// CompiledPolicy indexes all validated routes by ID.
type CompiledPolicy struct {
	routes map[string]*CompiledRoute
}

// universePolicyDoc supports the declarative cm/hanzo-egress-policy schema
// (hanzo-inc/universe#641) alongside native PolicySet routes.
type universePolicyDoc struct {
	Routes []universeRoute `yaml:"routes" json:"routes"`
}

type universeRoute struct {
	ID                string                `yaml:"id" json:"id"`
	TargetHost        string                `yaml:"target_host" json:"target_host"`
	CallerClaims      *universeCallerClaims `yaml:"callerClaims" json:"callerClaims"`
	Target            *universeRouteTarget  `yaml:"target" json:"target"`
	SecretRef         *universeSecretRef    `yaml:"secretRef" json:"secretRef"`
	AllowRawKeyExport *bool                 `yaml:"allowRawKeyExport" json:"allowRawKeyExport"`
	InjectHeader      string                `yaml:"injectHeader" json:"injectHeader"`
	InjectFormat      string                `yaml:"injectFormat" json:"injectFormat"`
	ForwardHeaders    []string              `yaml:"forwardHeaders" json:"forwardHeaders"`
}

type universeCallerClaims struct {
	RepoID         string `yaml:"repoId" json:"repoId"`
	WorkflowSHA    string `yaml:"workflowSha" json:"workflowSha"`
	Environment    string `yaml:"environment" json:"environment"`
	ServiceAccount string `yaml:"serviceAccount" json:"serviceAccount"`
	Org            string `yaml:"org" json:"org"`
	Subject        string `yaml:"subject" json:"subject"`
	Azp            string `yaml:"azp" json:"azp"`
}

type universeRouteTarget struct {
	TLSHost           string   `yaml:"tlsHost" json:"tlsHost"`
	AllowedPathPrefix string   `yaml:"allowedPathPrefix" json:"allowedPathPrefix"`
	AllowedMethods    []string `yaml:"allowedMethods" json:"allowedMethods"`
}

type universeSecretRef struct {
	KMSPath string   `yaml:"kmsPath" json:"kmsPath"`
	Env     string   `yaml:"env" json:"env"`
	Keys    []string `yaml:"keys" json:"keys"`
}

// LoadPolicyFile reads a declarative YAML or JSON PolicySet from disk,
// supporting both the native PolicySet schema and the universe
// cm/hanzo-egress-policy (egress-policy.yaml) schema.
func LoadPolicyFile(filePath string) (*PolicySet, error) {
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("egress: read policy %s: %w", filePath, err)
	}
	var ps PolicySet
	if err := yaml.Unmarshal(raw, &ps); err != nil {
		return nil, fmt.Errorf("egress: parse policy %s: %w", filePath, err)
	}
	var udoc universePolicyDoc
	if err := yaml.Unmarshal(raw, &udoc); err != nil {
		return nil, fmt.Errorf("egress: parse universe policy %s: %w", filePath, err)
	}
	templates := DefaultRouteTemplates()
	for i := range ps.Routes {
		if i >= len(udoc.Routes) {
			break
		}
		ur := udoc.Routes[i]
		// Only normalize entries authored in the universe camelCase schema.
		if ps.Routes[i].TargetHost != "" || ur.Target == nil {
			continue
		}
		if ur.AllowRawKeyExport != nil && *ur.AllowRawKeyExport {
			return nil, fmt.Errorf("%w: route[%d] (%q): allowRawKeyExport must be false", ErrPolicyMalformed, i, ur.ID)
		}
		rp := &ps.Routes[i]
		rp.TargetHost = strings.TrimSpace(ur.Target.TLSHost)
		if p := strings.TrimSpace(ur.Target.AllowedPathPrefix); p != "" && len(rp.AllowedPathPrefixes) == 0 {
			rp.AllowedPathPrefixes = []string{p}
		}
		if len(rp.AllowedMethods) == 0 {
			if len(ur.Target.AllowedMethods) > 0 {
				rp.AllowedMethods = ur.Target.AllowedMethods
			} else {
				rp.AllowedMethods = []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete}
			}
		}
		if ur.CallerClaims != nil && len(rp.Matchers) == 0 {
			var cm ClaimMatcher
			if repo := strings.TrimSpace(ur.CallerClaims.RepoID); repo != "" {
				if prefix, ok := strings.CutSuffix(repo, "*"); ok && strings.HasSuffix(prefix, "/") {
					cm.RepositoryIDPrefixes = []string{prefix}
				} else {
					cm.RepositoryIDs = []string{repo}
				}
			}
			if sha := strings.TrimSpace(ur.CallerClaims.WorkflowSHA); sha != "" {
				if strings.EqualFold(sha, "required") {
					cm.RequireWorkflowSHA = true
				} else {
					cm.JobWorkflowSHAs = []string{sha}
				}
			}
			if env := strings.TrimSpace(ur.CallerClaims.Environment); env != "" {
				cm.Environments = []string{env}
			}
			if sa := strings.TrimSpace(ur.CallerClaims.ServiceAccount); sa != "" {
				cm.ServiceAccounts = []string{sa}
			}
			if org := strings.TrimSpace(ur.CallerClaims.Org); org != "" {
				cm.Orgs = []string{org}
			}
			if sub := strings.TrimSpace(ur.CallerClaims.Subject); sub != "" {
				cm.Subjects = []string{sub}
			}
			if azp := strings.TrimSpace(ur.CallerClaims.Azp); azp != "" {
				cm.Azps = []string{azp}
			}
			rp.Matchers = []ClaimMatcher{cm}
		}
		if ur.SecretRef != nil && len(rp.SecretRefs) == 0 {
			base := strings.Trim(strings.TrimSpace(ur.SecretRef.KMSPath), "/")
			for _, k := range ur.SecretRef.Keys {
				k = strings.TrimSpace(k)
				if k == "" {
					continue
				}
				if base == "" {
					rp.SecretRefs = append(rp.SecretRefs, k)
				} else {
					rp.SecretRefs = append(rp.SecretRefs, base+"/"+k)
				}
			}
		}
		if rp.InjectHeader == "" && ur.InjectHeader != "" {
			rp.InjectHeader = ur.InjectHeader
		}
		if rp.InjectFormat == "" && ur.InjectFormat != "" {
			rp.InjectFormat = ur.InjectFormat
		}
		if len(rp.ForwardHeaders) == 0 && len(ur.ForwardHeaders) > 0 {
			rp.ForwardHeaders = ur.ForwardHeaders
		}
		if tmpl, ok := templates[rp.ID]; ok {
			if rp.InjectHeader == "" {
				rp.InjectHeader = tmpl.InjectHeader
			}
			if rp.InjectFormat == "" {
				rp.InjectFormat = tmpl.InjectFormat
			}
			if len(rp.ForwardHeaders) == 0 {
				rp.ForwardHeaders = tmpl.ForwardHeaders
			}
		}
	}
	return &ps, nil
}

// CompilePolicy validates ps fail-closed and constructs a CompiledPolicy with
// per-route KeyRings backed by cache.
func CompilePolicy(ps *PolicySet, cache *SecretCache) (*CompiledPolicy, error) {
	cp := &CompiledPolicy{routes: map[string]*CompiledRoute{}}
	if ps == nil {
		return cp, nil
	}
	for i, r := range ps.Routes {
		cr, err := compileRoute(r, cache)
		if err != nil {
			return nil, fmt.Errorf("%w: route[%d] (%q): %v", ErrPolicyMalformed, i, r.ID, err)
		}
		if _, dup := cp.routes[cr.Policy.ID]; dup {
			return nil, fmt.Errorf("%w: duplicate route id %q", ErrPolicyMalformed, cr.Policy.ID)
		}
		cp.routes[cr.Policy.ID] = cr
	}
	return cp, nil
}

func compileRoute(r RoutePolicy, cache *SecretCache) (*CompiledRoute, error) {
	if !segment(r.ID) {
		return nil, fmt.Errorf("id %q is not a valid route segment", r.ID)
	}
	if err := validateTargetHost(r.TargetHost); err != nil {
		return nil, err
	}
	if len(r.AllowedPathPrefixes) == 0 {
		return nil, errors.New("allowed_path_prefixes must not be empty")
	}
	for _, p := range r.AllowedPathPrefixes {
		if err := validatePathPrefix(p); err != nil {
			return nil, fmt.Errorf("allowed_path_prefix %q: %w", p, err)
		}
	}
	if len(r.AllowedMethods) == 0 {
		return nil, errors.New("allowed_methods must not be empty")
	}
	methods := make(map[string]bool, len(r.AllowedMethods))
	for _, m := range r.AllowedMethods {
		upper := strings.ToUpper(strings.TrimSpace(m))
		if !verbs[upper] {
			return nil, fmt.Errorf("method %q is not allowed", m)
		}
		methods[upper] = true
	}
	if len(r.Matchers) == 0 {
		return nil, errors.New("matchers must not be empty")
	}
	for j, m := range r.Matchers {
		if m.isEmpty() {
			return nil, fmt.Errorf("matcher[%d] must specify at least one claim constraint", j)
		}
	}
	if len(r.SecretRefs) == 0 {
		return nil, errors.New("secret_refs must not be empty")
	}
	for _, ref := range r.SecretRefs {
		if err := validateSecretRef(ref); err != nil {
			return nil, fmt.Errorf("secret_ref %q: %w", ref, err)
		}
	}
	if r.InjectHeader == "" {
		r.InjectHeader = "Authorization"
	}
	r.InjectHeader = http.CanonicalHeaderKey(strings.TrimSpace(r.InjectHeader))
	if r.InjectHeader == "" || strings.ContainsAny(r.InjectHeader, "\r\n :") {
		return nil, errors.New("invalid inject_header")
	}
	if r.InjectFormat == "" {
		r.InjectFormat = "bearer"
	}
	if _, err := formatSecret(r.InjectFormat, "probe"); err != nil {
		return nil, err
	}
	if r.KeyRPM < 0 {
		return nil, errors.New("key_rpm must not be negative")
	}
	if r.SecretTTL < 0 {
		return nil, errors.New("secret_ttl must not be negative")
	}

	var fwd []string
	seenFwd := map[string]bool{}
	injectLower := strings.ToLower(r.InjectHeader)
	for _, h := range r.ForwardHeaders {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		lower := strings.ToLower(h)
		if forbiddenForwardHeaders[lower] || lower == injectLower {
			return nil, fmt.Errorf("forward_header %q is forbidden", h)
		}
		canon := http.CanonicalHeaderKey(h)
		if !seenFwd[canon] {
			seenFwd[canon] = true
			fwd = append(fwd, canon)
		}
	}

	return &CompiledRoute{
		Policy:         r,
		methods:        methods,
		forwardHeaders: fwd,
		ring:           NewKeyRing(cache, r.SecretRefs, r.KeyRPM, r.SecretTTL),
		breaker:        middleware.NewBreaker(middleware.BreakerConfig{}),
	}, nil
}

// Route looks up a compiled route by ID.
func (cp *CompiledPolicy) Route(id string) (*CompiledRoute, bool) {
	if cp == nil {
		return nil, false
	}
	r, ok := cp.routes[id]
	return r, ok
}

// Authorize checks caller claims, HTTP method, and raw upstream path against
// the route policy. Returns the validated (decodedPath, rawNormalizedPath) on
// success or a policy error (403) on refusal.
func (cr *CompiledRoute) Authorize(wc WorkloadClaims, method, rawPath string) (string, string, error) {
	matched := false
	for _, m := range cr.Policy.Matchers {
		if m.Match(wc) {
			matched = true
			break
		}
	}
	if !matched {
		return "", "", ErrClaimMismatch
	}
	upper := strings.ToUpper(strings.TrimSpace(method))
	if !cr.methods[upper] {
		return "", "", ErrMethodDenied
	}
	return validateRoutePath(rawPath, cr.Policy.AllowedPathPrefixes)
}

// validateTargetHost enforces that host is a bare HTTPS authority (hostname or
// hostname:port) with no scheme, path, credentials, or whitespace.
func validateTargetHost(host string) error {
	host = strings.TrimSpace(host)
	if host == "" {
		return errors.New("target_host must not be empty")
	}
	if strings.ContainsAny(host, "/\\@? \t\r\n#") || strings.Contains(host, "://") {
		return fmt.Errorf("target_host %q must be a bare host[:port]", host)
	}
	u, err := url.Parse("https://" + host)
	if err != nil || u.Host != host || u.Hostname() == "" || u.User != nil || u.Path != "" {
		return fmt.Errorf("target_host %q is not a valid host", host)
	}
	return nil
}

func validatePathPrefix(p string) error {
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") {
		return errors.New("must begin with a single /")
	}
	if strings.ContainsAny(p, "\\\r\n\x00? #") || strings.Contains(p, "..") {
		return errors.New("must not contain traversal, backslash, query, or whitespace")
	}
	return nil
}

func validateSecretRef(ref string) error {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return errors.New("empty ref")
	}
	trimmed := strings.Trim(ref, "/")
	if trimmed == "" {
		return errors.New("empty ref")
	}
	for seg := range strings.SplitSeq(trimmed, "/") {
		if seg == "" || seg == "." || seg == ".." || !segment(seg) {
			return fmt.Errorf("invalid segment %q", seg)
		}
	}
	return nil
}

// hasRawTraversal inspects a raw, unnormalized request path for traversal
// sequences (dot-segments, percent-encoded dots, backslashes, or control
// characters) BEFORE any HTTP router can collapse them.
func hasRawTraversal(raw string) bool {
	if raw == "" {
		return false
	}
	if i := strings.IndexByte(raw, '?'); i >= 0 {
		raw = raw[:i]
	}
	if strings.ContainsAny(raw, "\\\x00\r\n") {
		return true
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return true
		}
	}
	lower := strings.ToLower(raw)
	for _, banned := range []string{"%2e", "%252e", "%5c", "%255c", "%00", "%0d", "%0a", "://"} {
		if strings.Contains(lower, banned) {
			return true
		}
	}
	for seg := range strings.SplitSeq(raw, "/") {
		if seg == "." || seg == ".." {
			return true
		}
		unesc, err := url.PathUnescape(seg)
		if err != nil {
			return true
		}
		if unesc == "." || unesc == ".." || strings.ContainsAny(unesc, "\\\x00\r\n") {
			return true
		}
		if strings.Contains(strings.ToLower(unesc), "%2e") {
			return true
		}
		if unesc2, err := url.PathUnescape(unesc); err != nil || unesc2 == "." || unesc2 == ".." {
			return true
		}
	}
	return false
}

// validateRoutePath enforces hard SSRF and path-traversal immunity on an
// upstream path before KMS is read. It rejects:
//   - empty, relative, scheme-bearing, or protocol-relative (//) paths
//   - backslashes, control chars, NUL/CR/LF
//   - dot-segments (`.` or `..`), percent-encoded dots (`%2e`, `%2E`),
//     double-encoded dots (`%252e`), and malformed percent-encodings
//   - any path not matching one of allowedPrefixes on a segment boundary
func validateRoutePath(rawPath string, allowedPrefixes []string) (string, string, error) {
	if !strings.HasPrefix(rawPath, "/") || strings.HasPrefix(rawPath, "//") {
		return "", "", ErrPathDenied
	}
	if hasRawTraversal(rawPath) {
		return "", "", ErrPathDenied
	}

	// Reject any embedded empty segments beyond a single trailing slash to avoid
	// path-prefix confusion across upstream reverse proxies.
	if strings.Contains(rawPath, "//") {
		return "", "", ErrPathDenied
	}

	decoded, err := url.PathUnescape(rawPath)
	if err != nil || !strings.HasPrefix(decoded, "/") || strings.HasPrefix(decoded, "//") {
		return "", "", ErrPathDenied
	}
	if strings.ContainsAny(decoded, "\\\x00\r\n") {
		return "", "", ErrPathDenied
	}

	// Check cleaned canonical path as well as decoded path against prefixes.
	cleaned := path.Clean(decoded)
	if strings.HasSuffix(decoded, "/") && !strings.HasSuffix(cleaned, "/") {
		cleaned += "/"
	}
	if cleaned != decoded {
		return "", "", ErrPathDenied
	}

	for _, prefix := range allowedPrefixes {
		if matchesPathPrefix(decoded, prefix) {
			return decoded, rawPath, nil
		}
	}
	return "", "", ErrPathDenied
}

// matchesPathPrefix reports whether p starts with prefix on a path-segment
// boundary (so prefix "/v1" matches "/v1" and "/v1/models", never "/v10/admin").
func matchesPathPrefix(p, prefix string) bool {
	if prefix == "/" {
		return strings.HasPrefix(p, "/")
	}
	if strings.HasSuffix(prefix, "/") {
		return strings.HasPrefix(p, prefix)
	}
	if !strings.HasPrefix(p, prefix) {
		return false
	}
	return len(p) == len(prefix) || p[len(prefix)] == '/'
}

// formatSecret builds the outbound header value from the configured
// InjectFormat and sealed KMS secret.
func formatSecret(format, secret string) (string, error) {
	switch format {
	case "", "bearer":
		return "Bearer " + secret, nil
	case "raw":
		return secret, nil
	case "basic-token":
		return "Basic " + base64.StdEncoding.EncodeToString([]byte("__token__:"+secret)), nil
	case "basic-user":
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(secret+":")), nil
	default:
		if strings.Contains(format, "{{secret}}") {
			return strings.ReplaceAll(format, "{{secret}}", secret), nil
		}
		return "", fmt.Errorf("unsupported inject_format %q", format)
	}
}

// DefaultRouteTemplates returns canonical pinned HTTPS target templates for
// both runtime upstream APIs and release/publish APIs. Templates carry no
// Matchers or SecretRefs by design (fail-closed): operators or callers bind
// explicit claim matchers and sealed KMS secret refs per deployment.
func DefaultRouteTemplates() map[string]RoutePolicy {
	return map[string]RoutePolicy{
		// Runtime upstream APIs
		"nvidia-nim": {
			ID:                  "nvidia-nim",
			TargetHost:          "integrate.api.nvidia.com",
			AllowedPathPrefixes: []string{"/v1/"},
			AllowedMethods:      []string{http.MethodGet, http.MethodPost},
			InjectHeader:        "Authorization",
			InjectFormat:        "bearer",
		},
		"openrouter": {
			ID:                  "openrouter",
			TargetHost:          "openrouter.ai",
			AllowedPathPrefixes: []string{"/api/v1/"},
			AllowedMethods:      []string{http.MethodGet, http.MethodPost},
			InjectHeader:        "Authorization",
			InjectFormat:        "bearer",
			ForwardHeaders:      []string{"HTTP-Referer", "X-Title"},
		},
		"stripe": {
			ID:                  "stripe",
			TargetHost:          "api.stripe.com",
			AllowedPathPrefixes: []string{"/v1/"},
			AllowedMethods:      []string{http.MethodGet, http.MethodPost, http.MethodDelete},
			InjectHeader:        "Authorization",
			InjectFormat:        "bearer",
			ForwardHeaders:      []string{"Idempotency-Key", "Stripe-Version", "Stripe-Account"},
		},
		"github": {
			ID:                  "github",
			TargetHost:          "api.github.com",
			AllowedPathPrefixes: []string{"/"},
			AllowedMethods:      []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete},
			InjectHeader:        "Authorization",
			InjectFormat:        "bearer",
			ForwardHeaders:      []string{"X-GitHub-Api-Version"},
		},

		// Release / publish APIs
		"apple-notary": {
			ID:                  "apple-notary",
			TargetHost:          "appstoreconnect.apple.com",
			AllowedPathPrefixes: []string{"/notary/v2/"},
			AllowedMethods:      []string{http.MethodGet, http.MethodPost},
			InjectHeader:        "Authorization",
			InjectFormat:        "bearer",
		},
		"npm": {
			ID:                  "npm",
			TargetHost:          "registry.npmjs.org",
			AllowedPathPrefixes: []string{"/"},
			AllowedMethods:      []string{http.MethodGet, http.MethodPut, http.MethodPost, http.MethodDelete},
			InjectHeader:        "Authorization",
			InjectFormat:        "bearer",
			ForwardHeaders:      []string{"npm-command", "npm-otp"},
		},
		"pypi": {
			ID:                  "pypi",
			TargetHost:          "upload.pypi.org",
			AllowedPathPrefixes: []string{"/legacy/"},
			AllowedMethods:      []string{http.MethodPost},
			InjectHeader:        "Authorization",
			InjectFormat:        "basic-token",
		},
	}
}
