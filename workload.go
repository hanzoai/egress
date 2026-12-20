package egress

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/hanzoai/jwt"
)

// Workloads is the dedicated custody and accounting namespace for short-lived
// IAM workload / SPIFFE / CI OIDC identities. Kept separate from Persons and
// Programs so workload identifiers can never collide with human or app paths.
const Workloads = "workloads"

// WorkloadClaims holds the cryptographically verified OIDC, SPIFFE, and CI
// claims extracted from a short-lived Hanzo IAM workload JWT.
//
// Every field comes strictly from a signature-, issuer-, audience-, and
// expiry-verified token payload; nothing from request headers or bodies ever
// populates this struct.
type WorkloadClaims struct {
	Issuer            string   `json:"iss"`
	Audience          []string `json:"aud"`
	Subject           string   `json:"sub"`
	Org               string   `json:"org"`
	Owner             string   `json:"owner"`
	ServiceAccount    string   `json:"service_account"`
	RepositoryID      string   `json:"repository_id"`
	RepositoryOwnerID string   `json:"repository_owner_id"`
	JobWorkflowRef    string   `json:"job_workflow_ref"`
	JobWorkflowSHA    string   `json:"job_workflow_sha"`
	Ref               string   `json:"ref"`
	Environment       string   `json:"environment"`
	EventName         string   `json:"event_name"`
	JTI               string   `json:"jti"`
	Type              string   `json:"type"`
	Azp               string   `json:"azp"`
	ExpiresAt         time.Time
}

// Tenant returns the verified organization slug (`org`, falling back to IAM's
// `owner` claim).
func (w WorkloadClaims) Tenant() string {
	if w.Org != "" {
		return w.Org
	}
	return w.Owner
}

// Actor returns the non-secret workload identifier for audit logs: the
// service_account when present, otherwise the repository_id, otherwise empty.
func (w WorkloadClaims) Actor() string {
	if w.ServiceAccount != "" {
		return "sa:" + w.ServiceAccount
	}
	if w.RepositoryID != "" {
		return "repo:" + w.RepositoryID
	}
	return ""
}

// HasAudience reports whether aud is present in the token's verified audience
// list.
func (w WorkloadClaims) HasAudience(aud string) bool {
	for _, a := range w.Audience {
		if a == aud {
			return true
		}
	}
	return false
}

// issuerSource holds an additional trusted OIDC issuer and its JWKS cache.
type issuerSource struct {
	issuers []string
	ttl     time.Duration
	fetch   func(context.Context) ([]byte, error)

	mu   sync.Mutex
	keys []byte
	at   time.Time
}

func (s *issuerSource) keySet(ctx context.Context) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.keys != nil && time.Since(s.at) < s.ttl {
		return s.keys, nil
	}
	keys, err := s.fetch(ctx)
	if err != nil || len(keys) == 0 {
		if s.keys != nil {
			return s.keys, nil
		}
		if err == nil {
			err = errors.New("empty key set")
		}
		return nil, err
	}
	s.keys, s.at = keys, time.Now()
	return s.keys, nil
}

// AddIssuer registers an additional trusted OIDC issuer whose JWKS is fetched
// from jwksURL. Empty jwksURL reuses the verifier's primary JWKS document.
func (v *Verifier) AddIssuer(issuer, jwksURL string) {
	issuer = strings.TrimSpace(issuer)
	jwksURL = strings.TrimSpace(jwksURL)
	if issuer == "" {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if jwksURL == "" {
		for _, existing := range v.issuers {
			if existing == issuer {
				return
			}
		}
		v.issuers = append(v.issuers, issuer)
		return
	}
	v.extra = append(v.extra, &issuerSource{
		issuers: trustedIssuers(issuer),
		ttl:     v.ttl,
		fetch:   func(ctx context.Context) ([]byte, error) { return getWith(ctx, v.client(), jwksURL) },
	})
}

// AddIssuerKeys registers an additional trusted OIDC issuer backed by a custom
// key-set fetcher (useful for offline tests and embedded issuers).
func (v *Verifier) AddIssuerKeys(issuer string, fetch func(context.Context) ([]byte, error)) {
	issuer = strings.TrimSpace(issuer)
	if issuer == "" || fetch == nil {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.extra = append(v.extra, &issuerSource{
		issuers: trustedIssuers(issuer),
		ttl:     v.ttl,
		fetch:   fetch,
	})
}

// VerifyIdentity validates a bearer JWT (person, program, or short-lived
// IAM/OIDC/SPIFFE workload token) against the verifier's trusted issuer key
// sets, enforcing signature, issuer, audience, expiry, and not-before checks.
//
// It returns both the Principal (for rate-limiting, concurrency isolation, and
// custody paths) and the full verified WorkloadClaims (for declarative route
// policy matching). Fails closed with ErrAnonymous on any invalid, expired,
// untrusted, or malformed token.
func (v *Verifier) VerifyIdentity(ctx context.Context, authorization string) (Principal, WorkloadClaims, error) {
	raw := bearer(authorization)
	if raw == "" {
		return Principal{}, WorkloadClaims{}, ErrAnonymous
	}

	claims, err := v.verifyToken(ctx, raw)
	if err != nil {
		return Principal{}, WorkloadClaims{}, err
	}

	wc, err := decodeVerifiedWorkloadClaims(raw, claims)
	if err != nil {
		return Principal{}, WorkloadClaims{}, ErrAnonymous
	}

	// Standard Hanzo IAM person or program identity.
	if p, err := identify(claims); err == nil {
		return p, wc, nil
	}

	// Short-lived IAM / SPIFFE / CI workload identity.
	if p, err := identifyWorkload(wc); err == nil {
		return p, wc, nil
	}

	return Principal{}, WorkloadClaims{}, ErrAnonymous
}

const algMLDSA65 = "MLDSA65"

// jwtHeaderAlg returns the JOSE "alg" header field from a compact JWS string.
func jwtHeaderAlg(raw string) string {
	dot := strings.IndexByte(raw, '.')
	if dot <= 0 {
		return ""
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(raw[:dot])
	if err != nil {
		return ""
	}
	var hdr struct {
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return ""
	}
	return hdr.Alg
}

func (v *Verifier) verifyToken(ctx context.Context, raw string) (*jwt.Claims, error) {
	if !v.allowLegacyClassical.Load() && jwtHeaderAlg(raw) != algMLDSA65 {
		return nil, ErrAnonymous
	}
	keys, primaryErr := v.keySet(ctx)
	if primaryErr == nil {
		v.mu.Lock()
		issuers := append([]string(nil), v.issuers...)
		v.mu.Unlock()
		for _, iss := range issuers {
			c, err := jwt.ParseJWKS(raw, keys,
				jwt.WithIssuer(iss),
				jwt.WithAudience(v.audience),
				jwt.WithExpiryRequired(),
			)
			if err == nil && c != nil {
				return c, nil
			}
		}
	}

	v.mu.Lock()
	extras := append([]*issuerSource(nil), v.extra...)
	v.mu.Unlock()

	anyKeys := primaryErr == nil
	for _, src := range extras {
		ek, err := src.keySet(ctx)
		if err != nil {
			continue
		}
		anyKeys = true
		for _, iss := range src.issuers {
			c, err := jwt.ParseJWKS(raw, ek,
				jwt.WithIssuer(iss),
				jwt.WithAudience(v.audience),
				jwt.WithExpiryRequired(),
			)
			if err == nil && c != nil {
				return c, nil
			}
		}
	}

	if !anyKeys {
		return nil, fmt.Errorf("%w: keys unavailable", ErrAnonymous)
	}
	return nil, ErrAnonymous
}

// rawWorkloadPayload decodes JSON fields from the already signature-verified
// JWT payload segment.
type rawWorkloadPayload struct {
	Issuer            string          `json:"iss"`
	Audience          json.RawMessage `json:"aud"`
	Subject           string          `json:"sub"`
	Org               string          `json:"org"`
	Owner             string          `json:"owner"`
	ServiceAccount    string          `json:"service_account"`
	RepositoryID      string          `json:"repository_id"`
	RepositoryOwnerID string          `json:"repository_owner_id"`
	JobWorkflowRef    string          `json:"job_workflow_ref"`
	JobWorkflowSHA    string          `json:"job_workflow_sha"`
	Ref               string          `json:"ref"`
	Environment       string          `json:"environment"`
	EventName         string          `json:"event_name"`
	JTI               string          `json:"jti"`
	Type              string          `json:"type"`
	Azp               string          `json:"azp"`
}

func decodeVerifiedWorkloadClaims(raw string, verified *jwt.Claims) (WorkloadClaims, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return WorkloadClaims{}, ErrAnonymous
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return WorkloadClaims{}, ErrAnonymous
	}
	var rp rawWorkloadPayload
	if err := json.Unmarshal(payload, &rp); err != nil {
		return WorkloadClaims{}, ErrAnonymous
	}

	wc := WorkloadClaims{
		Issuer:            rp.Issuer,
		Subject:           rp.Subject,
		Org:               rp.Org,
		Owner:             rp.Owner,
		ServiceAccount:    rp.ServiceAccount,
		RepositoryID:      rp.RepositoryID,
		RepositoryOwnerID: rp.RepositoryOwnerID,
		JobWorkflowRef:    rp.JobWorkflowRef,
		JobWorkflowSHA:    rp.JobWorkflowSHA,
		Ref:               rp.Ref,
		Environment:       rp.Environment,
		EventName:         rp.EventName,
		JTI:               rp.JTI,
		Type:              rp.Type,
		Azp:               rp.Azp,
	}
	if verified.ExpiresAt != nil {
		wc.ExpiresAt = verified.ExpiresAt.Time
	}
	if len(verified.Audience) > 0 {
		wc.Audience = append([]string(nil), verified.Audience...)
	} else if len(rp.Audience) > 0 {
		var single string
		if err := json.Unmarshal(rp.Audience, &single); err == nil && single != "" {
			wc.Audience = []string{single}
		} else {
			var list []string
			if err := json.Unmarshal(rp.Audience, &list); err == nil {
				wc.Audience = list
			}
		}
	}
	if wc.Issuer == "" {
		wc.Issuer = verified.Issuer
	}
	if wc.Subject == "" {
		wc.Subject = verified.Subject
	}
	if wc.JTI == "" {
		wc.JTI = verified.ID
	}
	if wc.Owner == "" && verified.User != nil {
		wc.Owner = verified.Owner
	}
	return wc, nil
}

// identifyWorkload constructs a Principal for a verified workload or CI OIDC
// token that carries either a service_account or repository_id claim.
func identifyWorkload(wc WorkloadClaims) (Principal, error) {
	if strings.TrimSpace(wc.Subject) == "" {
		return Principal{}, ErrAnonymous
	}

	var name string
	switch {
	case wc.ServiceAccount != "":
		name = wc.ServiceAccount
	case wc.RepositoryID != "":
		name = wc.RepositoryID
	default:
		return Principal{}, ErrAnonymous
	}
	if !segment(name) {
		return Principal{}, ErrAnonymous
	}

	org := wc.Tenant()
	if org == "" && wc.RepositoryOwnerID != "" && segment(wc.RepositoryOwnerID) {
		// Distinct prefix so an un-tenanted CI owner ID can never collide with
		// a registered Hanzo tenant slug in org-level accounting.
		org = "ci-" + wc.RepositoryOwnerID
	}
	if !segment(org) {
		return Principal{}, ErrAnonymous
	}

	return Principal{
		Org:   org,
		Kind:  Workloads,
		Name:  name,
		Until: wc.ExpiresAt,
	}, nil
}

type workloadKey struct{}

// withWorkload attaches verified WorkloadClaims to ctx.
func withWorkload(ctx context.Context, wc WorkloadClaims) context.Context {
	return context.WithValue(ctx, workloadKey{}, wc)
}

// workloadOf recovers verified WorkloadClaims from ctx.
func workloadOf(ctx context.Context) (WorkloadClaims, bool) {
	wc, ok := ctx.Value(workloadKey{}).(WorkloadClaims)
	return wc, ok && wc.Issuer != ""
}
