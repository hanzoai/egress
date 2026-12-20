package egress

import (
	"bytes"
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"
	"github.com/hanzoai/jwt"
	"hanzo.ai/authz"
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

// issuerSource holds an additional trusted OIDC issuer and its parsed JWKS cache.
type issuerSource struct {
	issuers  []string
	ttl      time.Duration
	fetch    func(context.Context) ([]byte, error)
	onRotate func()

	ks atomic.Pointer[parsedKeySet]
	mu sync.Mutex
}

func (s *issuerSource) parsedKeySet(ctx context.Context) (*parsedKeySet, error) {
	if ks := s.ks.Load(); ks != nil && time.Since(ks.fetchedAt) < s.ttl {
		return ks, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if ks := s.ks.Load(); ks != nil && time.Since(ks.fetchedAt) < s.ttl {
		return ks, nil
	}
	prev := s.ks.Load()
	keys, err := s.fetch(ctx)
	if err != nil || len(keys) == 0 {
		if prev != nil {
			return prev, nil
		}
		if err == nil {
			err = errors.New("empty key set")
		}
		return nil, err
	}
	now := time.Now()
	if prev != nil && bytes.Equal(prev.raw, keys) {
		refreshed := &parsedKeySet{
			byKid:     prev.byKid,
			raw:       prev.raw,
			fetchedAt: now,
		}
		s.ks.Store(refreshed)
		return refreshed, nil
	}
	parsed, err := parseJWKS(keys, now)
	if err != nil {
		if prev != nil {
			return prev, nil
		}
		return nil, err
	}
	s.ks.Store(parsed)
	if prev != nil && s.onRotate != nil {
		s.onRotate()
	}
	return parsed, nil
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
		v.rebuildIssuerSnapshotLocked()
		return
	}
	v.extra = append(v.extra, &issuerSource{
		issuers:  trustedIssuers(issuer),
		ttl:      v.ttl,
		fetch:    func(ctx context.Context) ([]byte, error) { return getWith(ctx, v.client(), jwksURL) },
		onRotate: v.tokenCache.InvalidateAll,
	})
	v.rebuildIssuerSnapshotLocked()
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
		issuers:  trustedIssuers(issuer),
		ttl:      v.ttl,
		fetch:    fetch,
		onRotate: v.tokenCache.InvalidateAll,
	})
	v.rebuildIssuerSnapshotLocked()
}

// verifiedTokenCache is a bounded 64-shard LRU cache keyed strictly by
// SHA-256(rawJWT) so raw bearer tokens are never retained in cache memory.
// Entries expire at min(30s, verifierTTL, tokenExp) and are invalidated on
// JWKS key rotation, algorithm policy change, or Verifier.Close().
const (
	tokenCacheShards   = 64
	tokenCachePerShard = 128 // 64 * 128 = 8,192 max cached tokens
	maxTokenCacheTTL   = 30 * time.Second
)

type tokenCacheEntry struct {
	key        [32]byte
	p          Principal
	wc         WorkloadClaims
	cacheUntil int64 // unix nanos
	gen        uint64
	prev, next *tokenCacheEntry
}

type tokenCacheShard struct {
	mu    sync.Mutex
	items map[[32]byte]*tokenCacheEntry
	head  *tokenCacheEntry // most recently used
	tail  *tokenCacheEntry // least recently used
}

type verifiedTokenCache struct {
	gen    atomic.Uint64
	shards [tokenCacheShards]tokenCacheShard
}

func newVerifiedTokenCache() *verifiedTokenCache {
	c := &verifiedTokenCache{}
	for i := range c.shards {
		c.shards[i].items = make(map[[32]byte]*tokenCacheEntry, 16)
	}
	return c
}

func (c *verifiedTokenCache) Get(key [32]byte, nowNano int64) (Principal, WorkloadClaims, bool) {
	if c == nil {
		return Principal{}, WorkloadClaims{}, false
	}
	gen := c.gen.Load()
	sh := &c.shards[key[0]&(tokenCacheShards-1)]
	sh.mu.Lock()
	ent, ok := sh.items[key]
	if !ok {
		sh.mu.Unlock()
		return Principal{}, WorkloadClaims{}, false
	}
	if ent.gen != gen || nowNano >= ent.cacheUntil {
		sh.removeLocked(ent)
		delete(sh.items, key)
		sh.mu.Unlock()
		return Principal{}, WorkloadClaims{}, false
	}
	sh.moveToFrontLocked(ent)
	p, wc := ent.p, ent.wc
	sh.mu.Unlock()
	return p, wc, true
}

func (c *verifiedTokenCache) Put(key [32]byte, p Principal, wc WorkloadClaims, cacheUntil int64) {
	if c == nil {
		return
	}
	gen := c.gen.Load()
	sh := &c.shards[key[0]&(tokenCacheShards-1)]
	sh.mu.Lock()
	if ent, ok := sh.items[key]; ok {
		ent.p = p
		ent.wc = wc
		ent.cacheUntil = cacheUntil
		ent.gen = gen
		sh.moveToFrontLocked(ent)
		sh.mu.Unlock()
		return
	}
	if len(sh.items) >= tokenCachePerShard && sh.tail != nil {
		evict := sh.tail
		sh.removeLocked(evict)
		delete(sh.items, evict.key)
	}
	ent := &tokenCacheEntry{
		key:        key,
		p:          p,
		wc:         wc,
		cacheUntil: cacheUntil,
		gen:        gen,
	}
	sh.items[key] = ent
	sh.pushFrontLocked(ent)
	sh.mu.Unlock()
}

func (c *verifiedTokenCache) InvalidateAll() {
	if c == nil {
		return
	}
	c.gen.Add(1)
	for i := range c.shards {
		sh := &c.shards[i]
		sh.mu.Lock()
		clear(sh.items)
		sh.head = nil
		sh.tail = nil
		sh.mu.Unlock()
	}
}

func (s *tokenCacheShard) pushFrontLocked(e *tokenCacheEntry) {
	e.prev = nil
	e.next = s.head
	if s.head != nil {
		s.head.prev = e
	} else {
		s.tail = e
	}
	s.head = e
}

func (s *tokenCacheShard) removeLocked(e *tokenCacheEntry) {
	if e.prev != nil {
		e.prev.next = e.next
	} else {
		s.head = e.next
	}
	if e.next != nil {
		e.next.prev = e.prev
	} else {
		s.tail = e.prev
	}
	e.prev = nil
	e.next = nil
}

func (s *tokenCacheShard) moveToFrontLocked(e *tokenCacheEntry) {
	if s.head == e {
		return
	}
	s.removeLocked(e)
	s.pushFrontLocked(e)
}

var (
	pqOnlyValidMethods = []string{authz.AlgMLDSA65}
	legacyValidMethods = []string{authz.AlgMLDSA65, "RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512"}
)

// verifiedClaims decodes both standard Hanzo jwt.Claims and workload/CI claims
// in a single JSON unmarshal pass during cryptographic JWT verification.
type verifiedClaims struct {
	jwt.Claims
	Org               string `json:"org,omitempty"`
	ServiceAccount    string `json:"service_account,omitempty"`
	RepositoryID      string `json:"repository_id,omitempty"`
	RepositoryOwnerID string `json:"repository_owner_id,omitempty"`
	JobWorkflowRef    string `json:"job_workflow_ref,omitempty"`
	JobWorkflowSHA    string `json:"job_workflow_sha,omitempty"`
	Ref               string `json:"ref,omitempty"`
	Environment       string `json:"environment,omitempty"`
	EventName         string `json:"event_name,omitempty"`
}

func (vc *verifiedClaims) toWorkloadClaims() WorkloadClaims {
	wc := WorkloadClaims{
		Issuer:            vc.Issuer,
		Subject:           vc.Subject,
		Org:               vc.Org,
		ServiceAccount:    vc.ServiceAccount,
		RepositoryID:      vc.RepositoryID,
		RepositoryOwnerID: vc.RepositoryOwnerID,
		JobWorkflowRef:    vc.JobWorkflowRef,
		JobWorkflowSHA:    vc.JobWorkflowSHA,
		Ref:               vc.Ref,
		Environment:       vc.Environment,
		EventName:         vc.EventName,
		JTI:               vc.ID,
		Type:              vc.Type,
		Azp:               vc.Azp,
	}
	if vc.User != nil {
		wc.Owner = vc.Owner
	}
	if vc.ExpiresAt != nil {
		wc.ExpiresAt = vc.ExpiresAt.Time
	}
	if len(vc.Audience) > 0 {
		wc.Audience = append([]string(nil), vc.Audience...)
	}
	return wc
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

	// Fast path: check bounded sharded LRU verified-token cache by SHA-256(raw).
	var cacheKey [32]byte
	canCache := v.ttl > 0
	var nowNano int64
	if canCache {
		cacheKey = sha256.Sum256(unsafeStringBytes(raw))
		nowNano = time.Now().UnixNano()
		if p, wc, ok := v.tokenCache.Get(cacheKey, nowNano); ok {
			return p, wc, nil
		}
	}

	vc, err := v.verifyToken(ctx, raw)
	if err != nil {
		return Principal{}, WorkloadClaims{}, err
	}

	wc := vc.toWorkloadClaims()

	// Standard Hanzo IAM person or program identity, or short-lived workload identity.
	p, err := identify(&vc.Claims)
	if err != nil {
		p, err = identifyWorkload(wc)
		if err != nil {
			return Principal{}, WorkloadClaims{}, ErrAnonymous
		}
	}
	p.precomputeKeys()

	if canCache && !p.Until.IsZero() {
		ttl := min(maxTokenCacheTTL, v.ttl)
		cacheUntil := time.Now().Add(ttl)
		if p.Until.Before(cacheUntil) {
			cacheUntil = p.Until
		}
		if untilNano := cacheUntil.UnixNano(); untilNano > nowNano {
			v.tokenCache.Put(cacheKey, p, wc, untilNano)
		}
	}

	return p, wc, nil
}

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

// peekJWTIssuer reads the unverified `iss` claim strictly to route to the
// matching trusted issuerSource on cache miss; cryptographic verification
// subsequently enforces exact issuer match against that source's trusted list.
func peekJWTIssuer(raw string) string {
	dot1 := strings.IndexByte(raw, '.')
	if dot1 <= 0 {
		return ""
	}
	rest := raw[dot1+1:]
	dot2 := strings.IndexByte(rest, '.')
	if dot2 <= 0 {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(rest[:dot2])
	if err != nil {
		return ""
	}
	var peek struct {
		Iss string `json:"iss"`
	}
	if err := json.Unmarshal(payload, &peek); err != nil {
		return ""
	}
	return peek.Iss
}

// algRetired is the first alg IAM signed machine-app tokens with (hanzo-egress, hanzo-ci, hanzo-dial): the same
// ML-DSA-65 signature under another label. It is read verify-only through authz, never registered with
// golang-jwt, until stage 2 deletes it.
const algRetired = "MLDSA65"

// parseRetired verifies a token that names algRetired with authz, which checks the signature against the key the
// kid names, the expiry and the issuer allowlist, then decodes the claims the signature covers and applies the
// audience and expiry checks the parser applies to every other token.
func (v *Verifier) parseRetired(raw string, ks *parsedKeySet, allowedIssuers map[string]struct{}, singleIssuer string) (*verifiedClaims, error) {
	issuers := make([]string, 0, len(allowedIssuers)+1)
	if singleIssuer != "" {
		issuers = append(issuers, singleIssuer)
	}
	for iss := range allowedIssuers {
		issuers = append(issuers, iss)
	}
	keys := func(kid string) []crypto.PublicKey {
		if pk, ok := ks.byKid[kid].(*mldsa.PublicKey); ok {
			return []crypto.PublicKey{pk}
		}
		return nil
	}
	if _, err := authz.Verify(raw, keys, issuers); err != nil {
		return nil, ErrAnonymous
	}
	parts := strings.Split(raw, ".")
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, ErrAnonymous
	}
	vc := &verifiedClaims{}
	if err := json.Unmarshal(payload, vc); err != nil {
		return nil, ErrAnonymous
	}
	if err := gojwt.NewValidator(gojwt.WithAudience(v.audience), gojwt.WithExpirationRequired()).Validate(vc); err != nil {
		return nil, ErrAnonymous
	}
	return vc, nil
}

func (v *Verifier) parseWithKeySet(raw string, ks *parsedKeySet, allowedIssuers map[string]struct{}, singleIssuer string) (*verifiedClaims, error) {
	if jwtHeaderAlg(raw) == algRetired {
		return v.parseRetired(raw, ks, allowedIssuers, singleIssuer)
	}
	validMethods := pqOnlyValidMethods
	if v.allowLegacyClassical.Load() {
		validMethods = legacyValidMethods
	}
	opts := []gojwt.ParserOption{
		gojwt.WithValidMethods(validMethods),
		gojwt.WithAudience(v.audience),
		gojwt.WithExpirationRequired(),
	}
	if singleIssuer != "" {
		opts = append(opts, gojwt.WithIssuer(singleIssuer))
	}
	vc := &verifiedClaims{}
	tok, err := gojwt.ParseWithClaims(raw, vc, ks.keyfunc, opts...)
	if err != nil || tok == nil || !tok.Valid {
		return nil, ErrAnonymous
	}
	if singleIssuer == "" {
		if _, ok := allowedIssuers[vc.Issuer]; !ok {
			return nil, ErrAnonymous
		}
	}
	return vc, nil
}

func (v *Verifier) verifyToken(ctx context.Context, raw string) (*verifiedClaims, error) {
	if alg := jwtHeaderAlg(raw); !v.allowLegacyClassical.Load() && alg != authz.AlgMLDSA65 && alg != algRetired {
		return nil, ErrAnonymous
	}

	snap := v.issSnap.Load()
	if snap == nil {
		return nil, ErrAnonymous
	}

	// Fast path: only primary issuers configured (common production case).
	// Verifies ONCE against the cached parsed *parsedKeySet and checks exact
	// iss membership in snap.primary (never double-verifies hanzo.ai tokens).
	if !snap.hasExtra {
		ks, err := v.parsedPrimaryKeySet(ctx)
		if err != nil {
			return nil, fmt.Errorf("%w: keys unavailable", ErrAnonymous)
		}
		return v.parseWithKeySet(raw, ks, snap.primary, "")
	}

	// Multi-issuer path: dispatch directly by peeked `iss` claim so tokens for
	// extra OIDC issuers never waste a primary verify attempt and vice versa.
	peekedIss := peekJWTIssuer(raw)
	anyKeys := false

	if _, isPrimary := snap.primary[peekedIss]; isPrimary {
		ks, err := v.parsedPrimaryKeySet(ctx)
		if err == nil {
			anyKeys = true
			if vc, verr := v.parseWithKeySet(raw, ks, snap.primary, peekedIss); verr == nil {
				return vc, nil
			}
		}
	}

	if sources := snap.extras[peekedIss]; len(sources) > 0 {
		for _, src := range sources {
			ek, err := src.parsedKeySet(ctx)
			if err != nil {
				continue
			}
			anyKeys = true
			if vc, verr := v.parseWithKeySet(raw, ek, nil, peekedIss); verr == nil {
				return vc, nil
			}
		}
	}

	if !anyKeys {
		// Ensure key-unavailability error semantics match when no key source could be fetched.
		if _, err := v.parsedPrimaryKeySet(ctx); err == nil {
			anyKeys = true
		}
	}
	if !anyKeys {
		return nil, fmt.Errorf("%w: keys unavailable", ErrAnonymous)
	}
	return nil, ErrAnonymous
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
