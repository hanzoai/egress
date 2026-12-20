package egress

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	gojwt "github.com/golang-jwt/jwt/v5"
	"github.com/hanzoai/jwt"
	"hanzo.ai/authz"
)

// Principal is the identity a call spends under: the tenant that owns the
// credential and the person or program inside it.
//
// It is only ever built from a token this process verified. Nothing a caller
// writes in a request body reaches these fields, because they become the
// custody path — a caller that could name its own path could name another
// tenant's.
type Principal struct {
	// Org is the tenant, the `owner` claim.
	Org string
	// Kind is which of the custody namespaces this principal lives in:
	// [Persons], [Programs], or [Workloads].
	Kind string
	// Name is the principal within that namespace: an opaque subject for a
	// person, a client id for a program, or a workload identifier.
	Name string
	// Until is when the authorization that produced this principal stops being
	// good — the token's own expiry, which the verifier requires.
	Until time.Time

	// Precomputed identity keys populated by VerifyIdentity (and cached in the
	// verified-token LRU) to avoid repeated SHA-256 and string concatenation on
	// every request. Left empty by identify() so struct literal equality holds.
	redactedID string
	whoKey     string
}

// who names one principal for a ceiling: the three fields that distinguish it,
// and nothing a caller writes.
func (p Principal) who() string {
	if p.whoKey != "" {
		return p.whoKey
	}
	return p.Org + "/" + p.Kind + "/" + p.Name
}

// redacted names one principal for an audit record: the custody namespace and a
// deterministic SHA-256 digest prefix of the principal identifier, so every
// permitted or denied call is attributable without logging raw subjects or tokens.
func (p Principal) redacted() string {
	if p.redactedID != "" {
		return p.redactedID
	}
	if p.Kind == "" || p.Name == "" {
		return "anonymous"
	}
	sum := sha256.Sum256(unsafeStringBytes(p.Name))
	return p.Kind + "/" + hex.EncodeToString(sum[:6])
}

func (p *Principal) precomputeKeys() {
	if p.Org != "" && p.Kind != "" && p.Name != "" {
		p.whoKey = p.Org + "/" + p.Kind + "/" + p.Name
	}
	if p.Kind != "" && p.Name != "" {
		sum := sha256.Sum256(unsafeStringBytes(p.Name))
		p.redactedID = p.Kind + "/" + hex.EncodeToString(sum[:6])
	}
}

// The two custody namespaces. They are constants rather than anything derived
// because a namespace a token could name is not a boundary.
const (
	// Persons holds credentials belonging to people.
	Persons = "users"
	// Programs holds credentials belonging to applications.
	Programs = "apps"
)

// ErrAnonymous is what an unidentifiable caller gets. It carries no detail
// about why: the difference between "no token", "wrong audience" and "expired"
// is an oracle for somebody assembling a token, and none of it helps a caller
// that legitimately holds one.
var ErrAnonymous = errors.New("egress: caller is not identified")

// parsedKeySet holds pre-parsed public verification keys from a JWKS document
// (FIPS 204 ML-DSA-65 AKP keys and, while legacy classical acceptance exists,
// RSA and EC keys), swapped atomically on JWKS refresh so hot-path verification
// never re-parses JSON or public keys.
type parsedKeySet struct {
	byKid     map[string]any
	raw       []byte
	fetchedAt time.Time
}

// keyfunc resolves the key a token's kid names. A token that names no kid is
// refused rather than tried against every key in the set.
func (s *parsedKeySet) keyfunc(t *gojwt.Token) (any, error) {
	kid, _ := t.Header["kid"].(string)
	if kid == "" {
		return nil, errors.New("jwt: token names no key id")
	}
	if key, ok := s.byKid[kid]; ok {
		return key, nil
	}
	return nil, fmt.Errorf("jwt: no key in JWKS matches kid %q", kid)
}

// parseJWKS indexes the usable verification keys of a JWKS document by kid. An
// entry that is not a well-formed key, or names no kid, is skipped without
// denying the rest of the set; a set with no usable key is an error.
func parseJWKS(jwksJSON []byte, fetchedAt time.Time) (*parsedKeySet, error) {
	var raw struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(jwksJSON, &raw); err != nil {
		return nil, fmt.Errorf("jwt: parse JWKS: %w", err)
	}

	set := &parsedKeySet{
		byKid:     make(map[string]any, len(raw.Keys)),
		raw:       bytes.Clone(jwksJSON),
		fetchedAt: fetchedAt,
	}
	for _, rk := range raw.Keys {
		var head struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
		}
		if err := json.Unmarshal(rk, &head); err != nil || head.Kid == "" {
			continue
		}

		var pub any
		if head.Kty == authz.KtyAKP {
			jwk, err := authz.ParseJWK(rk)
			if err != nil {
				continue
			}
			pk, err := jwk.PublicKey()
			if err != nil {
				continue
			}
			pub = pk
		} else if head.Kty == authz.KtyRetired {
			// The first spelling IAM published machine-app keys in; read until stage 2 deletes it.
			var rj struct {
				Alg string `json:"alg"`
				X   string `json:"x"`
			}
			if err := json.Unmarshal(rk, &rj); err != nil {
				continue
			}
			pk, err := authz.RetiredPublicKey(rj.Alg, rj.X)
			if err != nil {
				continue
			}
			pub = pk
		} else {
			var jwk jose.JSONWebKey
			if err := json.Unmarshal(rk, &jwk); err != nil {
				continue
			}
			switch jwk.Key.(type) {
			case *rsa.PublicKey, *ecdsa.PublicKey:
				pub = jwk.Key
			default:
				continue
			}
		}
		set.byKid[head.Kid] = pub
	}
	if len(set.byKid) == 0 {
		return nil, errors.New("jwt: JWKS publishes no usable signing key")
	}
	return set, nil
}

// issuerSnapshot is an immutable routing table mapping trusted issuer strings
// to either the primary JWKS or an extra issuerSource.
type issuerSnapshot struct {
	primary  map[string]struct{}
	extras   map[string][]*issuerSource
	hasExtra bool
}

// Verifier turns a bearer token into the principal that will be spending. It
// verifies against the issuer's published keys — egress checks IAM's signature,
// it never mints or holds an identity of its own.
type Verifier struct {
	issuers  []string
	audience string
	ttl      time.Duration

	// fetch reads the JWKS document. A field so a test can supply one without
	// a network.
	fetch                func(context.Context) ([]byte, error)
	httpClient           atomic.Pointer[http.Client]
	allowLegacyClassical atomic.Bool

	primary    keyCache
	issSnap    atomic.Pointer[issuerSnapshot]
	tokenCache *verifiedTokenCache

	mu    sync.Mutex
	extra []*issuerSource
}

// NewVerifier returns a Verifier that reads the issuer's key set from jwksURL
// and holds it for ttl.
func NewVerifier(issuer, audience, jwksURL string, ttl time.Duration) *Verifier {
	issuers := trustedIssuers(issuer)
	v := &Verifier{
		issuers:    issuers,
		audience:   audience,
		ttl:        ttl,
		tokenCache: newVerifiedTokenCache(),
	}
	v.rebuildIssuerSnapshotLocked()
	v.fetch = func(ctx context.Context) ([]byte, error) { return getWith(ctx, v.client(), jwksURL) }
	return v
}

func (v *Verifier) rebuildIssuerSnapshotLocked() {
	snap := &issuerSnapshot{
		primary:  make(map[string]struct{}, len(v.issuers)),
		hasExtra: len(v.extra) > 0,
	}
	for _, iss := range v.issuers {
		snap.primary[iss] = struct{}{}
	}
	if len(v.extra) > 0 {
		snap.extras = make(map[string][]*issuerSource, len(v.extra))
		for _, src := range v.extra {
			for _, iss := range src.issuers {
				snap.extras[iss] = append(snap.extras[iss], src)
			}
		}
	}
	v.issSnap.Store(snap)
}

// Close clears the verified-token cache so no cached principal entries remain
// after shutdown.
func (v *Verifier) Close() {
	if v == nil {
		return
	}
	v.tokenCache.InvalidateAll()
}

// SetHTTPClient sets the HTTP client used to fetch JWKS documents (including
// zap+pq:// endpoints backed by Pure-PQ mTLS 1.3 ZAP).
func (v *Verifier) SetHTTPClient(c *http.Client) {
	v.httpClient.Store(c)
}

// SetAllowLegacyClassicalCrypto controls whether classical JWT signing
// algorithms (RS256/RS512/ES256/ES384/ES512) are accepted alongside FIPS 204
// ML-DSA-65. Defaults to false (strict Pure-PQ ML-DSA-65 only).
func (v *Verifier) SetAllowLegacyClassicalCrypto(allow bool) {
	if v.allowLegacyClassical.Swap(allow) != allow {
		v.tokenCache.InvalidateAll()
	}
}

func (v *Verifier) client() *http.Client {
	if c := v.httpClient.Load(); c != nil {
		return c
	}
	return http.DefaultClient
}

// Verify returns the principal behind an Authorization header value, or
// ErrAnonymous. A token must name this issuer, carry this audience and carry an
// expiry — an audience-blind verifier accepts a token minted for a different
// app, and a token with no expiry never stops being spendable.
func (v *Verifier) Verify(ctx context.Context, authorization string) (Principal, error) {
	p, _, err := v.VerifyIdentity(ctx, authorization)
	return p, err
}

// platformIssuers are the two spellings of the platform's issuer while it moves from
// hanzo.id to hanzo.ai.
var platformIssuers = []string{"https://hanzo.id", "https://hanzo.ai"}

// trustedIssuers is every issuer a token may name: the configured one and, when that is the
// platform's, its other spelling, each matched exactly. An organization's own issuer
// (https://hanzo.ai/<org>) is never the platform's.
func trustedIssuers(configured string) []string {
	if slices.Contains(platformIssuers, configured) {
		return slices.Clone(platformIssuers)
	}
	return []string{configured}
}

// identify reads the verified claims into the identity a call spends under.
func identify(c *jwt.Claims) (Principal, error) {
	p := Principal{Kind: Persons}
	if c.ExpiresAt != nil {
		p.Until = c.ExpiresAt.Time
	}
	if c.User != nil {
		p.Org = c.Owner
		p.Name = c.Subject
		if p.Name == "" {
			p.Name = c.Id
		}
	}
	if c.Type == jwt.Program {
		p.Kind, p.Name = Programs, c.Azp
	}
	if !segment(p.Org) || !segment(p.Name) {
		return Principal{}, ErrAnonymous
	}
	return p, nil
}

// parsedPrimaryKeySet returns the parsed primary JWKS for a token naming kid. See
// keyCache.get for when it is fetched.
func (v *Verifier) parsedPrimaryKeySet(ctx context.Context, kid string) (*parsedKeySet, error) {
	return v.primary.get(ctx, kid, v.ttl, v.fetch, v.tokenCache.InvalidateAll)
}

// refetchFloor is the least time between two fetches of one JWKS, whether the
// first succeeded or not: an issuer that is down is asked once per floor, not once
// per request, and a token naming a kid the held set lacks can make the cache ask
// at most that often. A variable so a test can shorten it.
var refetchFloor = 10 * time.Second

// minStale is the shortest bound on how long a held set is served once its issuer
// stops answering. The bound is four TTLs, never under an hour (a token lives an
// hour): past it the cache holds nothing, so a key the issuer removed does not
// verify for as long as the issuer stays down.
const (
	staleFactor = 4
	minStale    = time.Hour
)

// keyCache is one issuer's JWKS: the parsed set, swapped atomically on refresh so
// the hot path is a lock-free load, and the policy that decides when to fetch.
type keyCache struct {
	ks atomic.Pointer[parsedKeySet]

	mu    sync.Mutex // one fetch at a time; held for the length of the request
	tried time.Time  // when the last fetch ended, whether or not it succeeded
}

func (s *parsedKeySet) has(kid string) bool {
	_, ok := s.byKid[kid]
	return ok
}

// get returns the key set to verify a token naming kid against. The set is
// fetched when none is held, when it is older than ttl, or when it lacks kid (a
// key published after the last fetch), each at most once per refetchFloor; a
// caller that finds a fetch running waits for it. A fetch that fails keeps the set
// already held, but a set older than max(4 x ttl, 1 h) is not served. An empty kid
// asks only for a set that is current.
func (c *keyCache) get(ctx context.Context, kid string, ttl time.Duration, fetch func(context.Context) ([]byte, error), onRotate func()) (*parsedKeySet, error) {
	if ks := c.ks.Load(); ks != nil && time.Since(ks.fetchedAt) < ttl && (kid == "" || ks.has(kid)) {
		return ks, nil
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	prev := c.ks.Load()
	due := prev == nil || time.Since(prev.fetchedAt) >= ttl || (kid != "" && !prev.has(kid))
	var err error
	if due && time.Since(c.tried) >= refetchFloor {
		// The fetch is the cache's, not this caller's: a caller that gives up must
		// not leave the callers waiting behind it with an error nobody earned, and
		// the floor runs from when the fetch ends.
		var keys []byte
		keys, err = fetch(context.WithoutCancel(ctx))
		c.tried = time.Now()
		if err == nil && len(keys) == 0 {
			err = errors.New("empty key set")
		}
		if err == nil {
			err = c.store(prev, keys, onRotate)
		}
	}
	ks := c.ks.Load()
	if ks == nil {
		if err == nil {
			err = errors.New("no key set held")
		}
		return nil, err
	}
	if time.Since(ks.fetchedAt) >= max(staleFactor*ttl, minStale) {
		return nil, errors.New("held key set is older than the bound")
	}
	return ks, nil
}

// store installs the fetched document. An unchanged document only renews the
// time; a changed one replaces the set and, when a set was held, calls onRotate.
// A document with no usable key leaves the set already held.
func (c *keyCache) store(prev *parsedKeySet, keys []byte, onRotate func()) error {
	now := time.Now()
	if prev != nil && bytes.Equal(prev.raw, keys) {
		c.ks.Store(&parsedKeySet{byKid: prev.byKid, raw: prev.raw, fetchedAt: now})
		return nil
	}
	parsed, err := parseJWKS(keys, now)
	if err != nil {
		return err
	}
	c.ks.Store(parsed)
	if prev != nil && onRotate != nil {
		onRotate()
	}
	return nil
}

// bearer extracts the token from an Authorization header value.
func bearer(authorization string) string {
	const prefix = "bearer "
	if len(authorization) <= len(prefix) || !strings.EqualFold(authorization[:len(prefix)], prefix) {
		return ""
	}
	return strings.TrimSpace(authorization[len(prefix):])
}

// get reads a document over HTTP(S), bounded in both time and size.
func get(ctx context.Context, url string) ([]byte, error) {
	return getWith(ctx, http.DefaultClient, url)
}

// getWith reads a document using client (supporting http(s):// and zap+pq://),
// bounded in both time and size.
func getWith(ctx context.Context, client *http.Client, url string) ([]byte, error) {
	if client == nil {
		client = http.DefaultClient
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("get %s: %s", url, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}

// principalKey addresses the verified principal on a request context.
type principalKey struct{}

// with attaches the verified principal to ctx.
func with(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

// principalOf recovers the verified principal. It reports absence rather than a
// zero value, so a handler reached without the gate refuses instead of spending
// under an empty tenant.
func principalOf(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(Principal)
	return p, ok && p.Org != "" && p.Kind != "" && p.Name != ""
}

// runKey addresses the run or request correlation identifier on a request context.
type runKey struct{}

// withRun attaches a run correlation identifier to ctx for per-run audit logging.
func withRun(ctx context.Context, run string) context.Context {
	if run == "" {
		return ctx
	}
	return context.WithValue(ctx, runKey{}, clip(run))
}

// runOf recovers the run correlation identifier from ctx.
func runOf(ctx context.Context) string {
	run, _ := ctx.Value(runKey{}).(string)
	return run
}
