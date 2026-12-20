package egress

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hanzoai/jwt"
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
	//
	// It is read from that claim and from nowhere else. A program's subject
	// reads `admin/hanzo-egress`, and the half before the slash is the org the
	// APPLICATION ROW is filed under — the reserved `admin` org, for every
	// application in the estate — while the tenant it acts for is `hanzo`.
	// Splitting the subject to find a tenant therefore roots every program's
	// credentials in the one org that means platform sudo.
	Org string
	// Kind is which of the two custody namespaces this principal lives in:
	// [Persons] or [Programs].
	//
	// This is the whole defence against one principal reaching another's
	// credentials, so it is worth saying why it is a namespace and not an
	// encoding. A person and a program are named by different things — an
	// opaque id, a client id — drawn from registries that never agreed to stay
	// out of each other's way. Any scheme that flattens both into one path
	// segment has to make them not collide, and the value that collides is one
	// an attacker CHOOSES: register the account or the app whose name, once
	// flattened, lands on the path already holding somebody's key.
	//
	// So they are not flattened. Each class gets its own namespace, spelled by
	// one of two constants in this package. No claim reaches this field, so no
	// name a caller picks can move it into the other class's half.
	Kind string
	// Name is the principal within that namespace: an opaque subject for a
	// person, a client id for a program. Both are unique to the issuer.
	//
	// For a person it is the subject, NOT the username. A username can be given
	// up and taken by somebody else, and a custody path keyed on one would hand
	// that somebody the previous holder's credentials.
	Name string
	// Until is when the authorization that produced this principal stops being
	// good — the token's own expiry, which the verifier requires.
	//
	// A call is over in seconds and never reaches this. A brokered session is
	// not: it is held open, and without an end it outlives the token that
	// opened it, so revoking an identity would close nothing that was already
	// connected. It is not part of the identity, which is why nothing that
	// compares two principals should read it; it is how long this one was
	// vouched for.
	Until time.Time
}

// who names one principal for a ceiling: the three fields that distinguish it,
// and nothing a caller writes.
func (p Principal) who() string { return p.Org + "/" + p.Kind + "/" + p.Name }

// redacted names one principal for an audit record: the custody namespace and a
// deterministic SHA-256 digest prefix of the principal identifier, so every
// permitted or denied call is attributable without logging raw subjects or tokens.
func (p Principal) redacted() string {
	if p.Kind == "" || p.Name == "" {
		return "anonymous"
	}
	sum := sha256.Sum256([]byte(p.Name))
	return p.Kind + "/" + hex.EncodeToString(sum[:6])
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

	mu    sync.Mutex
	keys  []byte
	at    time.Time
	extra []*issuerSource
}

// NewVerifier returns a Verifier that reads the issuer's key set from jwksURL
// and holds it for ttl.
func NewVerifier(issuer, audience, jwksURL string, ttl time.Duration) *Verifier {
	v := &Verifier{
		issuers:  trustedIssuers(issuer),
		audience: audience,
		ttl:      ttl,
	}
	v.fetch = func(ctx context.Context) ([]byte, error) { return getWith(ctx, v.client(), jwksURL) }
	return v
}

// SetHTTPClient sets the HTTP client used to fetch JWKS documents (including
// zap+pq:// endpoints backed by Pure-PQ mTLS 1.3 ZAP).
func (v *Verifier) SetHTTPClient(c *http.Client) {
	v.httpClient.Store(c)
}

// SetAllowLegacyClassicalCrypto controls whether classical JWT signing
// algorithms (RS256/RS512/ES256/ES384/ES512) are accepted alongside FIPS 204
// MLDSA65. Defaults to false (strict Pure-PQ MLDSA65 only).
func (v *Verifier) SetAllowLegacyClassicalCrypto(allow bool) {
	v.allowLegacyClassical.Store(allow)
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
//
// The class comes from the issuer's own `type`, which it resolves from the grant
// it answered. Reading it rather than inferring it is the point: the inference
// within reach here is the subject's shape, and a program's subject and a
// person's take the SAME `owner/name` form whenever a token names an account
// instead of its id. That inference files those people as programs, under a
// namespace where an application's name is what addresses a credential.
func identify(c *jwt.Claims) (Principal, error) {
	p := Principal{Kind: Persons}
	if c.ExpiresAt != nil {
		p.Until = c.ExpiresAt.Time
	}
	if c.User != nil {
		p.Org = c.Owner
		// The subject, or the `id` spelling of it from an issuer that mints
		// that instead. Both name the same thing; neither is the username.
		p.Name = c.Subject
		if p.Name == "" {
			p.Name = c.Id
		}
	}
	if c.Type == jwt.Program {
		// A program is addressed by the client id it authenticated as, which is
		// how the issuer told it apart from every other client. Its subject
		// carries the same name behind a slash it cannot be asked to lose.
		p.Kind, p.Name = Programs, c.Azp
	}
	// The claims are signed, so this is not a check on the caller — it is a
	// check on what may become a path segment. A credential's location must not
	// depend on an issuer never emitting a slash. A person whose subject names
	// the account rather than its id fails here, which is the right answer
	// twice over: the slash would leave the tenant, and the username would move
	// the credential the next time somebody else took the name.
	if !segment(p.Org) || !segment(p.Name) {
		return Principal{}, ErrAnonymous
	}
	return p, nil
}

// keySet returns the issuer's keys, refreshed at most once per ttl. A refresh
// that fails keeps the keys already held: they are still the issuer's keys, and
// refusing every call because a key endpoint blinked would be an outage we
// inflicted on ourselves. Keys that were never fetched are a different case —
// there is nothing to verify against, so the caller is anonymous.
func (v *Verifier) keySet(ctx context.Context) ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.keys != nil && time.Since(v.at) < v.ttl {
		return v.keys, nil
	}
	keys, err := v.fetch(ctx)
	if err != nil || len(keys) == 0 {
		if v.keys != nil {
			return v.keys, nil
		}
		if err == nil {
			err = errors.New("empty key set")
		}
		return nil, err
	}
	v.keys, v.at = keys, time.Now()
	return v.keys, nil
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
