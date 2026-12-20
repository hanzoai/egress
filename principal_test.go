package egress

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"
	"github.com/hanzoai/jwt"
	"hanzo.ai/authz"
)

const (
	issuer   = "https://hanzo.id"
	audience = "hanzo-egress"
)

// issuerKey is an ML-DSA-65 signing key with a published key, the signature
// every token IAM issues carries.
func issuerKey(t *testing.T) testKey {
	t.Helper()
	k, err := newTestKey("test")
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// token mints an access token the way IAM does, so the verifier under test
// meets the real claim shape.
func token(t *testing.T, key testKey, edit func(*jwt.Claims)) string {
	t.Helper()
	now := time.Now()
	claims := &jwt.Claims{
		// No `id`. IAM does not mint one — it states the subject and nothing
		// else — and a fixture that carries one tests a token the issuer never
		// sends.
		User:      &jwt.User{Owner: "acme", Name: "alice", Email: "alice@acme.example"},
		Issuer:    issuer,
		Subject:   "u-7",
		Audience:  jwt.ClaimStrings{audience},
		ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
		IssuedAt:  jwt.NewNumericDate(now),
	}
	if edit != nil {
		edit(claims)
	}
	return signedToken(t, key, claims)
}

// verifier returns a Verifier reading a key set held in memory.
func verifier(t *testing.T, keys ...testKey) *Verifier {
	t.Helper()
	set, err := buildJWKS(keys...)
	if err != nil {
		t.Fatal(err)
	}
	v := NewVerifier(issuer, audience, "", time.Minute)
	v.fetch = func(context.Context) ([]byte, error) { return set, nil }
	return v
}

func TestTheTenantAndUserComeFromTheToken(t *testing.T) {
	key := issuerKey(t)
	p, err := verifier(t, key).Verify(context.Background(), "Bearer "+token(t, key, nil))
	if err != nil {
		t.Fatal(err)
	}
	if p.Org != "acme" {
		t.Errorf("org = %q, want acme", p.Org)
	}
	// The subject, not the username: a username can be given up and taken by
	// somebody else, and the custody path must not move with it.
	if p.Name != "u-7" {
		t.Errorf("name = %q, want the subject u-7", p.Name)
	}
	if p.Kind != Persons {
		t.Errorf("kind = %q, want %q", p.Kind, Persons)
	}
}

func TestAnUnidentifiableCallerIsRefused(t *testing.T) {
	key := issuerKey(t)
	other := issuerKey(t)
	v := verifier(t, key)

	headers := map[string]string{
		"no header":    "",
		"not a bearer": "Basic abc",
		"empty bearer": "Bearer ",
		"not a token":  "Bearer not.a.token",
	}
	tokens := map[string]func(*jwt.Claims){
		"another issuer":  func(c *jwt.Claims) { c.Issuer = "https://evil.example" },
		"another app":     func(c *jwt.Claims) { c.Audience = jwt.ClaimStrings{"hanzo-console"} },
		"no audience":     func(c *jwt.Claims) { c.Audience = nil },
		"no expiry":       func(c *jwt.Claims) { c.ExpiresAt = nil },
		"expired":         func(c *jwt.Claims) { c.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-time.Minute)) },
		"no owner":        func(c *jwt.Claims) { c.Owner = "" },
		"no subject":      func(c *jwt.Claims) { c.Subject, c.Id = "", "" },
		"path in owner":   func(c *jwt.Claims) { c.Owner = "acme/../admin" },
		"path in subject": func(c *jwt.Claims) { c.Subject, c.Id = "../../root", "" },
		// A person whose subject names the account rather than its id. IAM
		// resolves that form to a person, so it is not a program — and it must
		// not become a custody key either, because the next holder of the name
		// would inherit the credentials filed under it.
		"named subject": func(c *jwt.Claims) { c.Subject, c.Id = "acme/alice", "" },
		// A program with no client id has nothing to be addressed by.
		"program with no client": func(c *jwt.Claims) { c.Type, c.Azp = jwt.Program, "" },
		"path in client":         func(c *jwt.Claims) { c.Type, c.Azp = jwt.Program, "../../root" },
	}
	for name, edit := range tokens {
		headers[name] = "Bearer " + token(t, key, edit)
	}
	headers["another key"] = "Bearer " + token(t, other, nil)

	for name, header := range headers {
		t.Run(name, func(t *testing.T) {
			p, err := v.Verify(context.Background(), header)
			if err == nil {
				t.Fatalf("verified %+v", p)
			}
			if !errors.Is(err, ErrAnonymous) {
				t.Fatalf("err = %v, want ErrAnonymous", err)
			}
		})
	}
}

func TestKeysAlreadyHeldSurviveAnIssuerThatBlinks(t *testing.T) {
	key := issuerKey(t)
	set, err := buildJWKS(key)
	if err != nil {
		t.Fatal(err)
	}
	up := true
	v := NewVerifier(issuer, audience, "", time.Nanosecond)
	v.fetch = func(context.Context) ([]byte, error) {
		if !up {
			return nil, errors.New("dial: connection refused")
		}
		return set, nil
	}

	if _, err := v.Verify(context.Background(), "Bearer "+token(t, key, nil)); err != nil {
		t.Fatal(err)
	}
	up = false
	if _, err := v.Verify(context.Background(), "Bearer "+token(t, key, nil)); err != nil {
		t.Fatalf("a blinking key endpoint refused a good token: %v", err)
	}
}

func TestWithNoKeysAtAllEveryCallerIsAnonymous(t *testing.T) {
	key := issuerKey(t)
	v := NewVerifier(issuer, audience, "", time.Minute)
	v.fetch = func(context.Context) ([]byte, error) { return nil, errors.New("dial: connection refused") }

	if _, err := v.Verify(context.Background(), "Bearer "+token(t, key, nil)); !errors.Is(err, ErrAnonymous) {
		t.Fatalf("err = %v, want ErrAnonymous", err)
	}
}

func TestAPrincipalIsNeverRecoveredFromAnUngatedContext(t *testing.T) {
	if p, ok := principalOf(context.Background()); ok {
		t.Fatalf("a bare context yielded %+v", p)
	}
	if _, ok := principalOf(with(context.Background(), Principal{Org: "acme"})); ok {
		t.Fatal("a half-built principal was accepted")
	}
	if p, ok := principalOf(with(context.Background(), alice)); !ok || p != alice {
		t.Fatalf("principalOf = %+v,%v", p, ok)
	}
}

func TestVerifierMLDSA65(t *testing.T) {
	pqKey := issuerKey(t)
	v := verifier(t, pqKey)

	p, err := v.Verify(context.Background(), "Bearer "+token(t, pqKey, nil))
	if err != nil {
		t.Fatalf("Verify ML-DSA-65 token failed: %v", err)
	}
	if p.Org != "acme" || p.Name != "u-7" || p.Kind != Persons {
		t.Fatalf("Verify ML-DSA-65 principal = %+v, want acme/users/u-7", p)
	}

	// A token signed by a different ML-DSA-65 key under the same kid is refused.
	if _, err := v.Verify(context.Background(), "Bearer "+token(t, issuerKey(t), nil)); !errors.Is(err, ErrAnonymous) {
		t.Fatalf("forged ML-DSA-65 err = %v, want ErrAnonymous", err)
	}
}

// forged builds a token whose header, payload and signature the caller chose.
func forged(t *testing.T, header map[string]any, claims map[string]any, sig []byte) string {
	t.Helper()
	h, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	c, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return b64.EncodeToString(h) + "." + b64.EncodeToString(c) + "." + b64.EncodeToString(sig)
}

func goodClaims() map[string]any {
	now := time.Now()
	return map[string]any{
		"iss": issuer, "sub": "u-7", "owner": "acme", "name": "alice",
		"aud": []string{audience}, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
	}
}

func TestVerifierRefusesWhatIsNotAStandardMLDSA65Token(t *testing.T) {
	key := issuerKey(t)
	v := verifier(t, key)
	good := token(t, key, nil)
	parts := strings.Split(good, ".")
	sig, err := b64.DecodeString(parts[2])
	if err != nil || len(sig) != mldsa.MLDSA65SignatureSize {
		t.Fatalf("signature is %d bytes (err %v), want %d", len(sig), err, mldsa.MLDSA65SignatureSize)
	}
	ctxSig, err := key.sk.Sign(nil, []byte(parts[0]+"."+parts[1]), &mldsa.Options{Context: "x"})
	if err != nil {
		t.Fatal(err)
	}
	tampered := goodClaims()
	tampered["owner"] = "evil"
	tamperedBody, _ := json.Marshal(tampered)

	cases := map[string]string{
		"tampered payload":                         parts[0] + "." + b64.EncodeToString(tamperedBody) + "." + parts[2],
		"short signature":                          parts[0] + "." + parts[1] + "." + b64.EncodeToString(sig[:len(sig)-1]),
		"long signature":                           parts[0] + "." + parts[1] + "." + b64.EncodeToString(append(append([]byte{}, sig...), 0)),
		"context-bound signature":                  parts[0] + "." + parts[1] + "." + b64.EncodeToString(ctxSig),
		"retired name, signature of another input": forged(t, map[string]any{"alg": "MLDSA65", "kid": "test", "typ": "JWT"}, goodClaims(), sig),
		"alg none":                                 forged(t, map[string]any{"alg": "none", "kid": "test", "typ": "JWT"}, goodClaims(), nil),
		"HS256":                                    forged(t, map[string]any{"alg": "HS256", "kid": "test", "typ": "JWT"}, goodClaims(), sig[:32]),
		"no kid":                                   forged(t, map[string]any{"alg": "ML-DSA-65", "typ": "JWT"}, goodClaims(), sig),
		"unknown kid":                              forged(t, map[string]any{"alg": "ML-DSA-65", "kid": "nobody", "typ": "JWT"}, goodClaims(), sig),
		"ML-DSA-44 alg":                            forged(t, map[string]any{"alg": "ML-DSA-44", "kid": "test", "typ": "JWT"}, goodClaims(), sig),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := v.Verify(context.Background(), "Bearer "+raw); !errors.Is(err, ErrAnonymous) {
				t.Fatalf("err = %v, want ErrAnonymous", err)
			}
		})
	}
}

func TestUnusableKeysInTheSetDoNotDenyTheRest(t *testing.T) {
	key := issuerKey(t)
	pub := b64.EncodeToString(key.sk.PublicKey().Bytes())
	set, err := json.Marshal(map[string]any{"keys": []any{
		map[string]any{"kty": "AKP", "alg": "ML-DSA-65", "kid": "short", "pub": b64.EncodeToString([]byte("raw"))},
		map[string]any{"kty": "AKP", "alg": "ML-DSA-44", "kid": "wrong-alg", "pub": pub},
		map[string]any{"kty": "AKP", "kid": "no-alg", "pub": pub},
		map[string]any{"kty": "MLDSA", "alg": "MLDSA65", "kid": "retired", "x": pub},
		map[string]any{"kty": "AKP", "alg": "ML-DSA-65", "pub": pub},
		authz.PublicJWK(key.Name, key.sk.PublicKey()),
	}})
	if err != nil {
		t.Fatal(err)
	}
	v := NewVerifier(issuer, audience, "", time.Minute)
	v.fetch = func(context.Context) ([]byte, error) { return set, nil }
	if _, err := v.Verify(context.Background(), "Bearer "+token(t, key, nil)); err != nil {
		t.Fatalf("one unusable entry denied the set: %v", err)
	}
	for _, kid := range []string{"short", "wrong-alg", "no-alg"} {
		k := key
		k.Name = kid
		if _, err := v.Verify(context.Background(), "Bearer "+token(t, k, nil)); !errors.Is(err, ErrAnonymous) {
			t.Fatalf("kid %q resolved to a key: err=%v", kid, err)
		}
	}
}

// classicalSet publishes an EC and an RSA verification key and returns tokens signed by them.
func classicalSet(t *testing.T) (set []byte, es, rs string) {
	t.Helper()
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	set, err = json.Marshal(map[string]any{"keys": []any{
		map[string]any{"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": "es",
			"x": b64.EncodeToString(ec.X.FillBytes(make([]byte, 32))), "y": b64.EncodeToString(ec.Y.FillBytes(make([]byte, 32)))},
		map[string]any{"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "rs",
			"n": b64.EncodeToString(rk.N.Bytes()), "e": "AQAB"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	sign := func(m gojwt.SigningMethod, kid string, key any) string {
		now := time.Now()
		c := gojwt.MapClaims{"iss": issuer, "sub": "u-7", "owner": "acme", "name": "alice",
			"aud": []string{audience}, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()}
		tok := gojwt.NewWithClaims(m, c)
		tok.Header["kid"] = kid
		raw, err := tok.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	return set, sign(gojwt.SigningMethodES256, "es", ec), sign(gojwt.SigningMethodRS256, "rs", rk)
}

func TestVerifierRejectsClassicalJWTByDefaultAndAllowsExplicitOptIn(t *testing.T) {
	pqKey := issuerKey(t)
	classical, es, rs := classicalSet(t)
	pqSet, err := buildJWKS(pqKey)
	if err != nil {
		t.Fatal(err)
	}
	var both struct {
		Keys []json.RawMessage `json:"keys"`
	}
	var a, b struct {
		Keys []json.RawMessage `json:"keys"`
	}
	_ = json.Unmarshal(pqSet, &a)
	_ = json.Unmarshal(classical, &b)
	both.Keys = append(a.Keys, b.Keys...)
	set, err := json.Marshal(both)
	if err != nil {
		t.Fatal(err)
	}
	v := NewVerifier(issuer, audience, "", time.Minute)
	v.fetch = func(context.Context) ([]byte, error) { return set, nil }

	// 1. Default strict Pure-PQ accepts ML-DSA-65 and rejects valid ES256 & RS256 fail-closed.
	if _, err := v.Verify(context.Background(), "Bearer "+token(t, pqKey, nil)); err != nil {
		t.Fatalf("default verifier rejected ML-DSA-65: %v", err)
	}
	if _, err := v.Verify(context.Background(), "Bearer "+es); !errors.Is(err, ErrAnonymous) {
		t.Fatalf("default verifier accepted ES256: err=%v, want ErrAnonymous", err)
	}
	if _, err := v.Verify(context.Background(), "Bearer "+rs); !errors.Is(err, ErrAnonymous) {
		t.Fatalf("default verifier accepted RS256: err=%v, want ErrAnonymous", err)
	}

	// 2. Explicit opt-in permits ES256 & RS256 alongside ML-DSA-65.
	v.SetAllowLegacyClassicalCrypto(true)
	if _, err := v.Verify(context.Background(), "Bearer "+es); err != nil {
		t.Fatalf("opt-in verifier rejected ES256: %v", err)
	}
	if _, err := v.Verify(context.Background(), "Bearer "+rs); err != nil {
		t.Fatalf("opt-in verifier rejected RS256: %v", err)
	}
	if _, err := v.Verify(context.Background(), "Bearer "+token(t, pqKey, nil)); err != nil {
		t.Fatalf("opt-in verifier rejected ML-DSA-65: %v", err)
	}

	// 3. Server config / PolicySet allow_legacy_classical_crypto emits an explicit warning.
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	cfg := Config{
		Listen: ":0", Issuer: issuer, JWKS: "https://hanzo.id/v1/iam/.well-known/jwks",
		Audience: audience, KMS: "zap://kms:9999", KMSOrg: "hanzo", KMSPath: "hanzo/egress",
		Recipient: aRecipient(), RPM: 100, Deadline: time.Second,
		Policy: &PolicySet{AllowLegacyClassicalCrypto: true},
	}
	srv, err := New(cfg, newStore(nil), logger)
	if err != nil {
		t.Fatalf("New with allow_legacy_classical_crypto: %v", err)
	}
	defer func() { _ = srv.Close() }()
	if !srv.verify.allowLegacyClassical.Load() {
		t.Fatal("expected allowLegacyClassical=true from PolicySet")
	}
	if !strings.Contains(logBuf.String(), "allow_legacy_classical_crypto") {
		t.Fatalf("expected explicit warning log when allow_legacy_classical_crypto=true, got: %s", logBuf.String())
	}
}

// retiredToken signs claims the way the first spelling did: alg MLDSA65, the same ML-DSA-65 signature.
func retiredToken(t *testing.T, k testKey, claims map[string]any) string {
	t.Helper()
	h, err := json.Marshal(map[string]any{"alg": "MLDSA65", "kid": k.Name, "typ": "JWT"})
	if err != nil {
		t.Fatal(err)
	}
	c, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	input := b64.EncodeToString(h) + "." + b64.EncodeToString(c)
	sig, err := authz.SigningMethodMLDSA65.Sign(input, k.sk)
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + b64.EncodeToString(sig)
}

// retiredJWKS publishes keys in the first spelling: kty MLDSA, alg MLDSA65, the raw public key in x.
func retiredJWKS(t *testing.T, keys ...testKey) []byte {
	t.Helper()
	set := make([]any, 0, len(keys))
	for _, k := range keys {
		set = append(set, map[string]any{"kty": "MLDSA", "alg": "MLDSA65", "kid": k.Name, "x": b64.EncodeToString(k.sk.PublicKey().Bytes())})
	}
	out, err := json.Marshal(map[string]any{"keys": set})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestVerifierReadsTheRetiredSpellingOfAMachineToken(t *testing.T) {
	key := issuerKey(t)
	for name, set := range map[string][]byte{"retired key": retiredJWKS(t, key), "registered key": mustJWKS(t, key)} {
		t.Run(name, func(t *testing.T) {
			v := NewVerifier(issuer, audience, "", time.Minute)
			v.fetch = func(context.Context) ([]byte, error) { return set, nil }
			p, err := v.Verify(context.Background(), "Bearer "+retiredToken(t, key, goodClaims()))
			if err != nil {
				t.Fatalf("retired-spelling token refused: %v", err)
			}
			if p.Org != "acme" || p.Name != "u-7" {
				t.Fatalf("principal = %+v, want acme/u-7", p)
			}
		})
	}

	v := NewVerifier(issuer, audience, "", time.Minute)
	v.fetch = func(context.Context) ([]byte, error) { return retiredJWKS(t, key), nil }
	other := issuerKey(t)
	expired := goodClaims()
	expired["exp"] = time.Now().Add(-time.Hour).Unix()
	otherAud := goodClaims()
	otherAud["aud"] = []string{"someone-else"}
	otherIss := goodClaims()
	otherIss["iss"] = "https://evil.example"
	tampered := strings.Split(retiredToken(t, key, goodClaims()), ".")
	evil := goodClaims()
	evil["owner"] = "evil"
	evilBody, _ := json.Marshal(evil)
	tampered[1] = b64.EncodeToString(evilBody)
	cases := map[string]string{
		"another key under the kid": retiredToken(t, other, goodClaims()),
		"expired":                   retiredToken(t, key, expired),
		"another audience":          retiredToken(t, key, otherAud),
		"another issuer":            retiredToken(t, key, otherIss),
		"tampered payload":          strings.Join(tampered, "."),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := v.Verify(context.Background(), "Bearer "+raw); !errors.Is(err, ErrAnonymous) {
				t.Fatalf("err = %v, want ErrAnonymous", err)
			}
		})
	}
}

func mustJWKS(t *testing.T, keys ...testKey) []byte {
	t.Helper()
	set, err := buildJWKS(keys...)
	if err != nil {
		t.Fatal(err)
	}
	return set
}
