package egress

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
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
		"tampered payload":        parts[0] + "." + b64.EncodeToString(tamperedBody) + "." + parts[2],
		"short signature":         parts[0] + "." + parts[1] + "." + b64.EncodeToString(sig[:len(sig)-1]),
		"long signature":          parts[0] + "." + parts[1] + "." + b64.EncodeToString(append(append([]byte{}, sig...), 0)),
		"context-bound signature": parts[0] + "." + parts[1] + "." + b64.EncodeToString(ctxSig),
		"retired MLDSA65 name":    forged(t, map[string]any{"alg": "MLDSA65", "kid": "test", "typ": "JWT"}, goodClaims(), sig),
		"alg none":                forged(t, map[string]any{"alg": "none", "kid": "test", "typ": "JWT"}, goodClaims(), nil),
		"HS256":                   forged(t, map[string]any{"alg": "HS256", "kid": "test", "typ": "JWT"}, goodClaims(), sig[:32]),
		"no kid":                  forged(t, map[string]any{"alg": "ML-DSA-65", "typ": "JWT"}, goodClaims(), sig),
		"unknown kid":             forged(t, map[string]any{"alg": "ML-DSA-65", "kid": "nobody", "typ": "JWT"}, goodClaims(), sig),
		"ML-DSA-44 alg":           forged(t, map[string]any{"alg": "ML-DSA-44", "kid": "test", "typ": "JWT"}, goodClaims(), sig),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := v.Verify(context.Background(), "Bearer "+raw); !errors.Is(err, ErrAnonymous) {
				t.Fatalf("err = %v, want ErrAnonymous", err)
			}
		})
	}
}

// The first spelling of a machine token — alg MLDSA65, the key published as kty MLDSA —
// is not read: a token that is correctly signed in it is refused, whichever spelling
// the issuer's key is published in.
func TestVerifierRefusesTheFirstSpellingOfAMachineToken(t *testing.T) {
	key := issuerKey(t)
	h, err := json.Marshal(map[string]any{"alg": "MLDSA65", "kid": key.Name, "typ": "JWT"})
	if err != nil {
		t.Fatal(err)
	}
	c, err := json.Marshal(goodClaims())
	if err != nil {
		t.Fatal(err)
	}
	input := b64.EncodeToString(h) + "." + b64.EncodeToString(c)
	sig, err := authz.SigningMethodMLDSA65.Sign(input, key.sk)
	if err != nil {
		t.Fatal(err)
	}
	raw := input + "." + b64.EncodeToString(sig)

	first, err := json.Marshal(map[string]any{"keys": []any{
		map[string]any{"kty": "MLDSA", "alg": "MLDSA65", "kid": key.Name, "x": b64.EncodeToString(key.sk.PublicKey().Bytes())},
	}})
	if err != nil {
		t.Fatal(err)
	}
	registered, err := buildJWKS(key)
	if err != nil {
		t.Fatal(err)
	}
	for name, set := range map[string][]byte{"key published as kty MLDSA": first, "key published as kty AKP": registered} {
		t.Run(name, func(t *testing.T) {
			v := NewVerifier(issuer, audience, "", time.Minute)
			v.fetch = func(context.Context) ([]byte, error) { return set, nil }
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
	for _, kid := range []string{"short", "wrong-alg", "no-alg", "retired"} {
		k := key
		k.Name = kid
		if _, err := v.Verify(context.Background(), "Bearer "+token(t, k, nil)); !errors.Is(err, ErrAnonymous) {
			t.Fatalf("kid %q resolved to a key: err=%v", kid, err)
		}
	}
}

// classicalSet publishes an EC, an RSA and an OKP verification key and returns a token signed by each.
func classicalSet(t *testing.T) (set []byte, tokens map[string]string) {
	t.Helper()
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	set, err = json.Marshal(map[string]any{"keys": []any{
		map[string]any{"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": "es",
			"x": b64.EncodeToString(ec.X.FillBytes(make([]byte, 32))), "y": b64.EncodeToString(ec.Y.FillBytes(make([]byte, 32)))},
		map[string]any{"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "rs",
			"n": b64.EncodeToString(rk.N.Bytes()), "e": "AQAB"},
		map[string]any{"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig", "kid": "ed", "x": b64.EncodeToString(edPub)},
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
	return set, map[string]string{
		"ES256": sign(gojwt.SigningMethodES256, "es", ec),
		"RS256": sign(gojwt.SigningMethodRS256, "rs", rk),
		"EdDSA": sign(gojwt.SigningMethodEdDSA, "ed", edPriv),
	}
}

func TestClassicalTokensAndKeysAreRefused(t *testing.T) {
	pqKey := issuerKey(t)
	classical, tokens := classicalSet(t)
	pqSet, err := buildJWKS(pqKey)
	if err != nil {
		t.Fatal(err)
	}
	var a, b struct {
		Keys []json.RawMessage `json:"keys"`
	}
	_ = json.Unmarshal(pqSet, &a)
	_ = json.Unmarshal(classical, &b)
	mixed, err := json.Marshal(map[string]any{"keys": append(a.Keys, b.Keys...)})
	if err != nil {
		t.Fatal(err)
	}
	only, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}

	for name, set := range map[string][]byte{"ML-DSA-65 key beside RSA, EC and OKP keys": mixed, "RSA, EC and OKP keys only": only} {
		t.Run(name, func(t *testing.T) {
			v := NewVerifier(issuer, audience, "", time.Minute)
			v.fetch = func(context.Context) ([]byte, error) { return set, nil }
			for alg, raw := range tokens {
				if _, err := v.Verify(context.Background(), "Bearer "+raw); !errors.Is(err, ErrAnonymous) {
					t.Fatalf("%s token verified against a published classical key: err=%v", alg, err)
				}
			}
			_, err := v.Verify(context.Background(), "Bearer "+token(t, pqKey, nil))
			if set := name == "ML-DSA-65 key beside RSA, EC and OKP keys"; set && err != nil {
				t.Fatalf("classical keys in the set denied the ML-DSA-65 key: %v", err)
			}
		})
	}
}
