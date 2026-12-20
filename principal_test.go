package egress

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"log/slog"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/hanzoai/jwt"
)

const (
	issuer   = "https://hanzo.id"
	audience = "hanzo-egress"
)

// issuerKey is a Pure-PQ FIPS 204 ML-DSA-65 signing key with a published key,
// matching the strict Pure-PQ default.
func issuerKey(t *testing.T) jwt.Key {
	t.Helper()
	pubPEM, privPEM, err := jwt.GenerateMLDSA65Keys()
	if err != nil {
		t.Fatal(err)
	}
	return jwt.Key{
		Name:            "test",
		Certificate:     pubPEM,
		PrivateKey:      privPEM,
		CryptoAlgorithm: "MLDSA65",
	}
}

func classicalES256Key(t *testing.T) jwt.Key {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return jwt.Key{
		Name:            "test-es256",
		Certificate:     cert(t, priv, &priv.PublicKey),
		PrivateKey:      string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})),
		CryptoAlgorithm: "ES256",
	}
}

func classicalRS256Key(t *testing.T) jwt.Key {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der := x509.MarshalPKCS1PrivateKey(priv)
	return jwt.Key{
		Name:            "test-rs256",
		Certificate:     cert(t, priv, &priv.PublicKey),
		PrivateKey:      string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: der})),
		CryptoAlgorithm: "RS256",
	}
}

func cert(t *testing.T, signer crypto.Signer, pub any) string {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// token mints an access token the way IAM does, so the verifier under test
// meets the real claim shape.
func token(t *testing.T, key jwt.Key, edit func(*jwt.Claims)) string {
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
	raw, err := jwt.Sign(key, claims)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// verifier returns a Verifier reading a key set held in memory.
func verifier(t *testing.T, keys ...jwt.Key) *Verifier {
	t.Helper()
	set, err := jwt.BuildJWKS(keys...)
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
	set, err := jwt.BuildJWKS(key)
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
	pubPEM, privPEM, err := jwt.GenerateMLDSA65Keys()
	if err != nil {
		t.Fatalf("GenerateMLDSA65Keys: %v", err)
	}
	pqKey := jwt.Key{
		Name:            "pq-mldsa65",
		Certificate:     pubPEM,
		PrivateKey:      privPEM,
		CryptoAlgorithm: "MLDSA65",
	}

	raw := token(t, pqKey, nil)
	v := verifier(t, pqKey)
	p, err := v.Verify(context.Background(), "Bearer "+raw)
	if err != nil {
		t.Fatalf("Verify MLDSA65 token failed: %v", err)
	}
	if p.Org != "acme" || p.Name != "u-7" || p.Kind != Persons {
		t.Fatalf("Verify MLDSA65 principal = %+v, want acme/users/u-7", p)
	}

	// Token signed by a different ML-DSA-65 key MUST be rejected fail-closed.
	otherPub, otherPriv, err := jwt.GenerateMLDSA65Keys()
	if err != nil {
		t.Fatalf("GenerateMLDSA65Keys(other): %v", err)
	}
	otherKey := jwt.Key{
		Name:            "pq-mldsa65",
		Certificate:     otherPub,
		PrivateKey:      otherPriv,
		CryptoAlgorithm: "MLDSA65",
	}
	if _, err := v.Verify(context.Background(), "Bearer "+token(t, otherKey, nil)); !errors.Is(err, ErrAnonymous) {
		t.Fatalf("forged MLDSA65 err = %v, want ErrAnonymous", err)
	}
}

func TestVerifierRejectsClassicalJWTByDefaultAndAllowsExplicitOptIn(t *testing.T) {
	pqKey := issuerKey(t)
	esKey := classicalES256Key(t)
	rsKey := classicalRS256Key(t)

	v := verifier(t, pqKey, esKey, rsKey)

	// 1. Default strict Pure-PQ accepts MLDSA65 and rejects valid ES256 & RS256 fail-closed.
	if _, err := v.Verify(context.Background(), "Bearer "+token(t, pqKey, nil)); err != nil {
		t.Fatalf("default verifier rejected MLDSA65: %v", err)
	}
	if _, err := v.Verify(context.Background(), "Bearer "+token(t, esKey, nil)); !errors.Is(err, ErrAnonymous) {
		t.Fatalf("default verifier accepted ES256: err=%v, want ErrAnonymous", err)
	}
	if _, err := v.Verify(context.Background(), "Bearer "+token(t, rsKey, nil)); !errors.Is(err, ErrAnonymous) {
		t.Fatalf("default verifier accepted RS256: err=%v, want ErrAnonymous", err)
	}

	// 2. Explicit opt-in permits ES256 & RS256 alongside MLDSA65.
	v.SetAllowLegacyClassicalCrypto(true)
	if _, err := v.Verify(context.Background(), "Bearer "+token(t, esKey, nil)); err != nil {
		t.Fatalf("opt-in verifier rejected ES256: %v", err)
	}
	if _, err := v.Verify(context.Background(), "Bearer "+token(t, rsKey, nil)); err != nil {
		t.Fatalf("opt-in verifier rejected RS256: %v", err)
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
