package egress

import (
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"testing"

	gojwt "github.com/golang-jwt/jwt/v5"
	"hanzo.ai/authz"
)

// testKey is an ML-DSA-65 issuer key published under kid Name: the signature
// every token Hanzo IAM issues carries.
type testKey struct {
	Name string
	sk   *mldsa.PrivateKey
}

func newTestKey(name string) (testKey, error) {
	sk, err := authz.GenerateKey()
	if err != nil {
		return testKey{}, err
	}
	return testKey{Name: name, sk: sk}, nil
}

// buildJWKS publishes the verification half of keys as one JWKS document.
func buildJWKS(keys ...testKey) ([]byte, error) {
	set := make([]authz.JWK, 0, len(keys))
	for _, k := range keys {
		set = append(set, authz.PublicJWK(k.Name, k.sk.PublicKey()))
	}
	return json.Marshal(map[string]any{"keys": set})
}

// sign mints a compact JWS over claims: alg ML-DSA-65, the key's kid in the header.
func (k testKey) sign(claims gojwt.Claims) (string, error) {
	tok := gojwt.NewWithClaims(authz.SigningMethodMLDSA65, claims)
	tok.Header["kid"] = k.Name
	return tok.SignedString(k.sk)
}

// signMap is sign for a claim set that is not Hanzo's own (OIDC, SPIFFE, CI runners).
func (k testKey) signMap(claims map[string]any) (string, error) {
	return k.sign(gojwt.MapClaims(claims))
}

// signedToken fails the test when signing fails.
func signedToken(t *testing.T, k testKey, claims gojwt.Claims) string {
	t.Helper()
	raw, err := k.sign(claims)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

var b64 = base64.RawURLEncoding
