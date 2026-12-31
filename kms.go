package egress

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"hanzo.ai/fabric"
	"hanzo.ai/kms/sdk/go/kmsclient"
)

// vault is KMS behind the Secrets seam. hanzoai/ai holds the same seam over an
// in-process store because ai runs inside a binary that embeds KMS; egress does
// not run there, so the same two methods are a signed ZAP call across the
// network instead. The shape is identical on purpose — the code above this line
// cannot tell the difference, and a test supplies a store of its own.
type vault struct {
	to  *kmsclient.Client
	org string
}

// Vault opens the credential store named by cfg, signing every call with an
// identity derived from this host's mnemonic. It fails closed: without an
// identity there is no way to prove who is reading, and a store that cannot
// tell is not one to read from.
func Vault(cfg Config) (Secrets, func(), error) {
	// TWO AUTH MODES, ONE FAIL-CLOSED BOUNDARY:
	//
	// 1. Standalone mnemonic ZAP: zap:// or zap+mdns:// with BOTH -iam and
	//    -client-id empty signs every call with a host-sealed mnemonic identity
	//    directly via kmsclient's signing ZAP transport.
	// 2. IAM / Cloud KMS (Pure Native Binary PQ ZAP or HTTP(S)): any http(s)://,
	//    zap+pq://, zap+native+pq://, zap+purepq:// endpoint — OR a zap://
	//    endpoint configured with -iam / -client-id — exchanges the host-sealed
	//    client-secret for a bearer token at IAM. Whenever either KMS or IAM
	//    uses zap:// (or a zap+*pq:// alias), both traverse Pure Native Binary
	//    PQ ZAP (0x82/0x83/0x84, ML-KEM-1024 + FIPS 204 ML-DSA-65/87,
	//    NextProtos: nil) and fail closed without ML-DSA certs or on P-256.
	//
	// The two modes are not interchangeable and neither falls back to the other.
	kmsEnv := strings.TrimSpace(cfg.KMSEnv)
	if kmsEnv == "" {
		kmsEnv = "prod"
	}
	kmsEP := strings.TrimSpace(cfg.KMS)
	iamEP := strings.TrimSpace(cfg.IAM)
	clientID := strings.TrimSpace(cfg.ClientID)
	store := kmsclient.Config{Endpoint: kmsEP, Org: cfg.KMSOrg, Env: kmsEnv}

	var identity *kmsclient.Identity
	var pqZAPRT *purePQZAPTransport
	if overZAP(kmsEP) && iamEP == "" && clientID == "" {
		m, err := sealed("mnemonic")
		if err != nil {
			return nil, nil, fmt.Errorf("egress: %w", err)
		}
		identity, err = kmsclient.NewIdentity(m, cfg.KMSPath)
		if err != nil {
			return nil, nil, fmt.Errorf("egress: %w", err)
		}
		store.Identity = identity
	} else {
		if iamEP == "" || clientID == "" {
			return nil, nil, errors.New("egress: an http or Pure-PQ zap store endpoint needs -iam and -client-id")
		}
		secret, err := sealed("client-secret")
		if err != nil {
			return nil, nil, fmt.Errorf("egress: %w", err)
		}
		if isZAPPQURL(kmsEP) || isZAPPQURL(iamEP) {
			zapHosts := map[string]bool{}
			kmsEP, err = rewriteZAPPQToHTTP(kmsEP, zapHosts)
			if err != nil {
				return nil, nil, err
			}
			iamEP, err = rewriteZAPPQToHTTP(iamEP, zapHosts)
			if err != nil {
				return nil, nil, err
			}
			pqZAPRT, err = newPurePQZAPTransport(cfg.TLSCert, cfg.TLSKey, cfg.TLSCA, zapHosts)
			if err != nil {
				return nil, nil, err
			}
			store.HTTPClient = &http.Client{Timeout: 15 * time.Second, Transport: pqZAPRT}
		} else {
			store.HTTPClient = fabric.HTTPClient(15 * time.Second)
		}
		store.Endpoint, store.IAMEndpoint, store.ClientID, store.ClientSecret = kmsEP, iamEP, clientID, secret
	}

	to, err := kmsclient.New(store)
	if err != nil {
		pqZAPRT.CloseIdleConnections()
		identity.Wipe()
		return nil, nil, fmt.Errorf("egress: open store: %w", err)
	}

	// The store keeps what it is given; the seal decides what that is worth.
	// Every credential crossing this line is already sealed to this host, so KMS
	// holds ciphertext and the key that opens it never left this host. See
	// envelope.go for why that is the arrangement rather than trusting the store.
	me, err := sealed("identity")
	if err != nil {
		_ = to.Close()
		pqZAPRT.CloseIdleConnections()
		identity.Wipe()
		return nil, nil, fmt.Errorf("egress: %w", err)
	}
	held, err := envelopeForOrg(&vault{to: to, org: cfg.KMSOrg}, cfg.Recipient, me, cfg.KMSOrg)
	if err != nil {
		_ = to.Close()
		pqZAPRT.CloseIdleConnections()
		identity.Wipe()
		return nil, nil, err
	}
	return held, func() {
		_ = to.Close()
		pqZAPRT.CloseIdleConnections()
		identity.Wipe()
	}, nil
}

// overZAP reports whether the endpoint names a standalone mnemonic-signing ZAP
// transport (zap:// or zap+mdns://). When -iam or -client-id is also set, Vault
// instead routes zap:// over Pure Native Binary PQ ZAP via purePQZAPTransport.
func overZAP(endpoint string) bool {
	e := strings.ToLower(strings.TrimSpace(endpoint))
	return strings.HasPrefix(e, "zap://") || strings.HasPrefix(e, "zap+mdns://")
}

// sealed reads one secret on this host — it derives the identity that
// unlocks every provider credential — and it is read from a SEALED CREDENTIAL,
// never from the environment.
//
// The store SDK will take it from LUX_MNEMONIC, and that was how this ran. It
// put the one secret everything else hangs off into a plaintext file and into
// this process's environment, where /proc/<pid>/environ hands it to anything
// running as root. Invariant 3 says no file and no environment variable; the
// identity was the one credential exempting itself from the rule it exists to
// enforce.
//
// systemd decrypts a LoadCredentialEncrypted unit credential and places it in a
// per-service directory that is memory-backed and readable only by this unit. So
// the value is ciphertext on disk, plaintext only in this process, and absent
// from the environment entirely. --with-key=host binds it to this machine's own
// key under /var/lib/systemd, which sits on the LUKS root: encrypted at rest
// twice over, and a disk read without the passphrase yields neither half.
//
// No environment fallback. One way to hold it, or the service does not start.
func sealed(name string) (string, error) {
	dir := os.Getenv("CREDENTIALS_DIRECTORY")
	if dir == "" {
		return "", fmt.Errorf("no CREDENTIALS_DIRECTORY: run under systemd with LoadCredentialEncrypted=%s:/etc/egress/%s.cred", name, name)
	}
	raw, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return "", fmt.Errorf("read the sealed %s: %w", name, err)
	}
	v := strings.TrimSpace(string(raw))
	if v == "" {
		return "", fmt.Errorf("the sealed %s is empty", name)
	}
	return v, nil
}

// GetSecret reads one credential by reference.
func (v *vault) GetSecret(ctx context.Context, ref string) ([]byte, error) {
	path, name := split(ref)
	value, err := v.to.Get(ctx, kmsRelativePath(path, v.org), name)
	if err != nil {
		return nil, err
	}
	return []byte(value), nil
}

// PutSecret seals one credential at a reference.
func (v *vault) PutSecret(ctx context.Context, ref string, value []byte) error {
	path, name := split(ref)
	return v.to.Put(ctx, kmsRelativePath(path, v.org), name, string(value))
}

// kmsRelativePath strips the redundant "orgs/<org>/" prefix when dialing Hanzo
// KMS over HTTP/ZAP because KMS already roots every credential under
// /orgs/<org> from the authenticated token and refuses writes carrying a
// duplicate /orgs/<org> prefix. Paths belonging to any other org are never
// stripped.
func kmsRelativePath(path, org string) string {
	org = strings.TrimSpace(org)
	if org == "" {
		return path
	}
	prefix := "orgs/" + org + "/"
	if strings.HasPrefix(path, prefix) {
		return strings.TrimPrefix(path, prefix)
	}
	return path
}

// split separates a flat reference into the path it lives under and the name it
// is stored as — the last segment is the name, everything before it the path.
func split(ref string) (path, name string) {
	ref = strings.Trim(ref, "/")
	if i := strings.LastIndex(ref, "/"); i >= 0 {
		return ref[:i], ref[i+1:]
	}
	return "", ref
}
