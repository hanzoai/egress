//go:build !windows

package egress

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/hanzoai/jwt"
)

func TestWatchPolicyReloadOnSIGHUP(t *testing.T) {
	key := issuerKey(t)
	set, err := jwt.BuildJWKS(key)
	if err != nil {
		t.Fatal(err)
	}
	keys := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(set)
	}))
	defer keys.Close()

	policyPath := filepath.Join(t.TempDir(), "policy.yaml")
	writeRoutes := func(ids ...string) {
		t.Helper()
		content := "routes:\n"
		for _, id := range ids {
			content += fmt.Sprintf(`  - id: %s
    target_host: "api.example.com"
    allowed_path_prefixes: ["/v1/"]
    allowed_methods: ["GET"]
    matchers:
      - orgs: ["acme"]
    secret_refs: ["services/demo/key"]
`, id)
		}
		if err := os.WriteFile(policyPath, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeRoutes("one")

	s, err := New(Config{
		Listen:     ":0",
		Issuer:     issuer,
		JWKS:       keys.URL,
		Audience:   audience,
		KMS:        "zap://kms.invalid:9999",
		KMSOrg:     "hanzo",
		KMSPath:    "hanzo/egress",
		Recipient:  aRecipient(),
		RPM:        100,
		Deadline:   30 * time.Second,
		PolicyFile: policyPath,
	}, newStore(nil), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = s.Close() }()

	if s.RouteCount() != 1 {
		t.Fatalf("initial RouteCount = %d, want 1", s.RouteCount())
	}

	stop := s.WatchPolicyReload()
	defer stop()

	// Write a second valid route and trigger SIGHUP.
	writeRoutes("one", "two")
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatalf("send SIGHUP: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && s.RouteCount() != 2 {
		time.Sleep(15 * time.Millisecond)
	}
	if s.RouteCount() != 2 {
		t.Fatalf("RouteCount after valid SIGHUP = %d, want 2", s.RouteCount())
	}

	// Write malformed YAML and trigger SIGHUP; previous valid policy must remain active.
	if err := os.WriteFile(policyPath, []byte("routes: [\n  unterminated"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatalf("send SIGHUP (invalid): %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	if s.RouteCount() != 2 {
		t.Fatalf("RouteCount after invalid SIGHUP = %d, want 2 (fail-closed)", s.RouteCount())
	}
}
