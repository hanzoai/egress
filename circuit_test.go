package egress

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
	"unsafe"

	"github.com/hanzoai/egress/spend"
	"zap-proto.io/zip"
)

var errDown = errors.New("connection refused")

// fail trips r.
func fail(c *circuits, r remote) {
	for range trip {
		c.report(context.Background(), r, errDown)
	}
}

func TestCircuitRefusesAfterFailuresInARow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var c circuits
		r := remote{"nvidia", "a"}
		for range trip - 1 {
			c.report(t.Context(), r, errDown)
		}
		c.report(t.Context(), r, nil)
		for range trip - 1 {
			c.report(t.Context(), r, errDown)
		}
		if !c.admit(r) {
			t.Fatal("refused although an answer came between the failures")
		}
		c.report(t.Context(), r, errDown)
		if c.admit(r) {
			t.Fatalf("admitted after %d failures in a row", trip)
		}
	})
}

// The clock alone decides when the next trial goes.
func TestCircuitAsksAgainWhetherOrNotATrialIsReported(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var c circuits
		r := remote{"nvidia", "a"}
		fail(&c, r)
		left, leave := context.WithCancel(context.Background())
		leave()
		for i := range 20 {
			if c.admit(r) {
				t.Fatalf("trial %d: admitted before the pause was over", i)
			}
			time.Sleep(pause)
			if !c.admit(r) {
				t.Fatalf("trial %d: refused after the pause", i)
			}
			if c.admit(r) {
				t.Fatalf("trial %d: a second call in the same pause", i)
			}
			if i%2 == 0 {
				c.report(left, r, context.Canceled)
			}
		}
		c.report(t.Context(), r, nil)
		if !c.admit(r) || !c.admit(r) {
			t.Fatal("refused although the remote answered")
		}
	})
}

func TestCircuitFailedTrialRestsAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var c circuits
		r := remote{"nvidia", "a"}
		fail(&c, r)
		time.Sleep(pause)
		if !c.admit(r) {
			t.Fatal("refused after the pause")
		}
		c.report(t.Context(), r, errDown)
		time.Sleep(pause - time.Nanosecond)
		if c.admit(r) {
			t.Fatal("admitted before the second pause was over")
		}
		time.Sleep(time.Nanosecond)
		if !c.admit(r) {
			t.Fatal("refused after the second pause")
		}
	})
}

// A name taken from a request lies in a buffer that the next request writes over.
func TestCircuitOwnsItsNames(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var c circuits
		buf := []byte("alpha")
		request := func(f func(r remote)) {
			copy(buf, "alpha")
			f(remote{"host", unsafe.String(&buf[0], len(buf))})
			copy(buf, "bravo")
		}
		for range trip {
			request(func(r remote) { c.report(t.Context(), r, errDown) })
		}
		alpha, bravo := remote{"host", "alpha"}, remote{"host", "bravo"}
		if !c.rests(alpha) || c.admit(alpha) {
			t.Fatalf("admitted after %d failures in a row", trip)
		}
		time.Sleep(pause)
		request(func(r remote) {
			if c.rests(r) || !c.admit(r) {
				t.Fatal("refused after the pause")
			}
		})
		if !c.rests(alpha) || c.admit(alpha) {
			t.Fatal("a second call in the same pause")
		}
		if c.rests(bravo) || !c.admit(bravo) {
			t.Fatal("refused a remote that never failed")
		}
	})
}

func TestCircuitHoldsABoundedNumberOfRemotes(t *testing.T) {
	var c circuits
	for i := range most {
		fail(&c, remote{"nvidia", strconv.Itoa(i)})
	}
	c.report(t.Context(), remote{"nvidia", "answers"}, nil)
	if len(c.down) != most {
		t.Fatalf("%d remotes held, want %d", len(c.down), most)
	}
	// One more takes the place of one, and the rest stay refused.
	fail(&c, remote{"nvidia", "another"})
	refused := 0
	for i := range most {
		if !c.admit(remote{"nvidia", strconv.Itoa(i)}) {
			refused++
		}
	}
	if len(c.down) != most || refused != most-1 {
		t.Fatalf("%d remotes held and %d of the first refused, want %d and %d", len(c.down), refused, most, most-1)
	}
}

// relayed sends one chat request through the real router and returns its status.
func relayed(t *testing.T, s *Server, bearer, label, body string) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/v1/relay", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set(HeaderRelayProvider, "Nvidia")
	req.Header.Set(HeaderRelayLabel, label)
	req.Header.Set(HeaderRelayPath, "/v1/chat/completions")
	resp, err := s.App().Test(req, zip.TestConfig{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode
}

// One model that hangs leaves the provider's other models reachable.
func TestRelayRefusesOnlyTheModelThatFails(t *testing.T) {
	var asked atomic.Int32
	vendor := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), `"hangs"`) {
			asked.Add(1)
			panic(http.ErrAbortHandler) // closes the connection with no answer
		}
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer vendor.Close()

	s, key := serving(t, newStore(map[string]string{
		orgRef(alice, "nvidia", "default"): "nvapi-test",
	}), 1000)
	s.cfg.URLs = map[string]string{"nvidia": vendor.URL}
	trust(s, vendor.Client().Transport.(*http.Transport).TLSClientConfig)
	bearer := token(t, key, nil)

	// The messages come first, as from a client that sorts its keys, and one of
	// them names a model of its own.
	chat := func(model string) int {
		return relayed(t, s, bearer, "", `{"messages":[{"role":"user","content":"hi","model":"inner"}],"model":"`+model+`"}`)
	}
	for i := range trip {
		if got := chat("hangs"); got != http.StatusBadGateway {
			t.Fatalf("failure %d answered %d, want 502", i, got)
		}
	}
	if got := chat("hangs"); got != http.StatusServiceUnavailable {
		t.Fatalf("after %d failures answered %d, want 503", trip, got)
	}
	if got := asked.Load(); got != trip {
		t.Fatalf("the provider was asked %d times, want %d", got, trip)
	}
	if got := chat("answers"); got != http.StatusOK {
		t.Fatalf("another model of the provider answered %d, want 200", got)
	}
}

// A request refused for its credential leaves the trial to one that can be made.
func TestACallWithNoCredentialIsNotTheTrial(t *testing.T) {
	var asked atomic.Int32
	vendor := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked.Add(1)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer vendor.Close()

	s, key := serving(t, newStore(map[string]string{
		orgRef(alice, "nvidia", "default"):       "nvapi-test",
		orgRef(alice, "digitalocean", "default"): "dop_v1_test",
	}), 1000)
	s.cfg.URLs = map[string]string{"nvidia": vendor.URL, "digitalocean": vendor.URL}
	trust(s, vendor.Client().Transport.(*http.Transport).TLSClientConfig)
	bearer := token(t, key, nil)

	for name, c := range map[string]struct {
		peer remote
		send func(label string)
	}{
		"relay": {remote{"nvidia", "m"}, func(label string) {
			relayed(t, s, bearer, label, `{"model":"m"}`)
		}},
		"fetch": {remote{host: "digitalocean"}, func(label string) {
			fetched(t, s, key, spend.Fetch{Provider: "DigitalOcean", Label: label, Method: "GET", Path: "/v2/account"})
		}},
	} {
		t.Run(name, func(t *testing.T) {
			reached := func(label string) int32 {
				before := asked.Load()
				c.send(label)
				return asked.Load() - before
			}
			fail(&s.circuits, c.peer)
			if reached("") != 0 {
				t.Fatal("a refused call reached the provider")
			}
			s.circuits.down[c.peer].until = time.Time{} // its pause is over
			if reached("nope") != 0 {
				t.Fatal("a call with no credential reached the provider")
			}
			if reached("") != 1 {
				t.Fatal("the trial was gone")
			}
			if reached("") != 1 || reached("") != 1 {
				t.Fatal("refused although the provider answered")
			}
		})
	}
}

// policed serves one policy route to host for each id. Each has a key that may be
// used rpm times a minute, or without a limit when rpm is 0.
func policed(t *testing.T, host *httptest.Server, rpm int, ids ...string) (s *Server, bearer, addr string) {
	t.Helper()
	s, key := serving(t, newStore(map[string]string{"services/test/token": "tok-test"}), 1000)
	trust(s, host.Client().Transport.(*http.Transport).TLSClientConfig)
	addr = strings.TrimPrefix(host.URL, "https://")
	var routes []RoutePolicy
	for _, id := range ids {
		routes = append(routes, RoutePolicy{
			ID:                  id,
			TargetHost:          addr,
			AllowedPathPrefixes: []string{"/v1/"},
			AllowedMethods:      []string{http.MethodPost},
			SecretRefs:          []string{"services/test/token"},
			InjectHeader:        "Authorization",
			InjectFormat:        "bearer",
			KeyRPM:              rpm,
			Matchers:            []ClaimMatcher{{Orgs: []string{"acme"}}},
		})
	}
	if err := s.SetPolicy(&PolicySet{Routes: routes}); err != nil {
		t.Fatal(err)
	}
	return s, token(t, key, nil), addr
}

// Two routes to one host each have a circuit.
func TestAPolicyRouteHasItsOwnCircuit(t *testing.T) {
	host := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/hangs" {
			panic(http.ErrAbortHandler) // closes the connection with no answer
		}
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer host.Close()
	s, bearer, _ := policed(t, host, 0, "alpha", "bravo")

	for i := range trip {
		if got, _ := ask(t, s, http.MethodPost, "/v1/route/alpha/v1/hangs", bearer, nil); got != http.StatusBadGateway {
			t.Fatalf("failure %d answered %d, want 502", i, got)
		}
		if got, body := ask(t, s, http.MethodPost, "/v1/route/bravo/v1/ping", bearer, nil); got != http.StatusOK {
			t.Fatalf("the other route answered %d, want 200: %s", got, body)
		}
	}
	if got, _ := ask(t, s, http.MethodPost, "/v1/route/alpha/v1/ping", bearer, nil); got != http.StatusServiceUnavailable {
		t.Fatalf("the route that fails answered %d, want 503", got)
	}
}

// A call refused for its route spends none of the key's calls, and one refused
// for its key leaves the trial to a call that can be made.
func TestARefusedRouteSpendsNothing(t *testing.T) {
	host := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer host.Close()
	s, bearer, addr := policed(t, host, 1, "alpha")
	peer := remote{addr, "alpha"}
	ping := func() int {
		got, _ := ask(t, s, http.MethodPost, "/v1/route/alpha/v1/ping", bearer, nil)
		return got
	}

	fail(&s.circuits, peer)
	for range 3 {
		if got := ping(); got != http.StatusServiceUnavailable {
			t.Fatalf("the route that fails answered %d, want 503", got)
		}
	}
	s.circuits.down[peer].until = time.Time{} // its pause is over
	if got := ping(); got != http.StatusOK {
		t.Fatalf("the trial answered %d, want 200: a refused call spent the key", got)
	}

	fail(&s.circuits, peer)
	s.circuits.down[peer].until = time.Time{}
	if got := ping(); got != http.StatusTooManyRequests {
		t.Fatalf("a call with no key left answered %d, want 429", got)
	}
	if !s.circuits.admit(peer) {
		t.Fatal("a call with no key left took the trial")
	}
}

// A whole answer sends its headers when it is complete, so only a stream is held
// to the header limit.
func TestOnlyAStreamIsHeldToTheHeaderLimit(t *testing.T) {
	host := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case <-r.Context().Done():
		case <-time.After(300 * time.Millisecond):
			_, _ = io.WriteString(w, `{"ok":true}`)
		}
	}))
	defer host.Close()

	s, bearer, _ := policed(t, host, 0, "alpha")
	s.custody.store = newStore(map[string]string{orgRef(alice, "nvidia", "default"): "nvapi-test"})
	s.cfg.URLs = map[string]string{"nvidia": host.URL}
	s.relayer.Transport.(*http.Transport).ResponseHeaderTimeout = 50 * time.Millisecond

	for name, send := range map[string]func(body string) int{
		"relay": func(body string) int { return relayed(t, s, bearer, "", body) },
		"route": func(body string) int {
			got, _ := ask(t, s, http.MethodPost, "/v1/route/alpha/v1/chat", bearer, json.RawMessage(body))
			return got
		},
	} {
		t.Run(name, func(t *testing.T) {
			if got := send(`{"model":"m","messages":[{"content":"\"stream\":true"}]}`); got != http.StatusOK {
				t.Fatalf("a whole answer past the limit answered %d, want 200", got)
			}
			if got := send(`{"model":"m","stream":true}`); got != http.StatusBadGateway {
				t.Fatalf("a stream with no headers in time answered %d, want 502", got)
			}
		})
	}
}
