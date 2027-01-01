package egress

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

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

// A trial's caller may leave before the remote answers. That must not keep the
// remote refused.
func TestCircuitAsksAgainWhenATrialIsNeverReported(t *testing.T) {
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

func TestCircuitHoldsABoundedNumberOfRemotes(t *testing.T) {
	var c circuits
	for i := range 3 * most {
		c.report(t.Context(), remote{"nvidia", strconv.Itoa(i)}, errDown)
		if len(c.down) > most {
			t.Fatalf("%d remotes held, want at most %d", len(c.down), most)
		}
	}
	r := remote{"nvidia", "answers"}
	before := len(c.down)
	c.report(t.Context(), r, nil)
	if len(c.down) != before {
		t.Fatal("a remote that answers is held")
	}
}

// One model that hangs must not take the provider's other models with it.
func TestRelayRefusesOnlyTheModelThatFails(t *testing.T) {
	var asked atomic.Int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if bytes.Contains(body, []byte(`"hangs"`)) {
			asked.Add(1)
			panic(http.ErrAbortHandler) // closes the connection with no answer
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	s, key := serving(t, newStore(map[string]string{
		orgRef(alice, "nvidia", "default"): "nvapi-test",
	}), 1000)
	s.cfg.URLs = map[string]string{"nvidia": upstream.URL}
	s.relayer = upstream.Client()
	tok := token(t, key, nil)

	ask := func(model string) int {
		t.Helper()
		// Messages come first, as a client that sorts its keys sends them, and
		// one of them names a model of its own.
		body := `{"messages":[{"role":"user","content":"hi","model":"inner"}],"model":"` + model + `"}`
		req := httptest.NewRequest(http.MethodPost, "/v1/relay", bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set(HeaderRelayProvider, "Nvidia")
		req.Header.Set(HeaderRelayPath, "/v1/chat/completions")
		resp, err := s.App().Test(req, zip.TestConfig{Timeout: 5 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	for i := range trip {
		if got := ask("hangs"); got != http.StatusBadGateway {
			t.Fatalf("failure %d answered %d, want 502", i, got)
		}
	}
	before := asked.Load()
	if got := ask("hangs"); got != http.StatusServiceUnavailable {
		t.Fatalf("after %d failures answered %d, want 503", trip, got)
	}
	if asked.Load() != before {
		t.Fatal("a refused call reached the provider")
	}
	if got := ask("answers"); got != http.StatusOK {
		t.Fatalf("another model of the provider answered %d, want 200", got)
	}
}
