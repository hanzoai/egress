package egress

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// counted serves one JWKS document, counts the fetches it answers and can be made to fail.
type counted struct {
	hits atomic.Int32
	down atomic.Bool
	set  atomic.Pointer[[]byte]
}

func newCounted(t *testing.T, keys ...testKey) *counted {
	t.Helper()
	c := &counted{}
	c.publish(t, keys...)
	return c
}

func (c *counted) publish(t *testing.T, keys ...testKey) {
	t.Helper()
	set, err := buildJWKS(keys...)
	if err != nil {
		t.Fatal(err)
	}
	c.set.Store(&set)
}

func (c *counted) fetch(context.Context) ([]byte, error) {
	c.hits.Add(1)
	if c.down.Load() {
		return nil, errors.New("dial: connection refused")
	}
	return *c.set.Load(), nil
}

// forget makes the cache ask again on the next request that needs a fetch: it
// lifts the floor and, when age is set, ages the held set that much.
func forget(c *keyCache, age time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.tried = time.Time{}
	if ks := c.ks.Load(); ks != nil && age > 0 {
		c.ks.Store(&parsedKeySet{byKid: ks.byKid, raw: ks.raw, fetchedAt: time.Now().Add(-age)})
	}
}

func TestAnUnknownKidFetchesAtMostOncePerFloor(t *testing.T) {
	key := issuerKey(t)
	late := testKey{Name: "late", sk: issuerKey(t).sk}
	src := newCounted(t, key)
	v := NewVerifier(issuer, audience, "", time.Hour)
	v.fetch = src.fetch
	ctx := context.Background()

	if _, err := v.Verify(ctx, "Bearer "+token(t, key, nil)); err != nil {
		t.Fatal(err)
	}
	if n := src.hits.Load(); n != 1 {
		t.Fatalf("first token fetched %d times, want 1", n)
	}

	var wg sync.WaitGroup
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := v.Verify(ctx, "Bearer "+token(t, late, nil)); !errors.Is(err, ErrAnonymous) {
				t.Errorf("a token naming an unpublished kid verified: %v", err)
			}
		}()
	}
	wg.Wait()
	if n := src.hits.Load(); n != 1 {
		t.Fatalf("50 tokens naming an unknown kid fetched %d times inside the floor, want 1", n)
	}

	// IAM rotates the kid in. Inside the floor it is still unknown; after it, found.
	src.publish(t, key, late)
	if _, err := v.Verify(ctx, "Bearer "+token(t, late, nil)); !errors.Is(err, ErrAnonymous) {
		t.Fatalf("a kid published inside the floor was found: %v", err)
	}
	forget(&v.primary, 0)
	if _, err := v.Verify(ctx, "Bearer "+token(t, late, nil)); err != nil {
		t.Fatalf("a kid published after the floor is not found: %v", err)
	}
	if n := src.hits.Load(); n != 2 {
		t.Fatalf("fetched %d times, want 2", n)
	}
}

func TestAFailedFetchStartsTheFloorToo(t *testing.T) {
	key := issuerKey(t)
	src := newCounted(t, key)
	src.down.Store(true)
	v := NewVerifier(issuer, audience, "", time.Minute)
	v.fetch = src.fetch
	for range 20 {
		if _, err := v.Verify(context.Background(), "Bearer "+token(t, key, nil)); !errors.Is(err, ErrAnonymous) {
			t.Fatalf("err = %v, want ErrAnonymous", err)
		}
	}
	if n := src.hits.Load(); n != 1 {
		t.Fatalf("a publisher that is down was asked %d times, want 1", n)
	}
}

// A caller that gives up while it is the one fetching must not fail the callers behind
// it: the fetch is the cache's and runs to its end, and what it learned is kept.
func TestACallerThatGivesUpDoesNotPoisonTheOnesBehindIt(t *testing.T) {
	key := issuerKey(t)
	src := newCounted(t, key)
	v := NewVerifier(issuer, audience, "", time.Hour)
	started, release := make(chan struct{}), make(chan struct{})
	v.fetch = func(ctx context.Context) ([]byte, error) {
		close(started)
		<-release
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return src.fetch(ctx)
	}

	leader, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := v.Verify(leader, "Bearer "+token(t, key, nil))
		done <- err
	}()
	<-started
	cancel()
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("the caller that gave up was refused: %v", err)
	}
	if _, err := v.Verify(context.Background(), "Bearer "+token(t, key, nil)); err != nil {
		t.Fatalf("a caller behind a cancelled fetch was refused: %v", err)
	}
	if n := src.hits.Load(); n != 1 {
		t.Fatalf("the keys were fetched %d times, want 1", n)
	}
}

// A document that publishes no usable key is a failed fetch: it must not replace
// the keys already held, and the held keys keep verifying.
func TestADocumentWithNoKeyKeepsTheSetHeld(t *testing.T) {
	key := issuerKey(t)
	src := newCounted(t, key)
	v := NewVerifier(issuer, audience, "", time.Minute)
	v.fetch = src.fetch
	if _, err := v.Verify(context.Background(), "Bearer "+token(t, key, nil)); err != nil {
		t.Fatal(err)
	}

	empty := []byte(`{"keys":[]}`)
	src.set.Store(&empty)
	forget(&v.primary, 2*time.Minute)
	if _, err := v.Verify(context.Background(), "Bearer "+token(t, key, nil)); err != nil {
		t.Fatalf("an issuer that answered with no keys took the held keys away: %v", err)
	}
	if n := src.hits.Load(); n != 2 {
		t.Fatalf("the keys were fetched %d times, want 2", n)
	}
}

func TestASetOlderThanTheBoundIsNotServed(t *testing.T) {
	key := issuerKey(t)
	src := newCounted(t, key)
	v := NewVerifier(issuer, audience, "", time.Minute)
	v.fetch = src.fetch
	ctx := context.Background()
	if _, err := v.Verify(ctx, "Bearer "+token(t, key, nil)); err != nil {
		t.Fatal(err)
	}
	src.down.Store(true)
	v.tokenCache.InvalidateAll()

	forget(&v.primary, 30*time.Minute)
	if _, err := v.Verify(ctx, "Bearer "+token(t, key, nil)); err != nil {
		t.Fatalf("a set past the TTL and inside the bound was refused while the issuer is down: %v", err)
	}

	forget(&v.primary, time.Hour+time.Second)
	v.tokenCache.InvalidateAll()
	if _, err := v.Verify(ctx, "Bearer "+token(t, key, nil)); !errors.Is(err, ErrAnonymous) {
		t.Fatalf("a set older than the bound verified a token: %v", err)
	}

	src.down.Store(false)
	forget(&v.primary, 0)
	if _, err := v.Verify(ctx, "Bearer "+token(t, key, nil)); err != nil {
		t.Fatalf("a successful fetch does not serve again: %v", err)
	}
}

func TestTheBoundIsFourTTLsAndAtLeastAnHour(t *testing.T) {
	key := issuerKey(t)
	src := newCounted(t, key)
	var c keyCache
	ctx := context.Background()
	if _, err := c.get(ctx, "", 30*time.Minute, src.fetch, nil); err != nil {
		t.Fatal(err)
	}
	src.down.Store(true)
	forget(&c, 90*time.Minute)
	if _, err := c.get(ctx, "", 30*time.Minute, src.fetch, nil); err != nil {
		t.Fatalf("90 minutes old under a 30 minute TTL (bound 2h) is refused: %v", err)
	}
	forget(&c, 2*time.Hour+time.Second)
	if _, err := c.get(ctx, "", 30*time.Minute, src.fetch, nil); err == nil {
		t.Fatal("older than four TTLs is served")
	}
}

func TestAnExtraIssuersKeysFollowTheSameRule(t *testing.T) {
	key := issuerKey(t)
	src := newCounted(t, key)
	is := &issuerSource{ttl: time.Minute, fetch: src.fetch}
	ctx := context.Background()
	if _, err := is.parsedKeySet(ctx, key.Name); err != nil {
		t.Fatal(err)
	}
	for range 20 {
		if _, err := is.parsedKeySet(ctx, "ghost"); err != nil {
			t.Fatalf("a held set inside the bound is refused: %v", err)
		}
	}
	if n := src.hits.Load(); n != 1 {
		t.Fatalf("fetched %d times inside the floor, want 1", n)
	}
	src.down.Store(true)
	forget(&is.keys, 2*time.Hour)
	if _, err := is.parsedKeySet(ctx, key.Name); err == nil {
		t.Fatal("an extra issuer's set older than the bound is served")
	}
}
