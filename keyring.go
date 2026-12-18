package egress

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultSecretTTL is the short-lived in-memory TTL for sealed KMS secrets
// cached inside hanzo-egress for declarative policy routes. Zero disk
// persistence; rotated secrets propagate within this window.
const DefaultSecretTTL = 30 * time.Second

// ErrKeyRingExhausted is returned when every key in a route's ring has reached
// its configured per-minute RPM ceiling.
var ErrKeyRingExhausted = errors.New("egress: route key ring RPM exhausted")

type cachedSecret struct {
	value     []byte
	expiresAt time.Time
}

type secretFlight struct {
	done chan struct{}
	val  string
	err  error
}

// SecretCache is an in-memory, short-lived TTL cache layered strictly over a
// sealed KMS Secrets provider (hanzo.ai/kms + Envelope). It writes nothing to
// disk, never falls back to environment variables, coalesces concurrent cold
// fetches per ref, and wipes cached byte slices on Purge/Invalidate.
type SecretCache struct {
	store      Secrets
	defaultTTL time.Duration
	now        func() time.Time

	mu       sync.Mutex
	entries  map[string]*cachedSecret
	inflight map[string]*secretFlight
}

// NewSecretCache wraps store with a short-lived in-memory TTL cache.
// A zero ttl uses DefaultSecretTTL; a negative ttl disables caching.
func NewSecretCache(store Secrets, ttl time.Duration) *SecretCache {
	if ttl == 0 {
		ttl = DefaultSecretTTL
	}
	return &SecretCache{
		store:      store,
		defaultTTL: ttl,
		now:        time.Now,
		entries:    map[string]*cachedSecret{},
		inflight:   map[string]*secretFlight{},
	}
}

// Get fetches ref from the in-memory cache when fresh or refreshes it from the
// sealed KMS store. Route-level ttl overrides defaultTTL when > 0.
func (c *SecretCache) Get(ctx context.Context, ref string, ttl time.Duration) (string, error) {
	if c == nil || c.store == nil {
		return "", ErrNoCredential
	}
	effTTL := c.defaultTTL
	if ttl > 0 {
		effTTL = ttl
	}
	if effTTL <= 0 {
		return c.fetchDirect(ctx, ref)
	}

	now := c.now()
	c.mu.Lock()
	if ent, ok := c.entries[ref]; ok && now.Before(ent.expiresAt) {
		val := string(ent.value)
		c.mu.Unlock()
		return val, nil
	}
	if flight, ok := c.inflight[ref]; ok {
		c.mu.Unlock()
		select {
		case <-flight.done:
			return flight.val, flight.err
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	flight := &secretFlight{done: make(chan struct{})}
	c.inflight[ref] = flight
	c.mu.Unlock()

	val, err := c.fetchDirect(ctx, ref)

	c.mu.Lock()
	delete(c.inflight, ref)
	if err == nil {
		if prev, ok := c.entries[ref]; ok {
			clear(prev.value)
		}
		c.entries[ref] = &cachedSecret{
			value:     []byte(val),
			expiresAt: c.now().Add(effTTL),
		}
	}
	flight.val, flight.err = val, err
	close(flight.done)
	c.mu.Unlock()

	return val, err
}

func (c *SecretCache) fetchDirect(ctx context.Context, ref string) (string, error) {
	raw, err := c.store.GetSecret(ctx, ref)
	if err != nil {
		if absent(err) {
			return "", ErrNoCredential
		}
		return "", fmt.Errorf("egress: read credential: %w", err)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		clear(raw)
		return "", ErrNoCredential
	}
	val := string(trimmed)
	clear(raw)
	return val, nil
}

// Invalidate removes and zeroes one cached secret ref.
func (c *SecretCache) Invalidate(ref string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if ent, ok := c.entries[ref]; ok {
		clear(ent.value)
		delete(c.entries, ref)
	}
}

// Purge wipes and removes every cached secret from memory.
func (c *SecretCache) Purge() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, ent := range c.entries {
		clear(ent.value)
		delete(c.entries, k)
	}
}

type ringWindow struct {
	count int
	until time.Time
}

// KeyRing distributes outbound requests across one or more sealed KMS secret
// references using atomic round-robin rotation with optional per-key RPM pacing.
type KeyRing struct {
	cache   *SecretCache
	refs    []string
	rpm     int
	ttl     time.Duration
	now     func() time.Time
	cursor  atomic.Uint64
	mu      sync.Mutex
	windows []ringWindow
}

// NewKeyRing constructs a KeyRing over refs backed by cache.
func NewKeyRing(cache *SecretCache, refs []string, rpm int, ttl time.Duration) *KeyRing {
	cloned := append([]string(nil), refs...)
	return &KeyRing{
		cache:   cache,
		refs:    cloned,
		rpm:     rpm,
		ttl:     ttl,
		now:     time.Now,
		windows: make([]ringWindow, len(cloned)),
	}
}

// Acquire selects the next available secret ref in the ring, respecting per-key
// RPM pacing when configured, and resolves its sealed secret from cache/KMS.
func (r *KeyRing) Acquire(ctx context.Context) (string, string, error) {
	if r == nil || len(r.refs) == 0 {
		return "", "", ErrNoCredential
	}
	start := int((r.cursor.Add(1) - 1) % uint64(len(r.refs)))

	idx := start
	if r.rpm > 0 {
		selected := -1
		now := r.now()
		r.mu.Lock()
		for off := range len(r.refs) {
			i := (start + off) % len(r.refs)
			w := &r.windows[i]
			if w.until.IsZero() || !now.Before(w.until) {
				w.count = 0
				w.until = now.Add(time.Minute)
			}
			if w.count < r.rpm {
				w.count++
				selected = i
				break
			}
		}
		r.mu.Unlock()
		if selected < 0 {
			return "", "", ErrKeyRingExhausted
		}
		idx = selected
	}

	ref := r.refs[idx]
	secret, err := r.cache.Get(ctx, ref, r.ttl)
	if err != nil {
		return "", "", err
	}
	return ref, secret, nil
}
