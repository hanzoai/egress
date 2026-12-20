package egress

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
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

// PreparedSecret bundles a cached KMS secret with its pre-formatted outbound
// injection header value and precompiled span=4 SecretScrubber so hot-path
// requests perform zero formatting or scrubber compilation work.
type PreparedSecret struct {
	Secret   string
	Injected string
	Scrubber *SecretScrubber
}

type cachedSecret struct {
	value     []byte
	secret    string
	expiresAt time.Time

	prepMu      sync.RWMutex
	defaultFmt  string
	defaultPrep *PreparedSecret
	extraPrep   map[string]*PreparedSecret
}

func (e *cachedSecret) preparedFor(injectFormat string) (*PreparedSecret, error) {
	e.prepMu.RLock()
	if e.defaultPrep != nil && e.defaultFmt == injectFormat {
		p := e.defaultPrep
		e.prepMu.RUnlock()
		return p, nil
	}
	if e.extraPrep != nil {
		if p, ok := e.extraPrep[injectFormat]; ok {
			e.prepMu.RUnlock()
			return p, nil
		}
	}
	e.prepMu.RUnlock()

	injected, err := formatSecret(injectFormat, e.secret)
	if err != nil {
		return nil, err
	}
	prep := &PreparedSecret{
		Secret:   e.secret,
		Injected: injected,
		Scrubber: NewSecretScrubber(buildSecretForms(e.secret, injected)),
	}

	e.prepMu.Lock()
	if e.defaultPrep == nil {
		e.defaultFmt = injectFormat
		e.defaultPrep = prep
	} else if e.defaultFmt == injectFormat {
		prep = e.defaultPrep
	} else {
		if e.extraPrep == nil {
			e.extraPrep = make(map[string]*PreparedSecret, 2)
		}
		if existing, ok := e.extraPrep[injectFormat]; ok {
			prep = existing
		} else {
			e.extraPrep[injectFormat] = prep
		}
	}
	e.prepMu.Unlock()
	return prep, nil
}

func (e *cachedSecret) wipe() {
	if e == nil {
		return
	}
	clear(e.value)
}

type secretFlight struct {
	done chan struct{}
	ent  *cachedSecret
	err  error
}

type secretSnapshot map[string]*cachedSecret

// SecretCache is an in-memory, short-lived TTL cache layered strictly over a
// sealed KMS Secrets provider (hanzo.ai/kms + Envelope). It writes nothing to
// disk, never falls back to environment variables, coalesces concurrent cold
// fetches per ref, serves hits lock-free via atomic snapshot, and wipes cached
// byte slices on Purge/Invalidate.
type SecretCache struct {
	store      Secrets
	defaultTTL time.Duration
	now        func() time.Time

	snap     atomic.Pointer[secretSnapshot]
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
	c := &SecretCache{
		store:      store,
		defaultTTL: ttl,
		now:        time.Now,
		entries:    map[string]*cachedSecret{},
		inflight:   map[string]*secretFlight{},
	}
	empty := secretSnapshot{}
	c.snap.Store(&empty)
	return c
}

func (c *SecretCache) publishLocked() {
	cp := make(secretSnapshot, len(c.entries))
	maps.Copy(cp, c.entries)
	c.snap.Store(&cp)
}

func (c *SecretCache) getEntry(ctx context.Context, ref string, ttl time.Duration) (*cachedSecret, error) {
	if c == nil || c.store == nil {
		return nil, ErrNoCredential
	}
	effTTL := c.defaultTTL
	if ttl > 0 {
		effTTL = ttl
	}
	if effTTL <= 0 {
		val, err := c.fetchDirect(ctx, ref)
		if err != nil {
			return nil, err
		}
		return &cachedSecret{value: []byte(val), secret: val}, nil
	}

	now := c.now()
	if snap := c.snap.Load(); snap != nil {
		if ent, ok := (*snap)[ref]; ok && now.Before(ent.expiresAt) {
			return ent, nil
		}
	}

	c.mu.Lock()
	if ent, ok := c.entries[ref]; ok && now.Before(ent.expiresAt) {
		c.mu.Unlock()
		return ent, nil
	}
	if flight, ok := c.inflight[ref]; ok {
		c.mu.Unlock()
		select {
		case <-flight.done:
			return flight.ent, flight.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	flight := &secretFlight{done: make(chan struct{})}
	c.inflight[ref] = flight
	c.mu.Unlock()

	val, err := c.fetchDirect(ctx, ref)

	var ent *cachedSecret
	c.mu.Lock()
	delete(c.inflight, ref)
	if err == nil {
		if prev, ok := c.entries[ref]; ok {
			prev.wipe()
		}
		ent = &cachedSecret{
			value:     []byte(val),
			secret:    val,
			expiresAt: c.now().Add(effTTL),
		}
		c.entries[ref] = ent
		c.publishLocked()
	}
	flight.ent, flight.err = ent, err
	close(flight.done)
	c.mu.Unlock()

	return ent, err
}

// Get fetches ref from the in-memory cache when fresh or refreshes it from the
// sealed KMS store. Route-level ttl overrides defaultTTL when > 0.
func (c *SecretCache) Get(ctx context.Context, ref string, ttl time.Duration) (string, error) {
	ent, err := c.getEntry(ctx, ref, ttl)
	if err != nil {
		return "", err
	}
	return ent.secret, nil
}

// GetPrepared fetches ref and returns its cached immutable PreparedSecret
// containing the secret, formatted injection header value, and precompiled
// SecretScrubber.
func (c *SecretCache) GetPrepared(ctx context.Context, ref, injectFormat string, ttl time.Duration) (*PreparedSecret, error) {
	ent, err := c.getEntry(ctx, ref, ttl)
	if err != nil {
		return nil, err
	}
	return ent.preparedFor(injectFormat)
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
		ent.wipe()
		delete(c.entries, ref)
		c.publishLocked()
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
		ent.wipe()
		delete(c.entries, k)
	}
	c.publishLocked()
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

func (r *KeyRing) selectRef() (string, error) {
	if r == nil || len(r.refs) == 0 {
		return "", ErrNoCredential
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
			return "", ErrKeyRingExhausted
		}
		idx = selected
	}

	return r.refs[idx], nil
}

// Acquire selects the next available secret ref in the ring, respecting per-key
// RPM pacing when configured, and resolves its sealed secret from cache/KMS.
func (r *KeyRing) Acquire(ctx context.Context) (string, string, error) {
	ref, err := r.selectRef()
	if err != nil {
		return "", "", err
	}
	secret, err := r.cache.Get(ctx, ref, r.ttl)
	if err != nil {
		return "", "", err
	}
	return ref, secret, nil
}

// AcquirePrepared selects the next available secret ref in the ring and returns
// its cached PreparedSecret ({Secret, Injected, Scrubber}) with zero hot-path
// allocations.
func (r *KeyRing) AcquirePrepared(ctx context.Context, injectFormat string) (string, *PreparedSecret, error) {
	ref, err := r.selectRef()
	if err != nil {
		return "", nil, err
	}
	prep, err := r.cache.GetPrepared(ctx, ref, injectFormat, r.ttl)
	if err != nil {
		return "", nil, err
	}
	return ref, prep, nil
}
