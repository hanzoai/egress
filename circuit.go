package egress

import (
	"context"
	"strings"
	"sync"
	"time"
)

const (
	// trip is how many calls in a row fail before a remote is refused.
	trip = 5
	// pause is how long a refused remote rests between the calls that ask
	// whether it answers again.
	pause = 5 * time.Second
	// most is how many remotes are remembered. A caller names the model, so
	// without it a caller decides how much this process holds.
	most = 1024
)

// remote is what fails as one: a model of a provider, or a policy route to a
// host. A provider that hangs on one model still answers for the rest.
type remote struct{ host, name string }

// outage is a run of failures with no answer between them.
type outage struct {
	failures int
	until    time.Time // no call before this, once failures reach trip
}

// circuits refuses calls to a remote that stopped answering, so an outage costs
// a caller a refusal and not a full deadline. A remote that answers has no entry.
//
// An entry changes in place and is never stored a second time: a map replaces a
// string key each time it is assigned, and the next name may lie in a buffer
// that a later request writes over.
type circuits struct {
	mu   sync.Mutex
	down map[remote]*outage
}

// rests reports whether r is refused at the moment, and uses up nothing. It
// turns a caller away before the call has cost anything; admit decides.
func (c *circuits) rests(r remote) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	o := c.down[r]
	return o != nil && o.failures >= trip && time.Now().Before(o.until)
}

// admit reports whether r may be called now. Ask it last, right before the call:
// while r is down one call per pause goes through to ask again, and a request
// refused for another reason must not be that one. The next waits for the clock
// and not for the outcome, because a caller may leave before there is one.
func (c *circuits) admit(r remote) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	o := c.down[r]
	if o == nil || o.failures < trip {
		return true
	}
	now := time.Now()
	if now.Before(o.until) {
		return false
	}
	o.until = now.Add(pause)
	return true
}

// report records how a call to r ended. ctx is the caller's own: one that left
// before the end has shown nothing about r.
func (c *circuits) report(ctx context.Context, r remote, err error) {
	if err != nil && ctx.Err() != nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err == nil {
		delete(c.down, r)
		return
	}
	o := c.down[r]
	if o == nil {
		if c.down == nil {
			c.down = map[remote]*outage{}
		}
		if len(c.down) >= most {
			for old := range c.down {
				delete(c.down, old)
				break
			}
		}
		o = new(outage)
		c.down[remote{strings.Clone(r.host), strings.Clone(r.name)}] = o
	}
	o.failures++
	if o.failures == trip {
		o.until = time.Now().Add(pause)
	}
}
