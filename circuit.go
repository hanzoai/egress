package egress

import (
	"context"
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

// remote is what fails as one: a model of a provider, or a host that has none.
// A provider that hangs on one model still answers for the rest.
type remote struct{ provider, model string }

// outage is a run of failures with no answer between them.
type outage struct {
	failures int
	until    time.Time // no call before this, once failures reach trip
}

// circuits refuses calls to a remote that stopped answering, so an outage costs
// a caller a refusal and not a full deadline. A remote that answers has no entry.
type circuits struct {
	mu   sync.Mutex
	down map[remote]outage
}

// admit reports whether r may be called now. While r is down one call per pause
// goes through to ask again. The next one waits for the clock and not for that
// call's outcome: a caller may leave before there is one.
func (c *circuits) admit(r remote) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	o := c.down[r]
	if o.failures < trip {
		return true
	}
	now := time.Now()
	if now.Before(o.until) {
		return false
	}
	o.until = now.Add(pause)
	c.down[r] = o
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
	o, known := c.down[r]
	if c.down == nil || !known && len(c.down) >= most {
		c.down = map[remote]outage{}
	}
	o.failures++
	if o.failures == trip {
		o.until = time.Now().Add(pause)
	}
	c.down[r] = o
}
