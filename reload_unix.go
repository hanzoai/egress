//go:build !windows

package egress

import (
	"os"
	"os/signal"
	"sync"
	"syscall"
)

// WatchPolicyReload registers a SIGHUP handler that atomically reloads
// s.cfg.PolicyFile whenever SIGHUP is received. New policies are fully parsed
// and validated before swapping via atomic.Pointer; on any error the previous
// policy stays active (fail-closed). Returns an idempotent stop function.
func (s *Server) WatchPolicyReload() func() {
	if s == nil || s.cfg.PolicyFile == "" {
		return func() {}
	}
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	done := make(chan struct{})
	var stopOnce sync.Once
	go func() {
		for {
			select {
			case <-done:
				return
			case <-ch:
				if err := s.ReloadPolicy(); err != nil {
					s.log.Error("policy reload failed; keeping previous policy",
						"policy_file", s.cfg.PolicyFile, "error", err.Error())
					continue
				}
				s.log.Info("policy reloaded",
					"policy_file", s.cfg.PolicyFile, "policy_routes", s.RouteCount())
			}
		}
	}()
	return func() {
		stopOnce.Do(func() {
			signal.Stop(ch)
			close(done)
		})
	}
}
