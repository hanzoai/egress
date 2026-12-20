//go:build windows

package egress

// WatchPolicyReload is a no-op on Windows where POSIX SIGHUP is unavailable.
// Callers on Windows may invoke ReloadPolicy or ReloadPolicyFile directly.
func (s *Server) WatchPolicyReload() func() {
	return func() {}
}
