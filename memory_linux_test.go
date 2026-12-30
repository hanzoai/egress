//go:build linux

package egress

import "testing"

func TestParseSwapDisabled(t *testing.T) {
	hdr := []byte("Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n")
	active := append(append([]byte{}, hdr...), []byte("/dev/zram0 partition 4194300 0 100\n")...)

	if !parseSwapDisabled([]byte("MemTotal: 20498604 kB\nSwapTotal:             0 kB\n"), hdr) {
		t.Fatal("expected swapDisabled=true when SwapTotal==0 and no /proc/swaps entries")
	}
	if parseSwapDisabled([]byte("SwapTotal: 4194304 kB\n"), hdr) {
		t.Fatal("expected swapDisabled=false when SwapTotal > 0")
	}
	if parseSwapDisabled([]byte("SwapTotal: 0 kB\n"), active) {
		t.Fatal("expected swapDisabled=false when /proc/swaps has active device")
	}
	if parseSwapDisabled([]byte("MemTotal: 20498604 kB\n"), hdr) {
		t.Fatal("expected fail-closed false when SwapTotal line missing")
	}
	if parseSwapDisabled([]byte("SwapTotal: 0 kB\n"), nil) {
		t.Fatal("expected fail-closed false when /proc/swaps empty")
	}
}
