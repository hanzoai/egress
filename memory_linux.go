// Copyright 2026 Hanzo AI, Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package egress

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// swapDisabled reports whether the Linux kernel has zero configured swap space
// (SwapTotal == 0 in /proc/meminfo and no active entries in /proc/swaps).
// Fail-closed: any read or parse error returns false so LockMemory still pins.
func swapDisabled() bool {
	meminfo, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return false
	}
	swaps, err := os.ReadFile("/proc/swaps")
	if err != nil {
		return false
	}
	return parseSwapDisabled(meminfo, swaps)
}

func parseSwapDisabled(meminfo, swaps []byte) bool {
	foundSwapTotal := false
	sc := bufio.NewScanner(bytes.NewReader(meminfo))
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "SwapTotal:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return false
		}
		kb, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil || kb != 0 {
			return false
		}
		foundSwapTotal = true
		break
	}
	if !foundSwapTotal {
		return false
	}
	// /proc/swaps has a single header line when no swap devices are active.
	lines := 0
	sc2 := bufio.NewScanner(bytes.NewReader(swaps))
	for sc2.Scan() {
		if strings.TrimSpace(sc2.Text()) != "" {
			lines++
		}
	}
	return lines == 1
}

// LockMemory pins every page this process has and every page it will get, so no
// provider key is ever written to swap.
//
// When the kernel has zero configured swap (SwapTotal == 0 and no active
// /proc/swaps entries, e.g. swapless microVMs), anonymous pages cannot be
// swapped to disk and calling mlockall(MCL_CURRENT|MCL_FUTURE) is skipped:
// Linux rejects madvise(MADV_DONTNEED) with EINVAL on VM_LOCKED VMAs, which
// breaks Go's heap scavenger and leaks gigabytes of freed Go spans.
//
// Failing here when swap IS enabled is fatal by design. "Best effort" would
// mean the guarantee this service is built on holds on some hosts and not
// others, with nothing to say which, and the operator finding out from a disk
// forensics report.
func LockMemory() error {
	if swapDisabled() {
		return nil
	}
	if err := unix.Mlockall(unix.MCL_CURRENT | unix.MCL_FUTURE); err != nil {
		return fmt.Errorf("lock memory: %w — a provider key would be swappable. "+
			"Grant the lock (LimitMEMLOCK=infinity in the unit, or CAP_IPC_LOCK) rather than "+
			"running without it", err)
	}
	return nil
}

// MemoryEncryption names the CPU's memory encryption, or "none".
//
// Locking keeps a key off the disk; it does nothing about the DRAM itself, which
// root on a live box, a DMA-capable port or a cold-boot attack still reaches.
// SEV-SNP and TDX close that, and this reports which is in force so a deployment
// can be held to it rather than assumed.
func MemoryEncryption() string {
	// The guest view: the kernel publishes what confidential computing is active.
	if b, err := os.ReadFile("/sys/kernel/coco/status"); err == nil {
		if s := strings.TrimSpace(string(b)); s != "" {
			return s
		}
	}
	if b, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		flags := string(b)
		switch {
		case strings.Contains(flags, "sev_snp"):
			return "sev-snp"
		case strings.Contains(flags, "tdx_guest"):
			return "tdx"
		}
	}
	return "none"
}
