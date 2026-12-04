//go:build linux

package ebpf

import (
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// The tc ledger (bpf/tc_ledger.h, spinningfactory/kloak#383): tc's record of
// the writes it patches across segments, records and retransmissions.

// ledgerIdleSweep is LEDGER_IDLE_SWEEP_NS: a ledger_conns entry (tests only:
// the controller's ledgers are in ledger_sk, freed with their sockets) no
// segment used for that long is deleted by the lifecycle sweep.
const ledgerIdleSweep = 60_000_000_000

// ledgerRecSweepGrace is LEDGER_REC_SWEEP_GRACE_NS: a ledger_recs entry
// that long past its expiry is deleted by the lifecycle sweep (a closed
// socket's: a live ledger frees its own). tc never uses a record past its
// expiry, so no BPF program can still hold a pointer to it by then.
const ledgerRecSweepGrace = 10_000_000_000

// sweepLedgerConns deletes the ledger_conns entries idle for longer than
// ledgerIdleSweep at monotonic time now (bpf_ktime_get_ns's clock), and
// returns how many it deleted. Each is looked up again right before its
// delete, and kept if a segment used it since the iteration saw it.
func sweepLedgerConns(conns *ebpf.Map, now uint64) (int, error) {
	if conns == nil {
		return 0, nil
	}
	idle := func(v *tlsuprobeLedgerConn) bool {
		return v.LastUsed != 0 && now > v.LastUsed && now-v.LastUsed > ledgerIdleSweep
	}
	var (
		key   tlsuprobeLedgerKey
		val   tlsuprobeLedgerConn
		stale []tlsuprobeLedgerKey
	)
	it := conns.Iterate()
	for it.Next(&key, &val) {
		if idle(&val) {
			stale = append(stale, key)
		}
	}
	if err := it.Err(); err != nil {
		return 0, fmt.Errorf("iterating ledger_conns: %w", err)
	}
	n := 0
	var errs []error
	for i := range stale {
		if err := conns.Lookup(&stale[i], &val); err != nil || !idle(&val) {
			continue
		}
		if err := conns.Delete(&stale[i]); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			errs = append(errs, err)
			continue
		}
		n++
	}
	return n, errors.Join(errs...)
}

// sweepLedgerRecs deletes the ledger_recs entries more than
// ledgerRecSweepGrace past their expiry at monotonic time now, and returns
// how many it deleted: those of sockets that closed (or whose ledger
// started over) before their records were acknowledged.
func sweepLedgerRecs(recs *ebpf.Map, now uint64) (int, error) {
	if recs == nil {
		return 0, nil
	}
	var (
		key   tlsuprobeLedgerRecKey
		val   tlsuprobeLedgerRec
		stale []tlsuprobeLedgerRecKey
	)
	it := recs.Iterate()
	for it.Next(&key, &val) {
		if now > val.ExpiresAt && now-val.ExpiresAt > ledgerRecSweepGrace {
			stale = append(stale, key)
		}
	}
	if err := it.Err(); err != nil {
		return 0, fmt.Errorf("iterating ledger_recs: %w", err)
	}
	n := 0
	var errs []error
	for i := range stale {
		if err := recs.Delete(&stale[i]); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			errs = append(errs, err)
			continue
		}
		n++
	}
	return n, errors.Join(errs...)
}

// monotonicNanos is bpf_ktime_get_ns's clock (CLOCK_MONOTONIC) now.
func monotonicNanos() (uint64, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0, err
	}
	return uint64(ts.Nano()), nil
}
