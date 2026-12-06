//go:build linux

package ebpf

import (
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	"github.com/spinningfactory/kloak/pkg/logging"
)

// The tc ledger (bpf/tc_ledger.h, spinningfactory/kloak#383): tc's record of
// the writes it patches across segments, records and retransmissions.

// ledgerCounterNames maps a ledger_counters index to its name (must match the
// LDG_* enum in bpf/tc_ledger.h).
var ledgerCounterNames = []string{
	"ledger_enter",
	"ledger_adopted", "ledger_slot_lost", "ledger_slot_torn", "ledger_slot_expired", "ledger_slot_bad",
	"ledger_write_retry", "ledger_writes_full", "ledger_create_fail",
	"ledger_busy_drop", "ledger_stale_owner", "ledger_cookie_reset",
	"ledger_hdr_wait_drop", "ledger_lost_stall", "ledger_lost_invalid", "ledger_lost_conflict",
	"ledger_version_unknown", "ledger_write_expired", "ledger_lost_misfit",
	"ledger_membio_no_match", "ledger_membio_taken",
	"ledger_decided", "ledger_refused_late", "ledger_refused_ghash", "ledger_refused_full",
	"ledger_refused_window", "ledger_refused_taint", "ledger_budget_drop",
	"ledger_tailcall_fail", "ledger_resume_lost",
	"ledger_patched_range", "ledger_patched_tag",
	"ledger_chunk_missing", "ledger_pull_fail", "ledger_skb_fail",
	"ledger_freed_acked", "ledger_freed_expired", "ledger_rec_gone", "ledger_apply_budget_drop",
	"ledger_chain_busy", "ledger_chain_lost", "ledger_stale_chain",
}

// ledgerIdleSweep is LEDGER_IDLE_SWEEP_NS: a ledger_conns entry (tests only:
// the controller's ledgers are in ledger_sk, freed with their sockets) no
// segment used for that long is deleted by the lifecycle sweep.
const ledgerIdleSweep = 60_000_000_000

// ledgerRecSweepGrace is LEDGER_REC_SWEEP_GRACE_NS: a ledger_recs entry
// that long past its expiry is deleted by the lifecycle sweep (a closed
// socket's: a live ledger frees its own). tc never uses a record past its
// expiry, so no BPF program can still hold a pointer to it by then.
const ledgerRecSweepGrace = 10_000_000_000

// dumpLedgerCounters logs the non-zero ledger counters.
func (m *TLSUprobeManager) dumpLedgerCounters() {
	if m.objs.LedgerCounters == nil {
		return
	}
	for i, name := range ledgerCounterNames {
		var vals []uint64
		if err := m.objs.LedgerCounters.Lookup(uint32(i), &vals); err != nil {
			continue
		}
		var total uint64
		for _, v := range vals {
			total += v
		}
		if total > 0 {
			logging.Tracew(m.log, "eBPF ledger counter", "name", name, "count", total)
		}
	}
}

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
