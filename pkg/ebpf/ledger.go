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

// ledgerPendingOrphanAge: a ledger_pending slot this old whose connection's
// inbox is gone, or counts another epoch, is one tc never asks for (its
// socket closed and the LRU evicted the inbox, or the inbox started over).
// Younger, it may be a write whose inbox update has not landed yet (the
// kprobe inserts the slot first).
const ledgerPendingOrphanAge = 10_000_000_000

// ledgerPendingMaxAge: a slot this old is deleted whatever its inbox says
// (a socket that closed with writes it never sent, its inbox not evicted
// yet). A live connection's write waits in the pool as long as its socket
// holds it back, and tc adopts it then if its secrets' generations are
// still current (ledger_refs_current): minutes only on a stalled peer.
const ledgerPendingMaxAge = 300_000_000_000

// xorPendingMaxAge: an xor_pending entry staged this long ago is a write no
// send took, and none will: its Write failed before sending, its socket
// closed, its process exited, or (a memory BIO's) it expired at
// XOR_PENDING_TTL_NS. The kprobe deletes the entries it takes, and the next
// write of the same key replaces one, but a Go write is keyed by goroutine
// (xor_pending_key.g), so a failed write's entry is not replaced by the
// Conn's next write. As long as ledgerPendingMaxAge lets a published write
// wait for its stalled peer: a Write blocked behind it for the Conn's lock
// sends no sooner.
const xorPendingMaxAge = ledgerPendingMaxAge

// sweepXorPending deletes the xor_pending entries staged more than
// xorPendingMaxAge before monotonic time now, and returns how many it
// deleted. Each is looked up again right before its delete, and kept if a
// write replaced it since the iteration saw it.
func sweepXorPending(pending *ebpf.Map, now uint64) (int, error) {
	if pending == nil {
		return 0, nil
	}
	old := func(v *tlsuprobeXorPendingVal) bool {
		return now > v.CreatedAt && now-v.CreatedAt > xorPendingMaxAge
	}
	var (
		key   tlsuprobeXorPendingKey
		val   tlsuprobeXorPendingVal
		stale []tlsuprobeXorPendingKey
	)
	it := pending.Iterate()
	for it.Next(&key, &val) {
		if old(&val) {
			stale = append(stale, key)
		}
	}
	if err := it.Err(); err != nil {
		return 0, fmt.Errorf("iterating xor_pending: %w", err)
	}
	n := 0
	var errs []error
	for i := range stale {
		if err := pending.Lookup(&stale[i], &val); err != nil || !old(&val) {
			continue
		}
		if err := pending.Delete(&stale[i]); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			errs = append(errs, err)
			continue
		}
		n++
	}
	return n, errors.Join(errs...)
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

// sweepLedgerPending deletes the ledger_pending slots tc will not adopt (see
// ledgerPendingOrphanAge, ledgerPendingMaxAge) at monotonic time now, and
// returns how many it deleted. tc may be copying one as it is deleted: the
// slot's checksum is keyed by its place in the pool, so a copy of the
// element reused for another write does not pass for it
// (bpf/ledger_types.h).
func sweepLedgerPending(pending, inbox *ebpf.Map, now uint64) (int, error) {
	if pending == nil || inbox == nil {
		return 0, nil
	}
	var (
		key   tlsuprobeLedgerPendingKey
		val   tlsuprobeLedgerSlot
		in    tlsuprobeLedgerInbox
		stale []tlsuprobeLedgerPendingKey
	)
	it := pending.Iterate()
	for it.Next(&key, &val) {
		age := uint64(0)
		if now > val.CreatedAt {
			age = now - val.CreatedAt
		}
		switch {
		case age > ledgerPendingMaxAge:
		case age > ledgerPendingOrphanAge:
			if err := inbox.Lookup(&key.Conn, &in); err == nil && in.Epoch == key.Epoch {
				continue // its connection's: tc adopts it when its records leave
			}
		default:
			continue
		}
		stale = append(stale, key)
	}
	if err := it.Err(); err != nil {
		return 0, fmt.Errorf("iterating ledger_pending: %w", err)
	}
	n := 0
	var errs []error
	for i := range stale {
		if err := pending.Delete(&stale[i]); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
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
