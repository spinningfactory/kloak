package ebpf

import "fmt"

// The tc ledger's decided records (bpf/tc_ledger.h, ledger_recs,
// spinningfactory/kloak#383): a record of a TLS write that carries part of a
// placeholder, kept from the moment tc decides it until the peer acknowledges
// it (or 25 s later), so that its retransmissions are patched too.
//
// DefaultLedgerBytes holds 65,536 of them on a node: about 1,000 writes of a
// 1 MiB secret in flight at once (some 64 records each), or that many
// connections each with a smaller one. A record that finds the node's records
// full is refused: its placeholders go out as the application wrote them,
// counted in the ledger_refused_full counter.
const (
	DefaultLedgerBytes = 16 << 20
	MinLedgerBytes     = 1 << 20
	MaxLedgerBytes     = 1 << 30
)

// ledgerRecEntryBytes is about what one ledger_recs entry takes in the
// kernel: the 48-byte element header (struct htab_elem on a 64-bit kernel),
// the 16-byte key and the 152-byte struct ledger_rec, which the BPF memory
// allocator serves from its 256-byte size class (BPF_F_NO_PREALLOC: only
// records in flight take memory).
const ledgerRecEntryBytes = 256

// The writes the tcp_sendmsg kprobe published and tc has not adopted yet
// (bpf/ledger_types.h, ledger_pending, kloak#383): everything a connection's
// socket holds back, until tc sees the write's first segment. A long
// placeholder written in small writes (Go's HTTP/1.1 client writes headers 4
// KiB at a time) is hundreds of them on a connection whose congestion
// window or send buffer holds it back. A write that finds the node's pool
// full is not published, nor the rest of a placeholder it cuts: they go out
// as the application wrote them, counted in the ledger_pending_full and
// ledger_pending_cont events.
//
// DefaultLedgerPendingWrites is some 16 connections each with a 4 MiB send
// buffer (Linux's default tcp_wmem maximum) of 4 KiB writes, or about 160 new
// connections each sending a 1 MiB header that way at once.
const (
	DefaultLedgerPendingWrites = 16384
	MinLedgerPendingWrites     = 1024
	MaxLedgerPendingWrites     = 1 << 20
)

// LedgerPendingEntryBytes is about what one pending write takes in the
// kernel, reserved at load (the maps are preallocated): its ledger_pending
// entry (the 48-byte element header, the 48-byte key and the 208-byte
// struct ledger_slot), and its xor_pending entry, sized by the same budget
// (the 48-byte header, the 24-byte struct xor_pending_key and the 264-byte
// struct xor_pending_val).
const LedgerPendingEntryBytes = 304 + 336

// LedgerConfig sizes the tc ledger. The zero value is the defaults.
type LedgerConfig struct {
	// Bytes is the kernel memory the node's decided records may take (see
	// DefaultLedgerBytes); 0: the default. A controller started with another
	// budget than the one that loaded the pinned data plane loads it again
	// (the pinned map is not adopted).
	Bytes int64
	// PendingWrites is how many published writes the node keeps for tc
	// (see DefaultLedgerPendingWrites), and how many staged writes it keeps
	// for their sends (xor_pending); 0: the default. Like Bytes, a
	// change loads the data plane again.
	PendingWrites uint32
}

// Validate checks the budgets.
func (c LedgerConfig) Validate() error {
	if b := c.bytes(); b < MinLedgerBytes || b > MaxLedgerBytes {
		return fmt.Errorf("tc ledger budget %d bytes is out of range [%d, %d]", b, MinLedgerBytes, MaxLedgerBytes)
	}
	if n := c.pendingEntries(); n < MinLedgerPendingWrites || n > MaxLedgerPendingWrites {
		return fmt.Errorf("tc ledger pending writes %d is out of range [%d, %d]", n, MinLedgerPendingWrites, MaxLedgerPendingWrites)
	}
	return nil
}

// pendingEntries is ledger_pending's max_entries (Validate first).
func (c LedgerConfig) pendingEntries() uint32 {
	if c.PendingWrites == 0 {
		return DefaultLedgerPendingWrites
	}
	return c.PendingWrites
}

func (c LedgerConfig) bytes() int64 {
	if c.Bytes == 0 {
		return DefaultLedgerBytes
	}
	return c.Bytes
}

// recEntries is ledger_recs' max_entries for the budget (Validate first).
func (c LedgerConfig) recEntries() uint32 {
	return uint32(c.bytes() / ledgerRecEntryBytes)
}
