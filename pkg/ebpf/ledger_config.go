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

// LedgerConfig sizes the tc ledger. The zero value is the defaults.
type LedgerConfig struct {
	// Bytes is the kernel memory the node's decided records may take (see
	// DefaultLedgerBytes); 0: the default. A controller started with another
	// budget than the one that loaded the pinned data plane loads it again
	// (the pinned map is not adopted).
	Bytes int64
}

// Validate checks the budget.
func (c LedgerConfig) Validate() error {
	if b := c.bytes(); b < MinLedgerBytes || b > MaxLedgerBytes {
		return fmt.Errorf("tc ledger budget %d bytes is out of range [%d, %d]", b, MinLedgerBytes, MaxLedgerBytes)
	}
	return nil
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
