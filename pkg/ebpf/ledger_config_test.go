package ebpf

import "testing"

// TestLedgerConfig: the budgets' defaults and ranges, as the controller's
// flags pass them.
func TestLedgerConfig(t *testing.T) {
	var zero LedgerConfig
	if err := zero.Validate(); err != nil {
		t.Fatalf("defaults: %v", err)
	}
	if got := zero.recEntries(); got != DefaultLedgerBytes/ledgerRecEntryBytes {
		t.Errorf("default records %d", got)
	}
	if got := zero.pendingEntries(); got != DefaultLedgerPendingWrites {
		t.Errorf("default pending writes %d", got)
	}
	for _, c := range []struct {
		cfg LedgerConfig
		ok  bool
	}{
		{LedgerConfig{Bytes: MinLedgerBytes, PendingWrites: MinLedgerPendingWrites}, true},
		{LedgerConfig{Bytes: MaxLedgerBytes, PendingWrites: MaxLedgerPendingWrites}, true},
		{LedgerConfig{Bytes: MinLedgerBytes - 1}, false},
		{LedgerConfig{PendingWrites: MinLedgerPendingWrites - 1}, false},
		{LedgerConfig{PendingWrites: MaxLedgerPendingWrites + 1}, false},
	} {
		if err := c.cfg.Validate(); (err == nil) != c.ok {
			t.Errorf("%+v: %v, want ok %v", c.cfg, err, c.ok)
		}
	}
	if got := (LedgerConfig{PendingWrites: 4096}).pendingEntries(); got != 4096 {
		t.Errorf("pending writes %d, want 4096", got)
	}
}
