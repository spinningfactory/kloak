//go:build linux

package ebpf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	ciliumebpf "github.com/cilium/ebpf"
)

// The kprobe's side of the pending writes (bpf/ledger_types.h, "Pending
// writes"; tls_uprobe.c, ledger_publish), for the tests: a connection's
// ledger_inbox entry numbers its writes, each one a slot in the node-wide
// ledger_pending under (connection, epoch, seq).

// pendingView is a connection's published writes: its inbox, and the slots
// it counts still in the pool, by seq (Slot[s] holds seq s, Slot[0] is
// empty; a seq tc adopted, or never published, is zero).
type pendingView struct {
	tlsuprobeLedgerInbox
	Slot []tlsuprobeLedgerSlot
}

// fnvWords is ledger_fnv (bpf/ledger_types.h): FNV-1a over the 8-byte
// words of b, from h.
func fnvWords(h uint64, b []byte) uint64 {
	for i := 0; i+8 <= len(b); i += 8 {
		h = (h ^ binary.NativeEndian.Uint64(b[i:])) * 0x100000001b3
	}
	return h
}

const fnvOffset = 0xcbf29ce484222325

func structBytes(t *testing.T, v any) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.NativeEndian, v); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// pendingCsum is ledger_pending_csum: the slot's checksum, keyed by its
// place in the pool.
func pendingCsum(t *testing.T, pk tlsuprobeLedgerPendingKey, sl *tlsuprobeLedgerSlot) uint64 {
	t.Helper()
	k := structBytes(t, pk)
	if len(k) != 48 {
		t.Fatalf("ledger_pending_key is %d bytes, want 48", len(k))
	}
	b := structBytes(t, sl)
	if len(b) != 160 {
		t.Fatalf("ledger_slot is %d bytes, want 160", len(b))
	}
	return fnvWords(fnvWords(fnvOffset, k), b[:len(b)-8])
}

// inboxCsum is ledger_inbox_csum.
func inboxCsum(t *testing.T, in *tlsuprobeLedgerInbox) uint64 {
	t.Helper()
	b := structBytes(t, in)
	if len(b) != 80 {
		t.Fatalf("ledger_inbox is %d bytes, want 80", len(b))
	}
	return fnvWords(fnvOffset, b[:len(b)-8])
}

// storeInbox stores the inbox in, its checksum computed.
func storeInbox(t *testing.T, objs *tlsuprobeObjects, key tlsuprobeLedgerKey, in *tlsuprobeLedgerInbox) {
	t.Helper()
	in.Csum = inboxCsum(t, in)
	if err := objs.LedgerInbox.Update(&key, in, ciliumebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
}

// publishPending publishes sl as the kprobe does: in the pool under the
// inbox's next seq (seq and checksum set), then the inbox, counting it.
// A missing inbox is created with epoch 0x383 and cookie (0: not checked;
// BPF_PROG_RUN gives each run a socket of its own).
func publishPending(t *testing.T, objs *tlsuprobeObjects, key tlsuprobeLedgerKey, cookie uint64, sl tlsuprobeLedgerSlot) tlsuprobeLedgerSlot {
	t.Helper()
	var in tlsuprobeLedgerInbox
	err := objs.LedgerInbox.Lookup(&key, &in)
	if errors.Is(err, ciliumebpf.ErrKeyNotExist) {
		in = tlsuprobeLedgerInbox{Epoch: 0x383, NextSeq: 1, Cookie: cookie}
	} else if err != nil {
		t.Fatal(err)
	}
	sl.Seq = in.NextSeq
	pk := tlsuprobeLedgerPendingKey{Conn: key, Epoch: in.Epoch, Seq: sl.Seq}
	sl.Csum = pendingCsum(t, pk, &sl)
	if err := objs.LedgerPending.Update(&pk, &sl, ciliumebpf.UpdateNoExist); err != nil {
		t.Fatal(err)
	}
	in.NextSeq++
	storeInbox(t, objs, key, &in)
	return sl
}

// readPending returns key's published writes, and whether it has an inbox.
func readPending(t *testing.T, objs *tlsuprobeObjects, key tlsuprobeLedgerKey) (pendingView, bool) {
	t.Helper()
	var v pendingView
	err := objs.LedgerInbox.Lookup(&key, &v.tlsuprobeLedgerInbox)
	if errors.Is(err, ciliumebpf.ErrKeyNotExist) {
		return v, false
	} else if err != nil {
		t.Fatal(err)
	}
	if v.NextSeq > 1<<16 {
		t.Fatalf("inbox next_seq %d", v.NextSeq)
	}
	v.Slot = make([]tlsuprobeLedgerSlot, max(v.NextSeq, 1))
	for s := uint64(1); s < v.NextSeq; s++ {
		pk := tlsuprobeLedgerPendingKey{Conn: key, Epoch: v.Epoch, Seq: s}
		err := objs.LedgerPending.Lookup(&pk, &v.Slot[s])
		if err != nil && !errors.Is(err, ciliumebpf.ErrKeyNotExist) {
			t.Fatal(err)
		}
	}
	return v, true
}

// slotCsumOK reports whether v's slot s carries its keyed checksum.
func (v *pendingView) slotCsumOK(t *testing.T, key tlsuprobeLedgerKey, s int) bool {
	t.Helper()
	pk := tlsuprobeLedgerPendingKey{Conn: key, Epoch: v.Epoch, Seq: uint64(s)}
	return v.Slot[s].Csum == pendingCsum(t, pk, &v.Slot[s])
}

// deletePending deletes key's inbox and the slots it counts.
func deletePending(objs *tlsuprobeObjects, key tlsuprobeLedgerKey) {
	var in tlsuprobeLedgerInbox
	if objs.LedgerInbox.Lookup(&key, &in) == nil && in.NextSeq < 1<<16 {
		for s := uint64(1); s < in.NextSeq; s++ {
			pk := tlsuprobeLedgerPendingKey{Conn: key, Epoch: in.Epoch, Seq: s}
			_ = objs.LedgerPending.Delete(&pk)
		}
	}
	_ = objs.LedgerInbox.Delete(&key)
}
