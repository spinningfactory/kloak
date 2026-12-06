//go:build linux

package ebpf

// Memory-BIO writes cut into several TLS records (Node.js, Bun;
// spinningfactory/kloak#383): the tc ledger finds a write the library encrypted
// into a buffer the application sent later, by its records' lengths from a
// candidate anchor (framed: the slot's frag), or follows it from its exact
// place in the TLS stream (anchored), and decides each of its records all or
// nothing, retransmissions included.

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"testing"
)

const ledgerSlotAnchored = 2 // LEDGER_SLOT_ANCHORED

// membioSlot marks a published write as a memory-BIO one: framed by frag
// from the candidate anchor at stream offset at, or anchored there.
func membioSlot(s *ledgerStream, id uint64, at int, anchored bool, frag uint16) func(*tlsuprobeLedgerSlot) {
	return func(sl *tlsuprobeLedgerSlot) {
		sl.Flags = ledgerSlotMembio
		if anchored {
			sl.Flags |= ledgerSlotAnchored
		} else {
			sl.Frag = frag
		}
		sl.MembioId = id
		sl.WriteSeq = s.base + uint32(at)
	}
}

func ledgerVersionIndex(tls12 bool) int {
	if tls12 {
		return 1
	}
	return 0
}

// membioRecs is the library's cut of a write of n bytes into records of
// frag bytes, the last the rest.
func membioRecs(n, frag int) []int {
	var r []int
	for ; n > frag; n -= frag {
		r = append(r, frag)
	}
	return append(r, n)
}

// TestTCLedgerMemoryBIOMultiRecord: a memory-BIO write of two and of three or
// more records, TLS 1.2 and 1.3, framed from a candidate anchor (records of
// other writes before it, one of the write's last record's length among
// them) and anchored (a KeyUpdate the library wrote first at the anchor):
// patched whatever the segments' cuts, retransmissions of every record
// (the second's in particular) re-patched as decided.
func TestTCLedgerMemoryBIOMultiRecord(t *testing.T) {
	f := newLedgerFixture(t)
	id := uint64(0x5151_0000_0000)
	for _, v := range ledgerVersions {
		for _, w := range []struct {
			name     string
			prefix   []int // before the anchor's first record (framed) / the KeyUpdate (anchored)
			write    []int
			frag     uint16
			anchored bool
			refs     [][3]int
		}{
			// Node's 8 KiB JWT case: ~24.6 KB written at once, 16384 + the rest;
			// a placeholder across the records' boundary.
			{"framed-2", []int{700, 8216}, membioRecs(24600, 16384), 16384, false,
				[][3]int{{40, 8200, 0}, {8300, 8000, 0}, {16380, 8200, 0}}},
			{"framed-4", []int{50, 1000}, membioRecs(13000, 4096), 4096, false,
				[][3]int{{100, 40, 0}, {4000, 4500, 0}, {12900, 99, 0}}},
			{"anchored-2", []int{300, foreignRec(5)}, membioRecs(20000, 16384), 0, true,
				[][3]int{{16000, 3000, 0}}},
			{"anchored-3", []int{foreignRec(5)}, []int{16384, 16384, 600}, 0, true,
				[][3]int{{10, 33000, 0}, {33300, 60, 0}}},
		} {
			t.Run(v.name+"/"+w.name, func(t *testing.T) {
				rng := rand.New(rand.NewPCG(383, 31))
				s := newLedgerStream(t, rng, v.tls12, 0xFFFFF000, w.prefix, w.write, []int{500}, w.refs)
				// The candidate anchor is the stream's start (a send that holds
				// other writes' records first); the exact one the KeyUpdate.
				at := 0
				if w.anchored {
					at = s.recs[len(w.prefix)-1].off
				}
				for k := 0; k < 4; k++ {
					id++
					c := f.conn(t, s)
					c.publish(t, membioSlot(s, id, at, w.anchored, w.frag))
					var cuts []int
					if k == 0 { // MSS segments
						for x := 1448; x < len(s.stream); x += 1448 {
							cuts = append(cuts, x)
						}
					} else {
						for x := 1 + rng.IntN(ledgerMaxSeg); x < len(s.stream); x += 1 + rng.IntN(ledgerMaxSeg) {
							cuts = append(cuts, x)
						}
					}
					c.cuts(t, cuts...)
					// The second record of the write sent again, whole and in
					// pieces, then random ranges.
					r := s.recs[len(w.prefix)+1]
					for off := r.off; off < r.off+5+r.recLen; off += ledgerMaxSeg {
						c.sendExact(t, off, min(ledgerMaxSeg, r.off+5+r.recLen-off))
					}
					for j := 0; j < 50; j++ {
						off := rng.IntN(len(s.stream))
						c.sendExact(t, off, 1+rng.IntN(min(len(s.stream)-off, ledgerMaxSeg)))
					}
				}
			})
		}
	}
}

// TestTCLedgerMemoryBIOSecondConnection: a memory-BIO write the kprobe could
// not bind to its connection is published on every connection of the
// process; another connection whose next records have the same lengths
// (identical requests on two pooled connections) does not get it once the
// first decided it, and a write decided nowhere yet goes to the first
// connection whose records fit, never to two.
func TestTCLedgerMemoryBIOSecondConnection(t *testing.T) {
	f := newLedgerFixture(t)
	for _, v := range ledgerVersions {
		t.Run(v.name, func(t *testing.T) {
			rng := rand.New(rand.NewPCG(383, 32))
			s := newLedgerStream(t, rng, v.tls12, 70000, []int{80}, membioRecs(20000, 16384), []int{40},
				[][3]int{{16300, 200, 0}})
			slot := membioSlot(s, 0x5252_0000_0001+uint64(ledgerVersionIndex(v.tls12)), 0, false, 16384)
			a, b := f.conn(t, s), f.conn(t, s)
			a.publish(t, slot)
			b.publish(t, slot)
			taken := ledgerCounter(t, f.objs, "ledger_membio_taken")
			// Interleaved: a's first segment, then all of b, then the rest of a.
			a.sendExact(t, 0, 1448)
			for off := 0; off < len(s.stream); off += 1448 {
				b.send(t, off, min(1448, len(s.stream)-off))
			}
			for off := 1448; off < len(s.stream); off += 1448 {
				a.sendExact(t, off, min(1448, len(s.stream)-off))
			}
			a.done(t)
			if !bytes.Equal(b.rx, s.stream) {
				t.Error("the memory-BIO write was patched on the second connection too")
			}
			if ledgerCounter(t, f.objs, "ledger_membio_taken") == taken {
				t.Error("ledger_membio_taken not counted")
			}
		})
	}
}

// TestTCLedgerMemoryBIOFragMismatch: records that are not the cut the
// library's record size gives fail closed and are counted: a later record of
// another length ends the write (its records decided before it stay
// patched, the rest go out as written: ledger_membio_misfit), and with no
// first record of the expected length nothing is patched.
func TestTCLedgerMemoryBIOFragMismatch(t *testing.T) {
	f := newLedgerFixture(t)
	for i, c := range []struct {
		name    string
		write   []int
		frag    uint16
		refs    [][3]int
		patched []bool // per record of the write
		misfit  bool
	}{
		{"short second record", []int{4096, 1000, 3000}, 4096, [][3]int{{100, 50, 0}, {7000, 60, 0}},
			[]bool{true, false, false}, true},
		{"KeyUpdate between", []int{4096, foreignRec(5), 3000}, 4096, [][3]int{{100, 50, 0}, {5000, 60, 0}},
			[]bool{true, false, false}, true},
		{"record size not the library's", []int{2048, 2048, 2048}, 4096, [][3]int{{100, 50, 0}},
			[]bool{false, false, false}, false},
		{"frag unknown, two records", []int{4096, 1000}, 0, [][3]int{{100, 50, 0}},
			[]bool{false, false}, false},
	} {
		for _, v := range ledgerVersions {
			t.Run(fmt.Sprintf("%s/%s", c.name, v.name), func(t *testing.T) {
				rng := rand.New(rand.NewPCG(383, 33))
				s := newLedgerStream(t, rng, v.tls12, 9000, []int{200}, c.write, []int{100}, c.refs)
				cn := f.conn(t, s)
				cn.publish(t, membioSlot(s, 0x5353_0000_0000+uint64(i*2+ledgerVersionIndex(v.tls12)), 0, false, c.frag))
				misfit := ledgerCounter(t, f.objs, "ledger_membio_misfit")
				cn.sendAll(t, 1000)
				if got := ledgerCounter(t, f.objs, "ledger_membio_misfit") - misfit; (got == 1) != c.misfit {
					t.Errorf("ledger_membio_misfit +%d", got)
				}
				// recs: the prefix record, then the write's list.
				cn.recordsAs(t, func(i int) bool { return i >= 1 && i <= len(c.patched) && c.patched[i-1] })
			})
		}
	}
}
