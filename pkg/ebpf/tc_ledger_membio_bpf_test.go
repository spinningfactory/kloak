//go:build linux

package ebpf

// Memory-BIO writes cut into several TLS records (Node.js, Bun;
// spinningfactory/kloak#383): the tc ledger follows a write the library
// encrypted into a buffer the application sent later from its exact place in
// the TLS stream (OpenSSL: its BIO's byte count; BoringSSL: its connection's
// record count, with the slot's frag: each record exactly of the cut's
// length), and decides each of its records all or nothing, retransmissions
// included. A write with no exact place is never followed.

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"testing"
)

const ledgerSlotAnchored = 2 // LEDGER_SLOT_ANCHORED

// membioSlot marks a published write as a memory-BIO one anchored at stream
// offset at: placed by its connection's record count when frag is set
// (BoringSSL), by its BIO's byte count otherwise (OpenSSL).
func membioSlot(s *ledgerStream, id uint64, at int, frag uint16) func(*tlsuprobeLedgerSlot) {
	return func(sl *tlsuprobeLedgerSlot) {
		sl.Flags = ledgerSlotMembio | ledgerSlotAnchored
		sl.Frag = frag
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
// more records, TLS 1.2 and 1.3, placed by its connection's record count
// (records of other writes before it, one of the write's last record's
// length among them) and by its BIO's byte count (a KeyUpdate the library
// wrote first at the anchor): patched whatever the segments' cuts,
// retransmissions of every record (the second's in particular) re-patched
// as decided.
func TestTCLedgerMemoryBIOMultiRecord(t *testing.T) {
	f := newLedgerFixture(t)
	id := uint64(0x5151_0000_0000)
	for _, v := range ledgerVersions {
		for _, w := range []struct {
			name   string
			prefix []int // before the write's first record (counted) / the KeyUpdate (BIO count)
			write  []int
			frag   uint16 // 0: placed by the BIO's byte count, at the KeyUpdate
			refs   [][3]int
		}{
			// Bun's 8 KiB JWT case: ~24.6 KB, 16384 + the rest, a placeholder
			// across the records' boundary; other writes' records first.
			{"counted-2", []int{700, 8216}, membioRecs(24600, 16384), 16384,
				[][3]int{{40, 8200, 0}, {8300, 8000, 0}, {16380, 8200, 0}}},
			{"counted-4", []int{50, 1000}, membioRecs(13000, 4096), 4096,
				[][3]int{{100, 40, 0}, {4000, 4500, 0}, {12900, 99, 0}}},
			{"bio-count-2", []int{300, foreignRec(5)}, membioRecs(20000, 16384), 0,
				[][3]int{{16000, 3000, 0}}},
			{"bio-count-3", []int{foreignRec(5)}, []int{16384, 16384, 600}, 0,
				[][3]int{{10, 33000, 0}, {33300, 60, 0}}},
		} {
			t.Run(v.name+"/"+w.name, func(t *testing.T) {
				rng := rand.New(rand.NewPCG(383, 31))
				s := newLedgerStream(t, rng, v.tls12, 0xFFFFF000, w.prefix, w.write, []int{500}, w.refs)
				// A counted write's place is its first record; the BIO's
				// byte count's is the library's output at the write's start,
				// the KeyUpdate.
				at := s.writeOff
				if w.frag == 0 {
					at = s.recs[len(w.prefix)-1].off
				}
				for k := 0; k < 4; k++ {
					id++
					c := f.conn(t, s)
					c.publish(t, membioSlot(s, id, at, w.frag))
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

// TestTCLedgerMemoryBIOSecondConnection: a memory-BIO write is decided on
// one connection only. The kprobe publishes it on its own connection (its
// ClientHello random), but a write published again on another (a socket
// address reused) is not decided there once the first decided it.
func TestTCLedgerMemoryBIOSecondConnection(t *testing.T) {
	f := newLedgerFixture(t)
	for _, v := range ledgerVersions {
		t.Run(v.name, func(t *testing.T) {
			rng := rand.New(rand.NewPCG(383, 32))
			s := newLedgerStream(t, rng, v.tls12, 70000, []int{80}, membioRecs(20000, 16384), []int{40},
				[][3]int{{16300, 200, 0}})
			slot := membioSlot(s, 0x5252_0000_0001+uint64(ledgerVersionIndex(v.tls12)), s.writeOff, 16384)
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

// TestTCLedgerMemoryBIOFragMismatch: records at a counted write's place that
// are not the cut its record count gives fail closed and are counted
// (ledger_membio_misfit): a later record of another length ends the write
// (its records decided before it stay patched, the rest go out as
// written), and a first record not of the expected length, or another
// write's record at the place (a count that was not the stream's), leaves
// the whole write as written.
func TestTCLedgerMemoryBIOFragMismatch(t *testing.T) {
	f := newLedgerFixture(t)
	for i, c := range []struct {
		name    string
		write   []int
		frag    uint16
		refs    [][3]int
		patched []bool // per record of the write
		early   bool   // placed at the record before it (another write's)
	}{
		{"short second record", []int{4096, 1000, 3000}, 4096, [][3]int{{100, 50, 0}, {7000, 60, 0}},
			[]bool{true, false, false}, false},
		{"KeyUpdate between", []int{4096, foreignRec(5), 3000}, 4096, [][3]int{{100, 50, 0}, {5000, 60, 0}},
			[]bool{true, false, false}, false},
		{"record size not the library's", []int{2048, 2048, 2048}, 4096, [][3]int{{100, 50, 0}},
			[]bool{false, false, false}, false},
		{"another write's record at the place", []int{4096, 1000}, 4096, [][3]int{{100, 50, 0}},
			[]bool{false, false}, true},
	} {
		for _, v := range ledgerVersions {
			t.Run(fmt.Sprintf("%s/%s", c.name, v.name), func(t *testing.T) {
				rng := rand.New(rand.NewPCG(383, 33))
				s := newLedgerStream(t, rng, v.tls12, 9000, []int{200}, c.write, []int{100}, c.refs)
				cn := f.conn(t, s)
				at := s.writeOff
				if c.early {
					at = s.recs[0].off
				}
				cn.publish(t, membioSlot(s, 0x5353_0000_0000+uint64(i*2+ledgerVersionIndex(v.tls12)), at, c.frag))
				misfit := ledgerCounter(t, f.objs, "ledger_membio_misfit")
				cn.sendAll(t, 1000)
				if got := ledgerCounter(t, f.objs, "ledger_membio_misfit") - misfit; got != 1 {
					t.Errorf("ledger_membio_misfit +%d, want +1", got)
				}
				// recs: the prefix record, then the write's list.
				cn.recordsAs(t, func(i int) bool { return i >= 1 && i <= len(c.patched) && c.patched[i-1] })
			})
		}
	}
}

// TestTCLedgerMemoryBIOEarlierWrite reproduces the silent corruption of the
// candidate anchor kloak#383 removed: Bun cuts a body into writes of
// max_send_fragment bytes and sends them in one tcp_sendmsg, the first
// without a placeholder. The kprobe published the second write's references
// at the send's start (its candidate anchor), and tc took the first
// application_data record of the write's length from there: the first
// write's, patched at the second's offsets under a valid tag. A memory-BIO
// slot with no exact place is not followed now (nothing patched,
// ledger_membio_misfit), and the place the record count gives the second
// write (after the first's ciphertext) patches the second write only.
func TestTCLedgerMemoryBIOEarlierWrite(t *testing.T) {
	f := newLedgerFixture(t)
	for _, v := range ledgerVersions {
		for _, exact := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/exact=%v", v.name, exact), func(t *testing.T) {
				rng := rand.New(rand.NewPCG(383, 34))
				// One send: the first write's record (no placeholder), then the
				// second's, both of 16384 bytes.
				s := newLedgerStream(t, rng, v.tls12, 0x7000_0000, []int{16384}, []int{16384}, []int{60},
					[][3]int{{100, 50, 0}, {9000, 300, 0}})
				id := 0x5454_0000_0000 + uint64(ledgerVersionIndex(v.tls12)*2)
				cn := f.conn(t, s)
				misfit := ledgerCounter(t, f.objs, "ledger_membio_misfit")
				if exact {
					cn.publish(t, membioSlot(s, id+1, s.writeOff, 16384))
				} else {
					// As the kprobe published it before: the send's start, the
					// write's record size, no exact place.
					cn.publish(t, func(sl *tlsuprobeLedgerSlot) {
						sl.Flags = ledgerSlotMembio
						sl.Frag = 16384
						sl.MembioId = id
						sl.WriteSeq = s.base
					})
				}
				cn.sendAll(t, 1448)
				// recs: the first write's record, the second's, the suffix.
				cn.recordsAs(t, func(i int) bool { return exact && i == 1 })
				if got := ledgerCounter(t, f.objs, "ledger_membio_misfit") - misfit; got != map[bool]uint64{false: 1, true: 0}[exact] {
					t.Errorf("ledger_membio_misfit +%d", got)
				}
			})
		}
	}
}
