//go:build linux

package ebpf

// Tests of the tc ledger (bpf/tc_ledger.h, spinningfactory/kloak#383): the
// real programs (tc_egress_patch -> tc_ledger -> tc_ghash_stage ->
// tc_ledger) run with BPF_PROG_RUN on the segments of AES-GCM TLS 1.2 and
// 1.3 streams, cut every way: the bytes a receiver keeps (the first copy of
// each) must be the stream the TLS library would have written with the real
// values, every record decrypting with a valid tag. The ports of
// model_segment's cases (bpf/ledger_test.c).

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"

	ciliumebpf "github.com/cilium/ebpf"
)

const (
	tcShot = 2 // TC_ACT_SHOT

	tlsVersion12 = 0x0303
	tlsVersion13 = 0x0304

	ledgerSlotMembio = 1 // LEDGER_SLOT_MEMBIO

	// BPF_PROG_RUN takes at most a page of skb data: keep segments under it.
	ledgerMaxSeg = 3000
)

// ledgerRec is one record of a ledgerStream.
type ledgerRec struct {
	off     int  // header offset in the stream
	recLen  int  // TLSCiphertext.length
	app     bool // application_data (else handshake)
	inWrite bool // carries the write's plaintext
	ptStart int  // write offset of its first plaintext byte
	ptLen   int
	nonce   []byte
	pt      []byte // its plaintext as sent (inner type excluded)
	final   []byte // what the receiver must decrypt (real values in place)
}

// ledgerRef is a placeholder of the write: bytes [off, off + n) of the write,
// whose delta is entry e's from deltaOff.
type ledgerRef struct {
	e        *stageEntry
	off, n   int
	deltaOff int
}

// ledgerStream is a TLS connection's byte stream around one write.
type ledgerStream struct {
	tls12    bool
	aead     cipher.AEAD
	h        [16]byte
	base     uint32 // sequence number of stream byte 0
	writeOff int    // the write's first header
	writeLen int
	refs     []ledgerRef
	recs     []ledgerRec
	stream   []byte // as the TLS library wrote it
	expected []byte // as the receiver must get it
}

func (s *ledgerStream) version() uint16 {
	if s.tls12 {
		return tlsVersion12
	}
	return tlsVersion13
}

func (s *ledgerStream) nonceLen() int {
	if s.tls12 {
		return 8
	}
	return 0
}

// seal writes record r with plaintext pt into buf at r.off.
func (s *ledgerStream) seal(buf []byte, r *ledgerRec, pt []byte) {
	hdr := buf[r.off : r.off+5]
	if !r.app {
		hdr[0] = 0x16
	} else {
		hdr[0] = 0x17
	}
	hdr[1], hdr[2] = 3, 3
	binary.BigEndian.PutUint16(hdr[3:], uint16(r.recLen))
	if !r.app {
		copy(buf[r.off+5:], pt)
		return
	}
	inner := append([]byte{}, pt...)
	if !s.tls12 {
		inner = append(inner, 0x17)
	}
	body := buf[r.off+5 : r.off+5+r.recLen]
	if s.tls12 {
		copy(body, r.nonce[4:])
		body = body[8:]
	}
	copy(body, s.aead.Seal(nil, r.nonce, inner, hdr))
}

// newLedgerStream builds the stream: records sizes n > 0 are
// application_data records of n plaintext bytes, n < 0 handshake records of
// -n body bytes; refs are {write offset, length, delta offset} of entries of
// their own.
func newLedgerStream(t *testing.T, rng *rand.Rand, tls12 bool, base uint32,
	prefix, write, suffix []int, refs [][3]int) *ledgerStream {
	t.Helper()
	key := randBytes(rng, 16)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	s := &ledgerStream{tls12: tls12, aead: aead, base: base}
	block.Encrypt(s.h[:], make([]byte, 16))
	off, pt := 0, 0
	add := func(sizes []int, inWrite bool) {
		for _, n := range sizes {
			r := ledgerRec{off: off, app: n > 0, inWrite: inWrite && n > 0, ptStart: pt}
			if n > 0 {
				r.ptLen = n
				r.recLen = s.nonceLen() + n + 16
				if !tls12 {
					r.recLen++
				}
				r.nonce = randBytes(rng, 12)
				if r.inWrite {
					pt += n
				}
			} else {
				r.recLen = -n
			}
			off += 5 + r.recLen
			s.recs = append(s.recs, r)
		}
	}
	add(prefix, false)
	s.writeOff = off
	add(write, true)
	s.writeLen = pt
	add(suffix, false)

	writePT := randBytes(rng, s.writeLen)
	finalPT := append([]byte{}, writePT...)
	for i, rf := range refs {
		e := newStageEntry(rng, byte(i+1), 1, rf[2]+rf[1])
		for k := 0; k < rf[1]; k++ {
			finalPT[rf[0]+k] ^= e.delta[rf[2]+k]
		}
		s.refs = append(s.refs, ledgerRef{e: e, off: rf[0], n: rf[1], deltaOff: rf[2]})
	}
	s.stream = make([]byte, off)
	s.expected = make([]byte, off)
	for i := range s.recs {
		r := &s.recs[i]
		switch {
		case !r.app:
			r.pt = randBytes(rng, r.recLen)
			r.final = r.pt
		case r.inWrite:
			r.pt = writePT[r.ptStart : r.ptStart+r.ptLen]
			r.final = finalPT[r.ptStart : r.ptStart+r.ptLen]
		default:
			r.pt = randBytes(rng, r.ptLen)
			r.final = r.pt
		}
		s.seal(s.stream, r, r.pt)
		s.seal(s.expected, r, r.final)
	}
	return s
}

// verify decrypts every record of buf and checks it carries want (final or
// as sent).
func (s *ledgerStream) verify(t *testing.T, buf []byte, final bool) {
	t.Helper()
	for i := range s.recs {
		r := &s.recs[i]
		if !r.app {
			continue
		}
		hdr := buf[r.off : r.off+5]
		body := buf[r.off+5 : r.off+5+r.recLen]
		if s.tls12 {
			body = body[8:]
		}
		pt, err := s.aead.Open(nil, r.nonce, body, hdr)
		if err != nil {
			t.Errorf("record %d (at %d): %v", i, r.off, err)
			continue
		}
		if !s.tls12 {
			pt = pt[:len(pt)-1]
		}
		want := r.pt
		if final {
			want = r.final
		}
		if !bytes.Equal(pt, want) {
			t.Errorf("record %d (at %d): wrong plaintext", i, r.off)
		}
	}
}

// ledgerFixture: the objects, with the tc tail calls wired as the manager
// wires them, and the stream's entries in the store.
type ledgerFixture struct {
	objs     *tlsuprobeObjects
	cgroupID uint64
	src, dst netip.Addr
	sport    uint16
}

func newLedgerFixture(t *testing.T) *ledgerFixture {
	t.Helper()
	objs := loadTestObjects(t)
	for _, w := range []struct {
		slot uint32
		prog *ciliumebpf.Program
	}{{0, objs.TcGhashUpdate}, {1, objs.TcGhashStage}, {2, objs.TcLedger}} {
		if err := objs.TcProgArray.Put(w.slot, uint32(w.prog.FD())); err != nil {
			t.Fatal(err)
		}
	}
	return &ledgerFixture{objs: objs, cgroupID: selfCgroupID(t),
		src: netip.MustParseAddr("10.42.0.7"), dst: netip.MustParseAddr("10.43.0.20"), sport: 41000}
}

func (f *ledgerFixture) key(sport uint16) tlsuprobeTcDestKey {
	var port [2]byte
	binary.BigEndian.PutUint16(port[:], sport)
	return tlsuprobeTcDestKey{DstIp: f.dst.As16(), SrcPort: binary.NativeEndian.Uint16(port[:]), CgroupId: f.cgroupID}
}

// slotCsum is ledger_slot_csum: FNV-1a over the slot's 8-byte words but its
// last (csum).
func slotCsum(t *testing.T, sl *tlsuprobeLedgerSlot) uint64 {
	t.Helper()
	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.NativeEndian, sl); err != nil {
		t.Fatal(err)
	}
	b := buf.Bytes()
	if len(b) != 160 {
		t.Fatalf("ledger_slot is %d bytes, want 160", len(b))
	}
	h := uint64(0xcbf29ce484222325)
	for i := 0; i+8 < len(b); i += 8 {
		h = (h ^ binary.NativeEndian.Uint64(b[i:])) * 0x100000001b3
	}
	return h
}

// conn is one connection of the fixture (its own source port), carrying s.
type conn struct {
	f     *ledgerFixture
	s     *ledgerStream
	sport uint16
	key   tlsuprobeTcDestKey
	rx    []byte
	have  []bool
}

func (f *ledgerFixture) conn(t *testing.T, s *ledgerStream) *conn {
	t.Helper()
	f.sport++
	c := &conn{f: f, s: s, sport: f.sport, key: f.key(f.sport),
		rx: make([]byte, len(s.stream)), have: make([]bool, len(s.stream))}
	for _, rf := range s.refs {
		rf.e.put(t, f.objs)
	}
	t.Cleanup(c.close)
	return c
}

// close deletes the connection's inbox and ledger (the tests open more
// connections than the maps hold at once).
func (c *conn) close() {
	_ = c.f.objs.LedgerInbox.Delete(&c.key)
	_ = c.f.objs.LedgerConns.Delete(&c.key)
}

// publish is the tcp_sendmsg kprobe's part: the write's slot in the inbox.
func (c *conn) publish(t *testing.T, mutate func(*tlsuprobeLedgerSlot)) {
	t.Helper()
	s := c.s
	var in tlsuprobeLedgerInbox
	err := c.f.objs.LedgerInbox.Lookup(&c.key, &in)
	if errors.Is(err, ciliumebpf.ErrKeyNotExist) {
		in = tlsuprobeLedgerInbox{Epoch: 0x383, NextSeq: 1} // cookie 0: not checked (test runs get new sockets)
	} else if err != nil {
		t.Fatal(err)
	}
	seq := in.NextSeq
	sl := tlsuprobeLedgerSlot{Seq: seq, CreatedAt: monotonicNow(t), H: s.h,
		WriteSeq: s.base + uint32(s.writeOff), WriteLen: uint32(s.writeLen),
		Version: s.version(), NonceLen: uint8(s.nonceLen()), N_refs: uint32(len(s.refs))}
	for i, rf := range s.refs {
		sl.Refs[i] = tlsuprobeXorRef{Key: rf.e.key, Gen: rf.e.gen, WriteOff: uint32(rf.off),
			DeltaOff: uint32(rf.deltaOff), Len: uint32(rf.n)}
	}
	if mutate != nil {
		mutate(&sl)
	}
	sl.Csum = slotCsum(t, &sl)
	in.Slot[seq%4] = sl
	in.NextSeq = seq + 1
	if err := c.f.objs.LedgerInbox.Update(&c.key, &in, ciliumebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
}

// send runs stream bytes [off, off + n) through tc_egress_patch. A segment
// that passes reaches the receiver (which keeps the first copy of each byte)
// and is returned with true.
func (c *conn) send(t *testing.T, off, n int) ([]byte, bool) {
	t.Helper()
	s := c.s
	frame := tcpFrame(c.f.src, c.f.dst, c.sport, 443, s.base+uint32(off), s.stream[off:off+n])
	out := make([]byte, len(frame))
	ret, err := c.f.objs.TcEgressPatch.Run(&ciliumebpf.RunOptions{Data: frame, DataOut: out})
	if err != nil {
		t.Fatal(err)
	}
	switch ret {
	case tcShot:
		return nil, false
	case tcPass:
	default:
		t.Fatalf("segment [%d, %d): verdict %d", off, off+n, int32(ret))
	}
	payload := out[l4Offset(out)+20:]
	for i := 0; i < n; i++ {
		if !c.have[off+i] {
			c.rx[off+i] = payload[i]
			c.have[off+i] = true
		}
	}
	return payload, true
}

// sendExact sends a segment that must pass, as expected.
func (c *conn) sendExact(t *testing.T, off, n int) {
	t.Helper()
	got, ok := c.send(t, off, n)
	if !ok {
		t.Fatalf("segment [%d, %d) dropped", off, off+n)
	}
	if want := c.s.expected[off : off+n]; !bytes.Equal(got, want) {
		t.Fatalf("segment [%d, %d): %s", off, off+n, firstDiff(got, want))
	}
}

func firstDiff(got, want []byte) string {
	for i := range got {
		if got[i] != want[i] {
			return "first differing byte at " + strconv.Itoa(i)
		}
	}
	return "equal"
}

// done checks the receiver got the whole expected stream.
func (c *conn) done(t *testing.T) {
	t.Helper()
	for i, h := range c.have {
		if !h {
			t.Fatalf("byte %d never passed", i)
		}
	}
	if !bytes.Equal(c.rx, c.s.expected) {
		t.Errorf("receiver's stream: %s", firstDiff(c.rx, c.s.expected))
	}
	c.s.verify(t, c.rx, true)
}

// cuts sends the stream cut at cuts (increasing), each segment as expected.
func (c *conn) cuts(t *testing.T, cuts ...int) {
	t.Helper()
	prev := 0
	for _, x := range append(cuts, len(c.s.stream)) {
		for prev < x { // under the BPF_PROG_RUN page limit
			n := min(x-prev, ledgerMaxSeg)
			c.sendExact(t, prev, n)
			prev += n
		}
	}
	c.done(t)
}

// goRecordSizes: Go crypto/tls's dynamic record sizes on a fresh connection
// (bpf/ledger_test.c, go_record_sizes).
func goRecordSizes(tls12 bool, n int) []int {
	payload := 1186
	if tls12 {
		payload = 1179
	}
	var out []int
	for k, done := 0, 0; done < n; k++ {
		m := min(n-done, min(payload*(k+1), 16384))
		out = append(out, m)
		done += m
	}
	return out
}

func ledgerCounter(t *testing.T, objs *tlsuprobeObjects, name string) uint64 {
	t.Helper()
	for i, n := range ledgerCounterNames {
		if n != name {
			continue
		}
		var vals []uint64
		if err := objs.LedgerCounters.Lookup(uint32(i), &vals); err != nil {
			t.Fatal(err)
		}
		var total uint64
		for _, v := range vals {
			total += v
		}
		return total
	}
	t.Fatalf("no ledger counter %q", name)
	return 0
}

// TestLedgerCounterNames ties ledgerCounterNames to the LDG_* enum.
func TestLedgerCounterNames(t *testing.T) {
	objs := loadTestObjects(t)
	if got, want := len(ledgerCounterNames), 36; got != want { // LDG_MAX
		t.Fatalf("%d names, LDG_MAX is %d", got, want)
	}
	if objs.LedgerCounters.MaxEntries() < uint32(len(ledgerCounterNames)) {
		t.Fatal("ledger_counters too small")
	}
}

var ledgerVersions = []struct {
	name  string
	tls12 bool
}{{"TLS1.3", false}, {"TLS1.2", true}}

// TestTCLedgerSmallEveryCut: Go's first two records of a 3000-byte write
// (1186 / 1179 bytes, then the rest) between an earlier and a later write,
// across 2^32, placeholders at the start, across the record boundary, of one
// byte, at the end, cut in two at every byte (every header, tag and
// placeholder split every way).
func TestTCLedgerSmallEveryCut(t *testing.T) {
	f := newLedgerFixture(t)
	for _, v := range ledgerVersions {
		t.Run(v.name, func(t *testing.T) {
			rng := rand.New(rand.NewPCG(383, 1))
			s := newLedgerStream(t, rng, v.tls12, 0xFFFFF800, []int{37}, goRecordSizes(v.tls12, 3000), []int{25},
				[][3]int{{0, 20, 0}, {1100, 200, 0}, {1500, 1, 0}, {2950, 50, 0}})
			s.verify(t, s.expected, true)
			for cut := 1; cut < len(s.stream); cut++ {
				c := f.conn(t, s)
				c.publish(t, nil)
				c.cuts(t, cut)
				c.close()
				if t.Failed() {
					t.Fatalf("cut at %d", cut)
				}
			}
		})
	}
}

// TestTCLedgerTinyEveryCutPair: a placeholder over three records, one of
// them 1 byte; in TLS 1.2 a handshake record inside the write; cut at every
// pair of bytes.
func TestTCLedgerTinyEveryCutPair(t *testing.T) {
	f := newLedgerFixture(t)
	for _, c := range []struct {
		name  string
		tls12 bool
		write []int
		refs  [][3]int
	}{
		{"TLS1.3", false, []int{40, 1, 79}, [][3]int{{35, 10, 0}, {100, 20, 0}}},
		{"TLS1.2", true, []int{40, -12, 60}, [][3]int{{0, 8, 0}, {30, 30, 0}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			rng := rand.New(rand.NewPCG(383, 2))
			s := newLedgerStream(t, rng, c.tls12, 0xFFFFFF80, []int{3}, c.write, []int{2}, c.refs)
			for c1 := 1; c1 < len(s.stream); c1++ {
				for c2 := c1 + 1; c2 < len(s.stream); c2++ {
					cn := f.conn(t, s)
					cn.publish(t, nil)
					cn.cuts(t, c1, c2)
					cn.close()
					if t.Failed() {
						t.Fatalf("cuts at %d, %d", c1, c2)
					}
				}
			}
		})
	}
}

// TestTCLedgerMultiRecord: a 20 KiB write in Go's growing records and a
// 64 KiB + 1 write in full 16 KiB records, with a placeholder over 40 KiB:
// MSS segments, random cuts, retransmissions (as cut first and coalesced
// otherwise), every one exactly as expected.
func TestTCLedgerMultiRecord(t *testing.T) {
	f := newLedgerFixture(t)
	for _, v := range ledgerVersions {
		for _, w := range []struct {
			name  string
			sizes []int
			refs  [][3]int
		}{
			{"go-20k", goRecordSizes(v.tls12, 20480), [][3]int{{100, 50, 0}, {1150, 100, 0}, {3500, 4096, 0}, {20400, 80, 0}}},
			{"full-64k", []int{16384, 16384, 16384, 16384, 1}, [][3]int{{1000, 40960, 0}, {65530, 7, 0}}},
		} {
			t.Run(v.name+"/"+w.name, func(t *testing.T) {
				rng := rand.New(rand.NewPCG(383, 3))
				s := newLedgerStream(t, rng, v.tls12, 0xFFFF0000, []int{300}, w.sizes, []int{1000}, w.refs)
				// MSS segments.
				c := f.conn(t, s)
				c.publish(t, nil)
				var mss []int
				for x := 1448; x < len(s.stream); x += 1448 {
					mss = append(mss, x)
				}
				c.cuts(t, mss...)
				// Retransmissions of random ranges, each exactly as expected.
				for k := 0; k < 300; k++ {
					off := rng.IntN(len(s.stream))
					n := 1 + rng.IntN(min(len(s.stream)-off, ledgerMaxSeg))
					c.sendExact(t, off, n)
				}
				// Random cuts on fresh connections.
				for k := 0; k < 10; k++ {
					c := f.conn(t, s)
					c.publish(t, nil)
					var cuts []int
					for x := 1 + rng.IntN(ledgerMaxSeg); x < len(s.stream); x += 1 + rng.IntN(ledgerMaxSeg) {
						cuts = append(cuts, x)
					}
					c.cuts(t, cuts...)
				}
			})
		}
	}
}

// TestTCLedgerReordered: first transmissions at MSS size with adjacent
// segments swapped (two CPUs' backlogs): a segment past a header not seen
// yet is dropped and sent again in order; the receiver gets the expected
// stream and nothing is refused.
func TestTCLedgerReordered(t *testing.T) {
	f := newLedgerFixture(t)
	for _, v := range ledgerVersions {
		t.Run(v.name, func(t *testing.T) {
			rng := rand.New(rand.NewPCG(383, 4))
			s := newLedgerStream(t, rng, v.tls12, 1000, []int{300}, goRecordSizes(v.tls12, 20480), []int{1000},
				[][3]int{{100, 50, 0}, {1150, 100, 0}, {3500, 4096, 0}, {20400, 80, 0}})
			refusedBefore := ledgerCounter(t, f.objs, "ledger_refused_late")
			for round := 0; round < 20; round++ {
				c := f.conn(t, s)
				c.publish(t, nil)
				nseg := (len(s.stream) + 1447) / 1448
				order := make([]int, nseg)
				for i := range order {
					order[i] = i
				}
				for i := 0; i+1 < nseg; i++ {
					if rng.IntN(4) == 0 {
						order[i], order[i+1] = order[i+1], order[i]
						i++
					}
				}
				var dropped []int
				seg := func(i int) (int, int) { return i * 1448, min(1448, len(s.stream)-i*1448) }
				for _, i := range order {
					off, n := seg(i)
					got, ok := c.send(t, off, n)
					if !ok {
						dropped = append(dropped, i)
					} else if !bytes.Equal(got, s.expected[off:off+n]) {
						t.Fatalf("segment %d passed wrong", i)
					}
				}
				for r := 0; len(dropped) > 0 && r < 64; r++ {
					var again []int
					for _, i := range dropped {
						off, n := seg(i)
						if got, ok := c.send(t, off, n); !ok {
							again = append(again, i)
						} else if !bytes.Equal(got, s.expected[off:off+n]) {
							t.Fatalf("segment %d passed wrong", i)
						}
					}
					dropped = again
				}
				if len(dropped) > 0 {
					t.Fatalf("segments %v never passed", dropped)
				}
				c.done(t)
			}
			if n := ledgerCounter(t, f.objs, "ledger_refused_late"); n != refusedBefore {
				t.Errorf("%d records refused", n-refusedBefore)
			}
		})
	}
}

// TestTCLedgerConcurrent sends the same segments from several goroutines at
// once (BPF_PROG_RUN runs on the caller's CPU): every segment either passes
// exactly as expected or is dropped (another CPU held the ledger).
func TestTCLedgerConcurrent(t *testing.T) {
	f := newLedgerFixture(t)
	rng := rand.New(rand.NewPCG(383, 5))
	s := newLedgerStream(t, rng, false, 5000, nil, goRecordSizes(false, 9000), nil,
		[][3]int{{10, 600, 0}, {1180, 30, 0}, {5000, 2000, 0}})
	c := f.conn(t, s)
	c.publish(t, nil)
	var mss []int
	for x := 1448; x < len(s.stream); x += 1448 {
		mss = append(mss, x)
	}
	c.cuts(t, mss...) // first transmission: decided
	busy := ledgerCounter(t, f.objs, "ledger_busy_drop")
	var wg sync.WaitGroup
	var mu sync.Mutex
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			r := rand.New(rand.NewPCG(383, uint64(g)))
			for k := 0; k < 300; k++ {
				off := r.IntN(len(s.stream))
				n := 1 + r.IntN(min(len(s.stream)-off, 1448))
				frame := tcpFrame(f.src, f.dst, c.sport, 443, s.base+uint32(off), s.stream[off:off+n])
				out := make([]byte, len(frame))
				ret, err := f.objs.TcEgressPatch.Run(&ciliumebpf.RunOptions{Data: frame, DataOut: out})
				mu.Lock()
				switch {
				case err != nil:
					t.Error(err)
				case ret == tcShot:
				case ret != tcPass:
					t.Errorf("verdict %d", int32(ret))
				case !bytes.Equal(out[l4Offset(out)+20:], s.expected[off:off+n]):
					t.Errorf("segment [%d, %d) passed wrong", off, off+n)
				}
				mu.Unlock()
			}
		}(g)
	}
	wg.Wait()
	t.Logf("busy drops: %d", ledgerCounter(t, f.objs, "ledger_busy_drop")-busy)
}

// TestTCLedgerBusyOwner: a ledger held by another CPU (a fresh owner) makes
// the ledger drop a segment it has records for; a stale owner (older than
// LEDGER_OWNER_STALE_NS) is taken over.
func TestTCLedgerBusyOwner(t *testing.T) {
	f := newLedgerFixture(t)
	rng := rand.New(rand.NewPCG(383, 6))
	s := newLedgerStream(t, rng, false, 7000, nil, []int{1000}, nil, [][3]int{{100, 40, 0}})
	c := f.conn(t, s)
	c.publish(t, nil)
	c.cuts(t, 500)
	var lc tlsuprobeLedgerConn
	if err := f.objs.LedgerConns.Lookup(&c.key, &lc); err != nil {
		t.Fatal(err)
	}
	lc.Owner, lc.OwnerSince = 999, monotonicNow(t)
	if err := f.objs.LedgerConns.Update(&c.key, &lc, ciliumebpf.UpdateExist); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.send(t, 0, 500); ok {
		t.Error("segment passed while another CPU held the ledger")
	}
	time.Sleep(20 * time.Millisecond)
	c.sendExact(t, 0, 500)
	if ledgerCounter(t, f.objs, "ledger_stale_owner") == 0 {
		t.Error("stale owner not counted")
	}
}

// TestTCLedgerGC: a record past its TTL is freed (its retransmission then
// passes as written: the receiver already has it), and a record whose delta
// chunk is gone is freed when applied.
func TestTCLedgerGC(t *testing.T) {
	f := newLedgerFixture(t)
	rng := rand.New(rand.NewPCG(383, 7))
	s := newLedgerStream(t, rng, false, 9000, nil, []int{2000}, nil, [][3]int{{100, 600, 0}})
	c := f.conn(t, s)
	c.publish(t, nil)
	c.cuts(t, 1000)
	var lc tlsuprobeLedgerConn
	if err := f.objs.LedgerConns.Lookup(&c.key, &lc); err != nil {
		t.Fatal(err)
	}
	if lc.N_recs != 1 {
		t.Fatalf("%d records kept, want 1", lc.N_recs)
	}
	for i := range lc.Recs {
		if lc.Recs[i].N_ranges != 0 {
			lc.Recs[i].ExpiresAt = monotonicNow(t) - 1
		}
	}
	if err := f.objs.LedgerConns.Update(&c.key, &lc, ciliumebpf.UpdateExist); err != nil {
		t.Fatal(err)
	}
	expired := ledgerCounter(t, f.objs, "ledger_freed_expired")
	c.send(t, 0, 1000) // GC runs after the apply: this one is still patched
	if ledgerCounter(t, f.objs, "ledger_freed_expired") != expired+1 {
		t.Fatal("expired record not freed")
	}
	if got, _ := c.send(t, 0, 1000); !bytes.Equal(got, s.stream[:1000]) {
		t.Error("a freed record's bytes still patched")
	}

	// A chunk deleted under a decided record.
	c2 := f.conn(t, s)
	c2.publish(t, nil)
	c2.cuts(t, 1000)
	s.refs[0].e.deleteChunk(t, f.objs, 1)
	missing := ledgerCounter(t, f.objs, "ledger_chunk_missing")
	c2.send(t, 0, 1000)
	if ledgerCounter(t, f.objs, "ledger_chunk_missing") != missing+1 {
		t.Error("missing chunk not counted")
	}
	s.refs[0].e.put(t, f.objs)
}

// TestTCLedgerRefusals: what the ledger refuses leaves as the TLS library
// wrote it (the placeholder, under its own tag): a write of unknown version
// whose first record is not exactly it, a write past its slot's TTL, a slot
// with a bad checksum.
func TestTCLedgerRefusals(t *testing.T) {
	f := newLedgerFixture(t)
	rng := rand.New(rand.NewPCG(383, 8))
	for _, c := range []struct {
		name    string
		write   []int
		mutate  func(*tlsuprobeLedgerSlot)
		counter string
		patched bool
	}{
		{"unknown version, one record", []int{900}, func(sl *tlsuprobeLedgerSlot) { sl.Version, sl.NonceLen = 0, 0xFF }, "ledger_decided", true},
		{"unknown version, two records", []int{900, 600}, func(sl *tlsuprobeLedgerSlot) { sl.Version, sl.NonceLen = 0, 0xFF }, "ledger_version_unknown", false},
		{"expired slot", []int{900}, func(sl *tlsuprobeLedgerSlot) { sl.CreatedAt -= 11_000_000_000 }, "ledger_slot_expired", false},
		{"bad checksum", []int{900}, nil, "ledger_slot_torn", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newLedgerStream(t, rng, false, 11000, []int{20}, c.write, nil, [][3]int{{100, 40, 0}})
			cn := f.conn(t, s)
			mut := c.mutate
			if c.name == "bad checksum" {
				// Corrupt after the checksum: publish computes it last.
				cn.publish(t, nil)
				var in tlsuprobeLedgerInbox
				if err := f.objs.LedgerInbox.Lookup(&cn.key, &in); err != nil {
					t.Fatal(err)
				}
				in.Slot[1].WriteLen ^= 1 << 20
				if err := f.objs.LedgerInbox.Update(&cn.key, &in, ciliumebpf.UpdateAny); err != nil {
					t.Fatal(err)
				}
				mut = nil
			} else {
				cn.publish(t, mut)
			}
			before := uint64(0)
			if c.counter != "" {
				before = ledgerCounter(t, f.objs, c.counter)
			}
			for off := 0; off < len(s.stream); off += 1448 {
				cn.send(t, off, min(1448, len(s.stream)-off))
			}
			want := s.stream
			if c.patched {
				want = s.expected
			}
			if !bytes.Equal(cn.rx, want) {
				t.Errorf("receiver's stream: %s", firstDiff(cn.rx, want))
			}
			s.verify(t, cn.rx, c.patched)
			if c.counter != "" && ledgerCounter(t, f.objs, c.counter) == before {
				t.Errorf("%s not counted", c.counter)
			}
		})
	}
}

// TestTCLedgerMemoryBIO: a memory-BIO write is the first record of its exact
// length after its candidate anchor, decided on one connection only: another
// connection of the process carrying a record of the same length is left
// alone.
func TestTCLedgerMemoryBIO(t *testing.T) {
	f := newLedgerFixture(t)
	rng := rand.New(rand.NewPCG(383, 9))
	// The candidate anchor is the prefix's first header: the write's record
	// is the third of the segment.
	s := newLedgerStream(t, rng, false, 13000, []int{50, 700}, []int{900}, []int{30}, [][3]int{{100, 40, 0}})
	membio := func(sl *tlsuprobeLedgerSlot) {
		sl.Flags = ledgerSlotMembio
		sl.MembioId = 0x4242_0000_0001
		sl.WriteSeq = s.base // the tcp_sendmsg's write_seq: before the write's record
	}
	a := f.conn(t, s)
	a.publish(t, membio)
	a.cuts(t, 1200)
	b := f.conn(t, s) // another connection of the process, same record lengths
	b.publish(t, membio)
	for off := 0; off < len(s.stream); off += 1448 {
		b.send(t, off, min(1448, len(s.stream)-off))
	}
	if !bytes.Equal(b.rx, s.stream) {
		t.Error("the memory-BIO write was patched on a second connection")
	}
	if ledgerCounter(t, f.objs, "ledger_membio_taken") == 0 {
		t.Error("ledger_membio_taken not counted")
	}
}

// TestTCLedgerSecondWrite: two writes published before either is sent (the
// single tc_pending slot used to lose the first: gap row f), and a retried
// write anchored inside a record already followed (dropped).
func TestTCLedgerSecondWrite(t *testing.T) {
	f := newLedgerFixture(t)
	rng := rand.New(rand.NewPCG(383, 10))
	s := newLedgerStream(t, rng, true, 15000, nil, []int{500}, []int{600}, [][3]int{{10, 30, 0}})
	c := f.conn(t, s)
	c.publish(t, nil)
	// The second write: the suffix record, with a placeholder of its own.
	e := newStageEntry(rng, 9, 1, 30)
	e.put(t, f.objs)
	suffix := s.recs[len(s.recs)-1]
	c.publish(t, func(sl *tlsuprobeLedgerSlot) {
		sl.WriteSeq = s.base + uint32(suffix.off)
		sl.WriteLen = uint32(suffix.ptLen)
		sl.N_refs = 1
		sl.Refs[0] = tlsuprobeXorRef{Key: e.key, Gen: 1, WriteOff: 200, Len: 30}
	})
	// The retry: anchored mid-record.
	c.publish(t, func(sl *tlsuprobeLedgerSlot) { sl.WriteSeq = s.base + 100 })
	final := append([]byte{}, suffix.pt...)
	for k := 0; k < 30; k++ {
		final[200+k] ^= e.delta[k]
	}
	s.recs[len(s.recs)-1].final = final
	s.seal(s.expected, &s.recs[len(s.recs)-1], final)
	retry := ledgerCounter(t, f.objs, "ledger_write_retry")
	c.cuts(t, 700)
	if ledgerCounter(t, f.objs, "ledger_write_retry") != retry+1 {
		t.Error("the retried write was not dropped")
	}
}

// TestTCLedgerDecisionBudget: one placeholder over 14 tiny records in one
// skb needs more GHASH jobs than one packet's tail calls allow
// (LEDGER_MAX_DECISIONS_PER_SKB): the skb is dropped after the first ones
// are decided, and its retransmission decides the rest.
func TestTCLedgerDecisionBudget(t *testing.T) {
	f := newLedgerFixture(t)
	rng := rand.New(rand.NewPCG(383, 11))
	sizes := make([]int, 14)
	for i := range sizes {
		sizes[i] = 15
	}
	s := newLedgerStream(t, rng, false, 17000, nil, sizes, nil, [][3]int{{3, 200, 0}})
	c := f.conn(t, s)
	c.publish(t, nil)
	budget := ledgerCounter(t, f.objs, "ledger_budget_drop")
	if _, ok := c.send(t, 0, len(s.stream)); ok {
		t.Fatal("an skb needing more decisions than its tail calls allow passed")
	}
	if ledgerCounter(t, f.objs, "ledger_budget_drop") != budget+1 {
		t.Error("ledger_budget_drop not counted")
	}
	c.sendExact(t, 0, len(s.stream))
	c.done(t)
}

// TestTCLedgerStall: a header that never comes (its segment lost before
// tc, here never sent) holds back what follows it, then, after
// LEDGER_STALL_NS, the ledger gives the write up: the rest leaves as
// written.
func TestTCLedgerStall(t *testing.T) {
	f := newLedgerFixture(t)
	rng := rand.New(rand.NewPCG(383, 12))
	s := newLedgerStream(t, rng, false, 19000, nil, []int{500, 500}, nil, [][3]int{{600, 50, 0}})
	c := f.conn(t, s)
	c.publish(t, nil)
	second := s.recs[1].off
	c.sendExact(t, 0, second) // the first record: no placeholder
	if _, ok := c.send(t, second+10, len(s.stream)-second-10); ok {
		t.Fatal("segment past an unseen header passed")
	}
	time.Sleep(1100 * time.Millisecond)
	lost := ledgerCounter(t, f.objs, "ledger_lost_stall")
	got, ok := c.send(t, second+10, len(s.stream)-second-10)
	if !ok || !bytes.Equal(got, s.stream[second+10:]) {
		t.Fatal("after the stall, the rest of the write did not leave as written")
	}
	if ledgerCounter(t, f.objs, "ledger_lost_stall") != lost+1 {
		t.Error("ledger_lost_stall not counted")
	}
}

// TestTCLedgerHeaderRetransmit: a record header split over three segments,
// with a retransmission overlapping the first two between them.
func TestTCLedgerHeaderRetransmit(t *testing.T) {
	f := newLedgerFixture(t)
	rng := rand.New(rand.NewPCG(383, 13))
	for _, v := range ledgerVersions {
		s := newLedgerStream(t, rng, v.tls12, 0xFFFFFFF0, []int{100}, []int{300, 400}, nil,
			[][3]int{{250, 100, 0}})
		h := s.recs[2].off // the write's second header
		c := f.conn(t, s)
		c.publish(t, nil)
		c.sendExact(t, 0, h+1)
		c.sendExact(t, h+1, 2)
		c.sendExact(t, h-40, 42) // retransmission of [h-40, h+2)
		c.sendExact(t, h+3, len(s.stream)-h-3)
		c.done(t)
	}
}
