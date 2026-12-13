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
	"os"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	ciliumebpf "github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

const (
	tcShot = 2 // TC_ACT_SHOT

	tlsVersion12 = 0x0303
	tlsVersion13 = 0x0304

	ledgerSlotMembio = 1 // LEDGER_SLOT_MEMBIO

	// BPF_PROG_RUN takes at most a page of skb data: keep segments under it.
	ledgerMaxSeg = 3000

	// ledgerForeign marks, in newLedgerStream's sizes, an application_data
	// record that is not the write's: -(ledgerForeign + n) for n plaintext
	// bytes (a TLS 1.3 KeyUpdate: 5).
	ledgerForeign = 1 << 20
)

func foreignRec(n int) int { return -(ledgerForeign + n) }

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
	// A strided reference (struct xor_ref): pieces of first, then period
	// bytes, gap bytes apart. first 0: plain.
	first, period, gap int
}

// pieces are r's pieces: write offset, delta offset, length.
func (r ledgerRef) pieces() [][3]int {
	if r.first == 0 || r.first >= r.n {
		return [][3]int{{r.off, r.deltaOff, r.n}}
	}
	out := [][3]int{{r.off, r.deltaOff, r.first}}
	for done, w := r.first, r.off+r.first+r.gap; done < r.n; done, w = done+r.period, w+r.period+r.gap {
		out = append(out, [3]int{w, r.deltaOff + done, min(r.period, r.n-done)})
	}
	return out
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
// -n body bytes, foreignRec(n) application_data records of n bytes that are
// not the write's; refs are {write offset, length, delta offset} of entries
// of their own.
func newLedgerStream(t *testing.T, rng *rand.Rand, tls12 bool, base uint32,
	prefix, write, suffix []int, refs [][3]int) *ledgerStream {
	t.Helper()
	var lr []ledgerRef
	for _, rf := range refs {
		lr = append(lr, ledgerRef{off: rf[0], n: rf[1], deltaOff: rf[2]})
	}
	return newLedgerStreamRefs(t, rng, tls12, base, prefix, write, suffix, lr)
}

// newLedgerStreamRefs is newLedgerStream with references of any shape
// (their entries are made here).
func newLedgerStreamRefs(t *testing.T, rng *rand.Rand, tls12 bool, base uint32,
	prefix, write, suffix []int, refs []ledgerRef) *ledgerStream {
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
			foreign := n <= -ledgerForeign
			if foreign {
				n = -n - ledgerForeign
			}
			r := ledgerRec{off: off, app: n > 0, inWrite: inWrite && n > 0 && !foreign, ptStart: pt}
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
		rf.e = newStageEntry(rng, byte(i+1), 1, rf.deltaOff+rf.n)
		for _, p := range rf.pieces() {
			for k := 0; k < p[2]; k++ {
				finalPT[p[0]+k] ^= rf.e.delta[p[1]+k]
			}
		}
		s.refs = append(s.refs, rf)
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
	return newLedgerFixtureSized(t, 0, 0)
}

// newLedgerFixtureTiny lets a write's records be of any size
// (ledger_min_fragment 1): tests that cut every way, or put many records in
// a segment, use records far smaller than a TLS library makes.
func newLedgerFixtureTiny(t *testing.T) *ledgerFixture {
	t.Helper()
	return newLedgerFixtureSized(t, 0, 1)
}

// newLedgerFixtureSized loads the objects with the ledgers in ledger_conns
// (ledger_storage_hash: BPF_PROG_RUN's sockets do not outlive a run) and,
// if not 0, room for recs decided records on the node and minFragment as the
// smallest record of a write but its last.
func newLedgerFixtureSized(t *testing.T, recs, minFragment uint32) *ledgerFixture {
	t.Helper()
	spec, err := loadTlsuprobe()
	if err != nil {
		t.Fatal(err)
	}
	if err := spec.Variables["ledger_storage_hash"].Set(uint32(1)); err != nil {
		t.Fatal(err)
	}
	if minFragment != 0 {
		if err := spec.Variables["ledger_min_fragment"].Set(minFragment); err != nil {
			t.Fatal(err)
		}
	}
	if recs != 0 {
		spec.Maps[ledgerRecsMap].MaxEntries = recs
	}
	objs := &tlsuprobeObjects{}
	if err := spec.LoadAndAssign(objs, nil); err != nil {
		skipUnlessRejected(t, err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	wireTCLedger(t, objs)
	return &ledgerFixture{objs: objs, cgroupID: selfCgroupID(t),
		src: netip.MustParseAddr("10.42.0.7"), dst: netip.MustParseAddr("10.43.0.20"), sport: 41000}
}

// netPort is port in network byte order, as the BPF side keeps it.
func netPort(port uint16) uint16 {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], port)
	return binary.NativeEndian.Uint16(b[:])
}

func (f *ledgerFixture) key(sport, dport uint16) tlsuprobeLedgerKey {
	return tlsuprobeLedgerKey{DstIp: f.dst.As16(), SrcPort: netPort(sport), DstPort: netPort(dport), CgroupId: f.cgroupID}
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
	if len(b) != 208 {
		t.Fatalf("ledger_slot is %d bytes, want 208", len(b))
	}
	h := uint64(0xcbf29ce484222325)
	for i := 0; i+8 < len(b); i += 8 {
		h = (h ^ binary.NativeEndian.Uint64(b[i:])) * 0x100000001b3
	}
	return h
}

// conn is one connection of the fixture (its own source port), carrying s.
type conn struct {
	f            *ledgerFixture
	s            *ledgerStream
	sport, dport uint16
	key          tlsuprobeLedgerKey
	inboxCookie  uint64 // the inbox's socket cookie when publish creates it (0: not checked)
	rx           []byte
	have         []bool
}

func (f *ledgerFixture) conn(t *testing.T, s *ledgerStream) *conn {
	t.Helper()
	f.sport++
	return f.connPorts(t, s, f.sport, 443)
}

// connPorts is a connection from sport to dport.
func (f *ledgerFixture) connPorts(t *testing.T, s *ledgerStream, sport, dport uint16) *conn {
	t.Helper()
	c := &conn{f: f, s: s, sport: sport, dport: dport, key: f.key(sport, dport),
		rx: make([]byte, len(s.stream)), have: make([]bool, len(s.stream))}
	for _, rf := range s.refs {
		rf.e.put(t, f.objs)
	}
	t.Cleanup(c.close)
	return c
}

// close deletes the connection's inbox, ledger and records (the tests open
// more connections than the maps hold at once, and BPF_PROG_RUN's sockets
// acknowledge nothing).
func (c *conn) close() {
	var lc tlsuprobeLedgerConn
	if c.f.objs.LedgerConns.Lookup(&c.key, &lc) == nil {
		for ord := lc.RecFirst; ord != lc.RecNext; ord++ {
			_ = c.f.objs.LedgerRecs.Delete(&tlsuprobeLedgerRecKey{Id: lc.Id, Ord: ord})
		}
	}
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
		in = tlsuprobeLedgerInbox{Epoch: 0x383, NextSeq: 1, Cookie: c.inboxCookie} // 0: not checked (test runs get new sockets)
	} else if err != nil {
		t.Fatal(err)
	}
	seq := in.NextSeq
	sl := tlsuprobeLedgerSlot{Seq: seq, CreatedAt: monotonicNow(t), H: s.h,
		WriteSeq: s.base + uint32(s.writeOff), WriteLen: uint32(s.writeLen),
		Version: s.version(), NonceLen: uint8(s.nonceLen()), N_refs: uint16(len(s.refs))}
	for i, rf := range s.refs {
		sl.Refs[i] = tlsuprobeXorRef{Key: rf.e.key, Gen: rf.e.gen, WriteOff: uint32(rf.off),
			DeltaOff: uint32(rf.deltaOff), Len: uint32(rf.n), First: uint32(rf.n)}
		if rf.first > 0 && rf.first < rf.n {
			sl.Refs[i].First, sl.Refs[i].Period, sl.Refs[i].Gap = uint32(rf.first), uint32(rf.period), uint16(rf.gap)
		}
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
	frame := tcpFrame(c.f.src, c.f.dst, c.sport, c.dport, s.base+uint32(off), s.stream[off:off+n])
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

// ledger is the connection's ledger, as tc left it.
func (c *conn) ledger(t *testing.T) tlsuprobeLedgerConn {
	t.Helper()
	var lc tlsuprobeLedgerConn
	if err := c.f.objs.LedgerConns.Lookup(&c.key, &lc); err != nil {
		t.Fatal(err)
	}
	return lc
}

// sendAll sends the whole stream in segments of seg bytes, each of which
// must pass (patched or not).
func (c *conn) sendAll(t *testing.T, seg int) {
	t.Helper()
	for off := 0; off < len(c.s.stream); off += seg {
		if _, ok := c.send(t, off, min(seg, len(c.s.stream)-off)); !ok {
			t.Fatalf("segment at %d dropped", off)
		}
	}
}

// recordsAs checks that every application_data record the receiver got
// authenticates, and carries the real values (patched(i)) or what the
// library wrote.
func (c *conn) recordsAs(t *testing.T, patched func(i int) bool) {
	t.Helper()
	for i := range c.s.recs {
		r := &c.s.recs[i]
		if !r.app {
			continue
		}
		hdr := c.rx[r.off : r.off+5]
		body := c.rx[r.off+5 : r.off+5+r.recLen]
		if c.s.tls12 {
			body = body[8:]
		}
		pt, err := c.s.aead.Open(nil, r.nonce, body, hdr)
		if err != nil {
			t.Errorf("record %d: %v", i, err)
			continue
		}
		if !c.s.tls12 {
			pt = pt[:len(pt)-1]
		}
		want, what := r.pt, "as written"
		if patched(i) {
			want, what = r.final, "patched"
		}
		if !bytes.Equal(pt, want) {
			t.Errorf("record %d: not %s", i, what)
		}
	}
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

// TestLedgerCounterNames ties ledgerCounterNames to the LDG_* enum of
// bpf/tc_ledger.h, name by name.
func TestLedgerCounterNames(t *testing.T) {
	src, err := os.ReadFile("bpf/tc_ledger.h")
	if err != nil {
		t.Fatal(err)
	}
	enum := regexp.MustCompile(`(?s)enum \{\n(.*?)\n\s*LDG_MAX,`).FindSubmatch(src)
	if enum == nil {
		t.Fatal("no LDG_* enum in bpf/tc_ledger.h")
	}
	var want []string
	for _, m := range regexp.MustCompile(`(?m)^\s*LDG_([A-Z0-9_]+)(?: = 0)?,`).FindAllSubmatch(enum[1], -1) {
		want = append(want, "ledger_"+strings.ToLower(string(m[1])))
	}
	if !slices.Equal(ledgerCounterNames, want) {
		t.Fatalf("ledgerCounterNames\n%v\nLDG_* enum\n%v", ledgerCounterNames, want)
	}
	objs := loadTestObjects(t)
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
// them 1 byte; in TLS 1.2 a handshake record before the write's first; cut at every
// pair of bytes.
func TestTCLedgerTinyEveryCutPair(t *testing.T) {
	f := newLedgerFixtureTiny(t)
	for _, c := range []struct {
		name  string
		tls12 bool
		write []int
		refs  [][3]int
	}{
		{"TLS1.3", false, []int{40, 1, 79}, [][3]int{{35, 10, 0}, {100, 20, 0}}},
		{"TLS1.2", true, []int{-12, 40, 60}, [][3]int{{0, 8, 0}, {30, 30, 0}}},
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
// exactly as expected or is dropped (another CPU held the ledger, or another
// chain this CPU). Up to 6.2 BPF_PROG_RUN runs a tc program with migration
// disabled only (bpf_test_run, net/bpf/test_run.c), so goroutines on one CPU
// interleave their chains between stages as softirq threads do on
// PREEMPT_RT 6.18+: there it tests ledger_chain too (it failed on 6.1 before
// it).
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
	chainBusy := ledgerCounter(t, f.objs, "ledger_chain_busy")
	chainLost := ledgerCounter(t, f.objs, "ledger_chain_lost")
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
	t.Logf("busy drops: %d, busy chains: %d, lost chains: %d",
		ledgerCounter(t, f.objs, "ledger_busy_drop")-busy,
		ledgerCounter(t, f.objs, "ledger_chain_busy")-chainBusy,
		ledgerCounter(t, f.objs, "ledger_chain_lost")-chainLost)
}

// TestTCLedgerChainBusy: one chain per CPU on the ledger's per-CPU scratch
// (ledger_chain, bpf/tc_ledger.h). A chain that holds this CPU (one
// scheduled out between two stages: softirq on PREEMPT_RT 6.18+ without
// PREEMPT_RT_NEEDS_BH_LOCK, BPF_PROG_RUN up to 6.2) makes another chain drop
// a segment the ledger claims rather than use the scratch; a holder older
// than LEDGER_OWNER_STALE_NS is taken over; a stage whose token does not
// hold the CPU drops its segment. TestTCLedgerConcurrent interleaves real
// chains where BPF_PROG_RUN is preemptible (6.1).
func TestTCLedgerChainBusy(t *testing.T) {
	f := newLedgerFixture(t)
	// This thread on one CPU: the holder is set on that CPU's entry.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var orig, one unix.CPUSet
	if err := unix.SchedGetaffinity(0, &orig); err != nil {
		t.Fatal(err)
	}
	cpu := 0
	for !orig.IsSet(cpu) {
		cpu++
	}
	one.Set(cpu)
	if err := unix.SchedSetaffinity(0, &one); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.SchedSetaffinity(0, &orig) }()

	rng := rand.New(rand.NewPCG(383, 61))
	s := newLedgerStream(t, rng, false, 7000, nil, []int{1000}, nil, [][3]int{{100, 40, 0}})
	c := f.conn(t, s)
	c.publish(t, nil)
	key := uint32(cpu)
	hold := func(since uint64) {
		t.Helper()
		v := tlsuprobeLedgerChain{Holder: 77, Seq: 77, Since: since}
		if err := f.objs.LedgerChain.Update(&key, &v, ciliumebpf.UpdateExist); err != nil {
			t.Fatal(err)
		}
	}
	hold(monotonicNow(t))
	if _, ok := c.send(t, 0, 500); ok {
		t.Error("segment passed while another chain held the CPU")
	}
	if ledgerCounter(t, f.objs, "ledger_chain_busy") == 0 {
		t.Error("busy chain not counted")
	}
	hold(monotonicNow(t) - 2_000_000_000)
	c.sendExact(t, 0, 500)
	if ledgerCounter(t, f.objs, "ledger_stale_chain") == 0 {
		t.Error("stale chain not counted")
	}
	var v tlsuprobeLedgerChain
	if err := f.objs.LedgerChain.Lookup(&key, &v); err != nil {
		t.Fatal(err)
	}
	if v.Holder != 0 || v.Seq != 78 {
		t.Errorf("after the chain: holder %d seq %d, want 0 and 78", v.Holder, v.Seq)
	}
	// A stage run without the token (skb->cb[0] 0): its scratch is not its own.
	frame := tcpFrame(f.src, f.dst, c.sport, c.dport, s.base+500, s.stream[500:1000])
	ret, err := f.objs.TcLedger.Run(&ciliumebpf.RunOptions{Data: frame, DataOut: make([]byte, len(frame))})
	if err != nil {
		t.Fatal(err)
	}
	if ret != tcShot || ledgerCounter(t, f.objs, "ledger_chain_lost") == 0 {
		t.Errorf("stage without the chain's token: verdict %d, not counted as lost", int32(ret))
	}
	for off := 500; off < len(s.stream); off += 1448 {
		c.sendExact(t, off, min(1448, len(s.stream)-off))
	}
	c.done(t)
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
	// Stale: older than LEDGER_OWNER_STALE_NS (1 s).
	lc.OwnerSince = monotonicNow(t) - 2_000_000_000
	if err := f.objs.LedgerConns.Update(&c.key, &lc, ciliumebpf.UpdateExist); err != nil {
		t.Fatal(err)
	}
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
	lc := c.ledger(t)
	if lc.RecNext-lc.RecFirst != 1 {
		t.Fatalf("%d records kept, want 1", lc.RecNext-lc.RecFirst)
	}
	rk := tlsuprobeLedgerRecKey{Id: lc.Id, Ord: lc.RecFirst}
	var rec tlsuprobeLedgerRec
	if err := f.objs.LedgerRecs.Lookup(&rk, &rec); err != nil {
		t.Fatal(err)
	}
	rec.ExpiresAt = monotonicNow(t) - 1
	if err := f.objs.LedgerRecs.Update(&rk, &rec, ciliumebpf.UpdateExist); err != nil {
		t.Fatal(err)
	}
	expired := ledgerCounter(t, f.objs, "ledger_freed_expired")
	// A record past its TTL is no longer applied, and freed.
	if got, _ := c.send(t, 0, 1000); !bytes.Equal(got, s.stream[:1000]) {
		t.Error("an expired record's bytes still patched")
	}
	if ledgerCounter(t, f.objs, "ledger_freed_expired") != expired+1 {
		t.Fatal("expired record not freed")
	}
	if err := f.objs.LedgerRecs.Lookup(&rk, &rec); !errors.Is(err, ciliumebpf.ErrKeyNotExist) {
		t.Errorf("freed record still in ledger_recs: %v", err)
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
			} else {
				cn.publish(t, c.mutate)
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

// TestTCLedgerIPv6: a connection over IPv6, which the kprobe and tc key by
// its destination as is (BPF_PROG_RUN gives the skb a socket with the
// packet's addresses), and another connection's records left alone.
func TestTCLedgerIPv6(t *testing.T) {
	f := newLedgerFixture(t)
	f.src, f.dst = netip.MustParseAddr("fd42::7"), netip.MustParseAddr("fd43::20")
	rng := rand.New(rand.NewPCG(383, 40))
	s := newLedgerStream(t, rng, false, 21000, nil, []int{300}, nil, [][3]int{{2, 24, 0}})
	other := f.conn(t, s) // nothing published: left alone
	other.sendAll(t, 1448)
	if !bytes.Equal(other.rx, s.stream) {
		t.Error("another connection's record patched")
	}
	c := f.conn(t, s)
	c.publish(t, nil)
	c.sendAll(t, 1448)
	c.done(t)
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
		sl.Refs[0] = tlsuprobeXorRef{Key: e.key, Gen: 1, WriteOff: 200, Len: 30, First: 30}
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
	f := newLedgerFixtureTiny(t)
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
	f := newLedgerFixtureTiny(t)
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
	f := newLedgerFixtureTiny(t)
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

// TestTCLedgerManyRecords: a placeholder over 64 and 128 records of 512
// bytes (OpenSSL's smallest max_send_fragment), all unacknowledged at once,
// then retransmissions of the oldest records, of a run across many, and of
// the last.
func TestTCLedgerManyRecords(t *testing.T) {
	f := newLedgerFixture(t)
	for _, v := range ledgerVersions {
		for _, n := range []int{64, 128} {
			t.Run(v.name+"/"+strconv.Itoa(n), func(t *testing.T) {
				rng := rand.New(rand.NewPCG(383, uint64(n)))
				write := make([]int, n)
				for i := range write {
					write[i] = 512
				}
				wl := 512 * n
				s := newLedgerStream(t, rng, v.tls12, 0xFFFF0000, []int{300}, write, []int{200},
					[][3]int{{7, wl - 20, 0}})
				c := f.conn(t, s)
				c.publish(t, nil)
				var cuts []int
				for x := 1400; x < len(s.stream); x += 1400 {
					cuts = append(cuts, x)
				}
				c.cuts(t, cuts...)
				if lc := c.ledger(t); lc.RecNext-lc.RecFirst != uint32(n) {
					t.Fatalf("%d records kept, want %d", lc.RecNext-lc.RecFirst, n)
				}
				for _, r := range [][2]int{{s.writeOff, 1400}, {s.writeOff + 700, 2900},
					{len(s.stream) / 2, 2999}, {len(s.stream) - 1500, 1500}} {
					c.sendExact(t, r[0], r[1])
				}
			})
		}
	}
}

// TestTCLedgerNodeFull: with room for 8 records on the node, a write of 16
// records is patched in its first 8; the record that finds ledger_recs full
// is refused, and so are the placeholder's later records (left as written,
// under their own tags).
func TestTCLedgerNodeFull(t *testing.T) {
	f := newLedgerFixtureSized(t, 8, 0)
	rng := rand.New(rand.NewPCG(383, 20))
	write := make([]int, 16)
	for i := range write {
		write[i] = 600
	}
	s := newLedgerStream(t, rng, false, 5000, nil, write, nil, [][3]int{{10, 600*16 - 20, 0}})
	c := f.conn(t, s)
	c.publish(t, nil)
	full := ledgerCounter(t, f.objs, "ledger_refused_full")
	c.sendAll(t, 1400)
	if ledgerCounter(t, f.objs, "ledger_refused_full") != full+1 {
		t.Error("node limit refusal not counted once")
	}
	c.recordsAs(t, func(i int) bool { return i < 8 })
}

// TestTCLedgerMisfit: a record that cannot be the write's next one (a TLS
// 1.3 KeyUpdate among the write's records, a TLS 1.2 handshake record after
// its first byte) refuses the rest of the write; records already decided
// stay patched. A short last record is the write's.
func TestTCLedgerMisfit(t *testing.T) {
	f := newLedgerFixture(t)
	rng := rand.New(rand.NewPCG(383, 21))
	for _, c := range []struct {
		name    string
		tls12   bool
		write   []int
		ref     [3]int
		patched []bool // per record of the write list
		misfit  bool
	}{
		{"KeyUpdate first", false, []int{foreignRec(5), 1500, 700}, [3]int{100, 2000, 0}, []bool{false, false, false}, true},
		{"KeyUpdate inside", false, []int{1500, foreignRec(5), 700}, [3]int{100, 2000, 0}, []bool{true, false, false}, true},
		{"short record inside", false, []int{1500, 300, 700}, [3]int{100, 2300, 0}, []bool{true, false, false}, true},
		{"handshake inside", true, []int{1500, -40, 700}, [3]int{100, 2000, 0}, []bool{true, false, false}, true},
		{"short last record", false, []int{1500, 5}, [3]int{1490, 15, 0}, []bool{true, true}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newLedgerStream(t, rng, c.tls12, 3000, []int{200}, c.write, []int{100}, [][3]int{c.ref})
			cn := f.conn(t, s)
			cn.publish(t, nil)
			misfit := ledgerCounter(t, f.objs, "ledger_lost_misfit")
			cn.sendAll(t, 1000)
			if got := ledgerCounter(t, f.objs, "ledger_lost_misfit") - misfit; (got == 1) != c.misfit {
				t.Errorf("ledger_lost_misfit +%d", got)
			}
			// recs: the prefix record, then the write's list.
			cn.recordsAs(t, func(i int) bool { return i >= 1 && i <= len(c.patched) && c.patched[i-1] })
		})
	}
}

// TestTCLedgerSharedSourcePort: two live connections of a container with one
// source port and destination address, to two ports (Linux shares an
// ephemeral port across destinations), are two ledgers: both are patched,
// their segments interleaved.
func TestTCLedgerSharedSourcePort(t *testing.T) {
	f := newLedgerFixture(t)
	rng := rand.New(rand.NewPCG(383, 22))
	a := f.connPorts(t, newLedgerStream(t, rng, false, 1000, nil, []int{2000}, nil, [][3]int{{100, 900, 0}}), 42000, 443)
	sb := newLedgerStream(t, rng, true, 1000, nil, []int{2000}, nil, [][3]int{{500, 900, 0}})
	sb.refs[0].e.key.Prefix[6] = 99 // its own store entry
	b := f.connPorts(t, sb, 42000, 8443)
	a.publish(t, nil)
	b.publish(t, nil)
	for off := 0; off < len(a.s.stream) || off < len(b.s.stream); off += 700 {
		for _, c := range []*conn{a, b} {
			if off < len(c.s.stream) {
				c.sendExact(t, off, min(700, len(c.s.stream)-off))
			}
		}
	}
	a.done(t)
	b.done(t)
}

// TestTCLedgerInboxOtherSocket: an inbox published by another socket (its
// cookie is not the segment's) is not adopted: the write leaves as written.
func TestTCLedgerInboxOtherSocket(t *testing.T) {
	f := newLedgerFixture(t)
	rng := rand.New(rand.NewPCG(383, 23))
	s := newLedgerStream(t, rng, false, 1000, nil, []int{2000}, nil, [][3]int{{100, 900, 0}})
	c := f.conn(t, s)
	c.inboxCookie = 0x383383 // BPF_PROG_RUN's socket has another
	c.publish(t, nil)
	adopted := ledgerCounter(t, f.objs, "ledger_adopted")
	c.sendAll(t, 1000)
	if !bytes.Equal(c.rx, s.stream) {
		t.Errorf("another socket's write was applied: %s", firstDiff(c.rx, s.stream))
	}
	if ledgerCounter(t, f.objs, "ledger_adopted") != adopted {
		t.Error("another socket's write was adopted")
	}
}

// TestTCLedgerSweep: the lifecycle sweep deletes the records of a ledger
// that went away once they are LEDGER_REC_SWEEP_GRACE_NS past their expiry,
// and an idle ledger_conns entry; not before.
func TestTCLedgerSweep(t *testing.T) {
	f := newLedgerFixture(t)
	rng := rand.New(rand.NewPCG(383, 24))
	s := newLedgerStream(t, rng, false, 1000, nil, goRecordSizes(false, 6000), nil, [][3]int{{100, 5000, 0}})
	c := f.conn(t, s)
	c.publish(t, nil)
	c.cuts(t)
	lc := c.ledger(t)
	kept := int(lc.RecNext - lc.RecFirst)
	if kept < 2 {
		t.Fatalf("%d records kept", kept)
	}
	now := monotonicNow(t)
	if n, err := sweepLedgerRecs(f.objs.LedgerRecs, now); err != nil || n != 0 {
		t.Fatalf("swept %d live records: %v", n, err)
	}
	later := now + 25_000_000_000 + ledgerRecSweepGrace + 1_000_000_000
	if n, err := sweepLedgerRecs(f.objs.LedgerRecs, later); err != nil || n != kept {
		t.Fatalf("swept %d of %d expired records: %v", n, kept, err)
	}
	if n, err := sweepLedgerConns(f.objs.LedgerConns, now); err != nil || n != 0 {
		t.Fatalf("swept %d live ledgers: %v", n, err)
	}
	if n, err := sweepLedgerConns(f.objs.LedgerConns, now+ledgerIdleSweep+1_000_000_000); err != nil || n != 1 {
		t.Fatalf("swept %d idle ledgers, want 1: %v", n, err)
	}
}

// TestTCLedgerStrided: references cut by HTTP framing (a strided struct
// xor_ref, kloak#383 notes/framing-design.md): each piece patched where it
// is, the framing between them left alone, across records and segments;
// a record holding more pieces than the GHASH stage takes is refused, as
// written.
func TestTCLedgerStrided(t *testing.T) {
	f := newLedgerFixture(t)
	for _, v := range ledgerVersions {
		for _, w := range []struct {
			name    string
			sizes   []int
			refs    []ledgerRef
			patched bool
		}{
			// HTTP/2 DATA frames of 16000 bytes (9-byte headers), three
			// pieces in the first record; chunks of 100 bytes in the third.
			{"h2 and chunked", []int{16384, 16384, 16384, 100}, []ledgerRef{
				{off: 100, n: 32350, first: 50, period: 16000, gap: 9},
				{off: 40000, n: 203, first: 3, period: 100, gap: 8},
			}, true},
			// A piece in each of two records, the rest of a placeholder
			// begun in an earlier write.
			{"continued", []int{1000, 1000}, []ledgerRef{
				{off: 5, n: 1500, deltaOff: 700, first: 900, period: 600, gap: 30},
			}, true},
			// Six pieces in one record.
			{"too many pieces", []int{2000}, []ledgerRef{
				{off: 100, n: 60, first: 10, period: 10, gap: 5},
			}, false},
		} {
			t.Run(v.name+"/"+w.name, func(t *testing.T) {
				rng := rand.New(rand.NewPCG(383, 13))
				s := newLedgerStreamRefs(t, rng, v.tls12, 0x7FFFFF00, []int{300}, w.sizes, []int{1000}, w.refs)
				before := ledgerCounter(t, f.objs, "ledger_refused_spans")
				c := f.conn(t, s)
				c.publish(t, nil)
				for off := 0; off < len(s.stream); off += 1448 {
					c.send(t, off, min(1448, len(s.stream)-off))
				}
				want := s.stream
				if w.patched {
					want = s.expected
				}
				if !bytes.Equal(c.rx, want) {
					t.Fatalf("receiver's stream: %s", firstDiff(c.rx, want))
				}
				s.verify(t, c.rx, w.patched)
				if d := ledgerCounter(t, f.objs, "ledger_refused_spans") - before; (d != 0) == w.patched {
					t.Errorf("ledger_refused_spans +%d", d)
				}
				if !w.patched {
					return
				}
				// Random cuts on a fresh connection.
				c = f.conn(t, s)
				c.publish(t, nil)
				var cuts []int
				for x := 1 + rng.IntN(ledgerMaxSeg); x < len(s.stream); x += 1 + rng.IntN(ledgerMaxSeg) {
					cuts = append(cuts, x)
				}
				c.cuts(t, cuts...)
			})
		}
	}
}
