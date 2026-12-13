//go:build linux

package ebpf

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	ciliumebpf "github.com/cilium/ebpf"
)

// maxPatchLen is the longest patch the matrix tries at every length and
// alignment (the limit of tc's inline patches before the tc ledger): longer
// ones are tried at a few lengths, and the GHASH stage's own tests take
// spans of any length (TestTCGhashStageSpans).
const maxPatchLen = 128

// tlsNonceUnknown is TLS_NONCE_UNKNOWN: a slot whose TLS version the kprobe
// does not know.
const tlsNonceUnknown = 0xFF

// tcMSS is the TCP payload of a full segment on a 1500-byte MTU link with
// timestamps, where the matrix cuts records that span segments.
const tcMSS = 1448

// tcConn is one TLS connection as tc_egress_patch sees it: the AES-GCM
// protection of its records, done here with crypto/cipher, the TCP stream
// they leave on, and its state in the BPF maps (ledger_inbox: what the
// tcp_sendmsg kprobe published for its writes, with references to secret
// store entries of their own; the tc ledger's state, ledger_conns: the
// objects are loaded with ledger_storage_hash).
type tcConn struct {
	objs     *tlsuprobeObjects
	vers     uint16 // tls.VersionTLS12 or tls.VersionTLS13
	aead     cipher.AEAD
	h        [16]byte
	iv       []byte // TLS 1.3: the 12-byte write IV; TLS 1.2: the 4-byte implicit nonce
	recSeq   uint64 // the next record's sequence number
	tcpSeq   uint32 // the TCP sequence number of the stream's next byte
	src, dst netip.Addr
	sport    uint16
	tgid     uint32
	cgroupID uint64
	id       int
	// versionKnown: the kprobe publishes the write's TLS version (else the
	// ledger tells it from the record's length).
	versionKnown bool
	entries      []*stageEntry // the store entries of the writes staged
}

// tcRecord is an application_data record as the TLS library sent it.
type tcRecord struct {
	seq       uint32 // TCP sequence number of its first byte
	wire      []byte // header and body
	nonce     []byte
	aad       []byte // TLS 1.2's; TLS 1.3's is the record header
	plaintext []byte // its application data
}

// tcPatch is a placeholder in a write and the value tc patches in for it.
type tcPatch struct {
	off    int    // offset in the write's plaintext
	shadow []byte // the placeholder, as the app wrote it
	real   []byte // same length
}

// tcMembioWrites numbers the memory-BIO writes staged (ledger_slot.membio_id).
var tcMembioWrites atomic.Uint32

// newTCConn returns connection id (a distinct source port) of the given TLS
// version, with an AES key of keyLen bytes, its version known. objs must be
// loaded with ledger_storage_hash (loadTestObjectsLedgerHash) and wired
// (wireTCLedger). Its map entries are removed when the test ends.
func newTCConn(t *testing.T, objs *tlsuprobeObjects, cgroupID uint64, vers uint16, keyLen, id int) *tcConn {
	t.Helper()
	key := make([]byte, keyLen)
	for i := range key {
		key[i] = byte(id*31 + i)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	c := &tcConn{
		objs: objs, vers: vers, aead: aead,
		recSeq: uint64(id) << 8, tcpSeq: 1000 + uint32(id)<<20,
		src: netip.MustParseAddr("10.42.0.7"), dst: netip.AddrFrom4([4]byte{10, 43, byte(id >> 8), byte(id)}),
		sport: 40000 + uint16(id), tgid: 4343, cgroupID: cgroupID, id: id, versionKnown: true,
	}
	block.Encrypt(c.h[:], make([]byte, 16))
	ivLen := 12
	if vers == tls.VersionTLS12 {
		ivLen = 4
	}
	c.iv = bytes.Repeat([]byte{byte(id)}, ivLen)
	t.Cleanup(func() { c.forget(t) })
	return c
}

// ledgerKey is the connection's ledger_inbox and ledger_conns key.
func (c *tcConn) ledgerKey() tlsuprobeLedgerKey {
	return tlsuprobeLedgerKey{DstIp: c.dst.As16(), SrcPort: netPort(c.sport), DstPort: netPort(443), CgroupId: c.cgroupID}
}

// forget removes what the connection left in the maps: its inbox, its
// ledger and decided records (BPF_PROG_RUN's sockets acknowledge nothing,
// so the ledger would keep them for LEDGER_REC_TTL_NS), and its writes'
// store entries. Its next write starts a ledger of its own, at its anchor.
func (c *tcConn) forget(t *testing.T) {
	t.Helper()
	k := c.ledgerKey()
	var lc tlsuprobeLedgerConn
	if c.objs.LedgerConns.Lookup(&k, &lc) == nil {
		for ord := lc.RecFirst; ord != lc.RecNext; ord++ {
			_ = c.objs.LedgerRecs.Delete(&tlsuprobeLedgerRecKey{Id: lc.Id, Ord: ord})
		}
	}
	_ = c.objs.LedgerInbox.Delete(&k)
	_ = c.objs.LedgerConns.Delete(&k)
	for _, e := range c.entries {
		for idx := 0; idx*secretChunkLenForTest < len(e.delta); idx++ {
			_ = c.objs.SecretChunks.Delete(&tlsuprobeSecretChunkKey{Key: e.key, Gen: e.gen, Idx: uint32(idx)})
		}
	}
	c.entries = nil
}

func (c *tcConn) explicitNonceLen() int {
	if c.vers == tls.VersionTLS12 {
		return 8
	}
	return 0
}

// seal encrypts plaintext into the connection's next record, at the next
// TCP sequence number.
func (c *tcConn) seal(plaintext []byte) tcRecord {
	r := tcRecord{seq: c.tcpSeq, plaintext: bytes.Clone(plaintext)}
	var seq [8]byte
	binary.BigEndian.PutUint64(seq[:], c.recSeq)
	c.recSeq++
	hdr := []byte{0x17, 0x03, 0x03, 0, 0}
	if c.vers == tls.VersionTLS13 {
		r.nonce = bytes.Clone(c.iv)
		for i := range seq {
			r.nonce[4+i] ^= seq[i]
		}
		inner := append(bytes.Clone(plaintext), 0x17) // inner content type, no padding
		binary.BigEndian.PutUint16(hdr[3:], uint16(len(inner)+c.aead.Overhead()))
		r.wire = c.aead.Seal(bytes.Clone(hdr), r.nonce, inner, hdr)
	} else {
		r.nonce = append(bytes.Clone(c.iv), seq[:]...)
		r.aad = append(seq[:], 0x17, 0x03, 0x03, byte(len(plaintext)>>8), byte(len(plaintext)))
		binary.BigEndian.PutUint16(hdr[3:], uint16(8+len(plaintext)+c.aead.Overhead()))
		r.wire = c.aead.Seal(append(hdr, seq[:]...), r.nonce, plaintext, r.aad)
	}
	c.tcpSeq += uint32(len(r.wire))
	return r
}

// open decrypts a record's bytes as they left tc, and returns its
// application data, or why the receiver would reject it.
func (c *tcConn) open(r tcRecord, wire []byte) ([]byte, error) {
	if c.vers == tls.VersionTLS13 {
		inner, err := c.aead.Open(nil, r.nonce, wire[5:], wire[:5])
		if err != nil {
			return nil, err
		}
		if typ := inner[len(inner)-1]; typ != 0x17 {
			return inner[:len(inner)-1], fmt.Errorf("inner content type %#x, not application_data", typ)
		}
		return inner[:len(inner)-1], nil
	}
	// The explicit nonce as it left: tc must not have changed it.
	nonce := append(bytes.Clone(c.iv), wire[5:13]...)
	return c.aead.Open(nil, nonce, wire[13:], r.aad)
}

// write lays the patches' placeholders out in a write of n bytes of
// random plaintext.
func tcWrite(rng *rand.Rand, n int, patches ...tcPatch) []byte {
	p := make([]byte, n)
	for i := range p {
		p[i] = byte(rng.UintN(256))
	}
	for _, x := range patches {
		copy(p[x.off:], x.shadow)
	}
	return p
}

// patched returns the write as the receiver must get it: each placeholder
// replaced by its real value.
func tcPatched(write []byte, patches ...tcPatch) []byte {
	p := bytes.Clone(write)
	for _, x := range patches {
		copy(p[x.off:], x.real)
	}
	return p
}

// newTCPatch returns a patch of n random bytes at off.
func newTCPatch(rng *rand.Rand, off, n int) tcPatch {
	x := tcPatch{off: off, shadow: make([]byte, n), real: make([]byte, n)}
	for i := 0; i < n; i++ {
		x.shadow[i] = byte(rng.UintN(256))
		x.real[i] = byte(rng.UintN(256))
	}
	return x
}

// stage publishes, as the tcp_sendmsg kprobe does, a write of writeLen
// plaintext bytes carrying the patches, each a reference to a store entry
// of its own (shadow XOR real): anchored at writeSeq, the TCP sequence
// number of its first record, a socket BIO's or a memory-BIO write's (Node.js,
// Bun: the kprobe publishes it at its exact place in the stream).
func (c *tcConn) stage(t *testing.T, writeSeq uint32, membio bool, writeLen int, patches ...tcPatch) {
	t.Helper()
	if len(patches) > ghashJobMaxSpans {
		t.Fatalf("%d patches: a write carries %d references", len(patches), ghashJobMaxSpans)
	}
	k := c.ledgerKey()
	var in tlsuprobeLedgerInbox
	err := c.objs.LedgerInbox.Lookup(&k, &in)
	if errors.Is(err, ciliumebpf.ErrKeyNotExist) {
		in = tlsuprobeLedgerInbox{Epoch: 0x383, NextSeq: 1} // cookie 0: not checked (test runs get new sockets)
	} else if err != nil {
		t.Fatal(err)
	}
	sl := tlsuprobeLedgerSlot{Seq: in.NextSeq, CreatedAt: monotonicNow(t), H: c.h,
		WriteSeq: writeSeq, WriteLen: uint32(writeLen), NonceLen: tlsNonceUnknown, N_refs: uint16(len(patches))}
	if c.versionKnown {
		sl.Version, sl.NonceLen = c.vers, uint8(c.explicitNonceLen())
	}
	if membio {
		// The ledger decides a memory-BIO write once, node-wide: each id
		// is the process's and a write counter's, unique in the test.
		sl.Flags = ledgerSlotMembio | ledgerSlotAnchored // at its place, as the kprobe publishes it
		sl.MembioId = uint64(c.tgid)<<32 | uint64(tcMembioWrites.Add(1))
	}
	for i, x := range patches {
		e := &stageEntry{gen: 1, delta: make([]byte, len(x.shadow))}
		for j := range x.shadow {
			e.delta[j] = x.shadow[j] ^ x.real[j]
		}
		n := len(c.entries)
		for j, b := range []byte{'k', 'l', ':', 'm', byte(c.id >> 8), byte(c.id), byte(n >> 8), byte(n)} {
			e.key.Prefix[j] = int8(b)
		}
		e.put(t, c.objs)
		c.entries = append(c.entries, e)
		sl.Refs[i] = tlsuprobeXorRef{Key: e.key, Gen: e.gen, WriteOff: uint32(x.off), Len: uint32(len(x.shadow)), First: uint32(len(x.shadow))}
	}
	sl.Csum = slotCsum(t, &sl)
	in.Slot[sl.Seq%uint64(len(in.Slot))] = sl
	in.NextSeq++
	if err := c.objs.LedgerInbox.Update(&k, &in, ciliumebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
}

// segments cuts the stream of bytes starting at TCP sequence number seq into
// frames, at the given offsets into it.
func (c *tcConn) segments(stream []byte, seq uint32, cuts ...int) [][]byte {
	var frames [][]byte
	at := 0
	for _, cut := range append(cuts, len(stream)) {
		if cut <= at {
			continue
		}
		frames = append(frames, tcpFrame(c.src, c.dst, c.sport, 443, seq+uint32(at), stream[at:cut]))
		at = cut
	}
	return frames
}

// send runs each frame through tc_egress_patch, in order, and returns the
// TCP payloads that left, concatenated. A frame tc drops is sent again, as
// TCP would, up to 3 times: the ledger drops a segment it can't pass yet
// (one past a header it has not seen, or over its per-packet budget).
func (c *tcConn) send(t *testing.T, frames ...[]byte) []byte {
	t.Helper()
	var out []byte
	for _, f := range frames {
		var o []byte
		for try := 0; ; try++ {
			buf := make([]byte, len(f))
			ret, err := c.objs.TcEgressPatch.Run(&ciliumebpf.RunOptions{Data: f, DataOut: buf})
			if err != nil {
				t.Fatal(err)
			}
			if ret == tcPass {
				o = buf
				break
			}
			if ret != tcShot || try == 3 {
				t.Fatalf("frame at seq %d: verdict %d after %d tries", binary.BigEndian.Uint32(f[l4Offset(f)+4:]), int32(ret), try+1)
			}
		}
		out = append(out, o[l4Offset(o)+20:]...)
	}
	return out
}

// mssCuts returns the offsets at which TCP cuts a stream of n bytes into
// full segments of mss bytes.
func mssCuts(n, mss int) []int {
	var cuts []int
	for at := mss; at < n; at += mss {
		cuts = append(cuts, at)
	}
	return cuts
}

func concatRecords(recs ...tcRecord) []byte {
	var s []byte
	for _, r := range recs {
		s = append(s, r.wire...)
	}
	return s
}

// What the receiver makes of a record that left tc.
type recState int

const (
	recOriginal recState = iota // as the TLS library sent it
	recPatched                  // authenticates, to the plaintext with the real values in
	recBadTag                   // fails authentication: the receiver's bad_record_mac
	recWrong                    // authenticates, to another plaintext
)

func (s recState) String() string {
	return [...]string{"original", "patched", "bad tag", "wrong plaintext"}[s]
}

// tcVerdict is the receiver's view of each record of a stream, and why.
type tcVerdict struct {
	states []recState
	fixed  []bool // the record is what the receiver must get: patched, or original when it has no placeholder
	why    []string
}

// safe reports whether every record authenticates to what was written or
// to what had to be patched: nothing the receiver rejects or misreads.
func (v tcVerdict) safe() bool {
	for _, s := range v.states {
		if s == recBadTag || s == recWrong {
			return false
		}
	}
	return true
}

// patched reports whether the receiver gets every record as it must: the
// placeholders replaced, everything else intact.
func (v tcVerdict) patched() bool {
	for _, f := range v.fixed {
		if !f {
			return false
		}
	}
	return true
}

// is reports whether the records are in exactly these states.
func (v tcVerdict) is(states ...recState) bool {
	if len(states) != len(v.states) {
		return false
	}
	for i := range states {
		if states[i] != v.states[i] {
			return false
		}
	}
	return true
}

func (v tcVerdict) String() string {
	parts := make([]string, len(v.states))
	for i, s := range v.states {
		parts[i] = fmt.Sprintf("record %d %s", i+1, s)
		if v.why[i] != "" {
			parts[i] += " (" + v.why[i] + ")"
		}
	}
	return strings.Join(parts, ", ")
}

// judge decrypts each record of out, the bytes that left tc for the stream
// of recs (starting at recs[0]'s sequence number), and compares it to want,
// its application data with the real values in place of the placeholders.
func (c *tcConn) judge(t *testing.T, out []byte, recs []tcRecord, want [][]byte) tcVerdict {
	t.Helper()
	in := concatRecords(recs...)
	if len(out) != len(in) {
		t.Fatalf("%d bytes left tc, %d went in", len(out), len(in))
	}
	var v tcVerdict
	at := 0
	for i, r := range recs {
		w := out[at : at+len(r.wire)]
		at += len(r.wire)
		state, why := recOriginal, ""
		if !bytes.Equal(w, r.wire) {
			pt, err := c.open(r, w)
			switch {
			case err != nil && pt == nil:
				state, why = recBadTag, err.Error()
			case err != nil:
				state, why = recWrong, err.Error()
			case bytes.Equal(pt, want[i]):
				state = recPatched
			default:
				state, why = recWrong, diffRange(pt, want[i])
			}
		}
		v.states = append(v.states, state)
		v.why = append(v.why, why)
		v.fixed = append(v.fixed, state == recPatched || (state == recOriginal && bytes.Equal(r.plaintext, want[i])))
	}
	return v
}

// diffRange describes where got differs from want.
func diffRange(got, want []byte) string {
	first, last := -1, -1
	for i := range want {
		if got[i] != want[i] {
			if first < 0 {
				first = i
			}
			last = i
		}
	}
	return fmt.Sprintf("plaintext bytes %d..%d differ from the patched write's", first, last)
}

// checkPatched sends a one-record write of writeLen bytes carrying the
// patches through tc, in one frame (a GSO packet) or with mss in segments of
// that many bytes, and checks that the receiver gets it patched.
func (c *tcConn) checkPatched(t *testing.T, name string, rng *rand.Rand, mss, writeLen int, anchored, versionKnown bool, patches ...tcPatch) bool {
	t.Helper()
	c.forget(t)
	c.versionKnown = versionKnown
	write := tcWrite(rng, writeLen, patches...)
	r := c.seal(write)
	c.stage(t, r.seq, !anchored, writeLen, patches...)
	var cuts []int
	if mss > 0 {
		cuts = mssCuts(len(r.wire), mss)
	}
	frames := c.segments(r.wire, r.seq, cuts...)
	v := c.judge(t, c.send(t, frames...), []tcRecord{r}, [][]byte{tcPatched(write, patches...)})
	if !v.patched() {
		t.Errorf("%s (%d segments, anchored %v, version known %v): %s", name, len(frames), anchored, versionKnown, v)
		return false
	}
	return true
}

// TestTCPatchMatrix runs tc_egress_patch, the tc ledger and its GHASH stage
// on one-record writes in every layout: each patch length up to
// maxPatchLen at each GHASH block alignment, TLS 1.2 and 1.3, AES-128 and
// AES-256, patches ending on the record's last application byte, up to four
// patches per record, and records up to the 16 KiB maximum cut into
// segments, with placeholders up to 4000 bytes. Writes are socket-BIO and
// memory-BIO ones (decided once), anchored to their TCP sequence number,
// with the TLS version known or told from the record's length. Every record must
// decrypt, under crypto/cipher's GCM, to the write with the real values in
// place of the placeholders. BPF_PROG_RUN takes a frame of one page at most,
// so a record that fits one segment has at most ~3.5 KB here.
func TestTCPatchMatrix(t *testing.T) {
	objs := loadTestObjectsLedgerHash(t)
	wireTCLedger(t, objs)
	cgroupID := selfCgroupID(t)
	versions := []uint16{tls.VersionTLS12, tls.VersionTLS13}
	id := 0
	conn := func(t *testing.T, vers uint16, keyLen int) *tcConn {
		id++
		return newTCConn(t, objs, cgroupID, vers, keyLen, id)
	}
	// Each subtest stops at maxErrors: one bug fails most of a matrix.
	const maxErrors = 5

	t.Run("one patch", func(t *testing.T) {
		for _, vers := range versions {
			for align := 0; align < 16; align++ {
				t.Run(fmt.Sprintf("%s/align %d", tls.VersionName(vers), align), func(t *testing.T) {
					c := conn(t, vers, 16+16*(align&1))
					rng := rand.New(rand.NewPCG(uint64(vers), uint64(align)))
					errs := 0
					for n := 1; n <= maxPatchLen; n++ {
						// 0: the patch ends on the record's last application byte.
						for _, tail := range []int{0, 1 + n*7%41} {
							// The GHASH block the patch starts in: the first,
							// and up to ~2.9 KB into the record.
							block := []int{0, 1, 2, 7, 64, 180}[(n+tail)%6]
							off := 16*block + align
							name := fmt.Sprintf("%d bytes at offset %d, %d after", n, off, tail)
							if !c.checkPatched(t, name, rng, 0, off+n+tail, (n+align)%3 != 0, n%5 != 0, newTCPatch(rng, off, n)) {
								if errs++; errs == maxErrors {
									t.Fatal("stopping here")
								}
							}
						}
					}
				})
			}
		}
	})

	t.Run("several patches", func(t *testing.T) {
		for _, vers := range versions {
			for count := 2; count <= ghashJobMaxSpans; count++ {
				t.Run(fmt.Sprintf("%s/%d patches", tls.VersionName(vers), count), func(t *testing.T) {
					c := conn(t, vers, 16)
					rng := rand.New(rand.NewPCG(uint64(vers), uint64(count)))
					errs := 0
					for i := 0; i < 150; i++ {
						// Short and long patches, back to back or apart,
						// sharing GHASH blocks or not.
						off := rng.IntN(48)
						var patches []tcPatch
						var layout []string
						for p := 0; p < count; p++ {
							n := 1 + rng.IntN(maxPatchLen)
							if rng.IntN(2) == 0 {
								n = 1 + rng.IntN(16)
							}
							patches = append(patches, newTCPatch(rng, off, n))
							layout = append(layout, fmt.Sprintf("%d@%d", n, off))
							off += n + []int{0, 0, rng.IntN(16), rng.IntN(48)}[rng.IntN(4)]
						}
						end := patches[count-1].off + len(patches[count-1].shadow)
						tail := 0
						if i%2 == 1 {
							tail = 1 + rng.IntN(40)
						}
						name := fmt.Sprintf("patches %s, %d bytes after", strings.Join(layout, " "), tail)
						if !c.checkPatched(t, name, rng, 0, end+tail, i%3 != 0, true, patches...) {
							if errs++; errs == maxErrors {
								t.Fatal("stopping here")
							}
						}
					}
				})
			}
		}
	})

	// A record larger than a segment: the patch in its first segments, the
	// tag in its last. Up to the maximum record, whose first blocks take H
	// to the highest powers (~1025).
	t.Run("records spanning segments", func(t *testing.T) {
		for _, vers := range versions {
			for _, writeLen := range []int{tcMSS + 1, 4096, 8191, 16384} {
				t.Run(fmt.Sprintf("%s/%d bytes", tls.VersionName(vers), writeLen), func(t *testing.T) {
					c := conn(t, vers, 32)
					rng := rand.New(rand.NewPCG(uint64(vers), uint64(writeLen)))
					errs := 0
					for _, n := range []int{1, 15, 16, 17, 64, maxPatchLen - 1, maxPatchLen, 1000, 4000} {
						for _, align := range []int{0, 1, 8, 15} {
							off := 16*(n%5) + align
							if off+n > writeLen {
								continue
							}
							name := fmt.Sprintf("%d bytes at offset %d", n, off)
							if !c.checkPatched(t, name, rng, tcMSS, writeLen, n%2 == 0, true, newTCPatch(rng, off, n)) {
								if errs++; errs == maxErrors {
									t.Fatal("stopping here")
								}
							}
						}
					}
				})
			}
		}
	})
}
