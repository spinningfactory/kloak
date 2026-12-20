//go:build linux

package ebpf

import (
	"crypto/aes"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"os"
	"runtime"
	"testing"
	"unsafe"

	ciliumebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// Mirrors of ledger.h / tls_uprobe.c.
const (
	membioCntBad      = 0x1 // MEMBIO_CNT_BAD
	membioCntBase     = 0x2 // MEMBIO_CNT_BASE
	membioCntTLS12    = 0x8 // MEMBIO_CNT_TLS12
	membioBindRandom  = 0x1 // MEMBIO_BIND_RANDOM
	membioBindCounted = 0x4 // MEMBIO_BIND_COUNTED
	kloakCipherAESGCM = 1   // KLOAK_CIPHER_AES_GCM
)

// clientHelloRecord returns the first record a crypto/tls client sends: its
// ClientHello.
func clientHelloRecord(t *testing.T) []byte {
	t.Helper()
	a, b := net.Pipe()
	defer func() { _ = a.Close(); _ = b.Close() }()
	go func() {
		_ = tls.Client(a, &tls.Config{ServerName: "membio.test", InsecureSkipVerify: true}).Handshake()
	}()
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(b, hdr); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, int(hdr[3])<<8|int(hdr[4]))
	if _, err := io.ReadFull(b, body); err != nil {
		t.Fatal(err)
	}
	return append(hdr, body...)
}

// tlsRec is a TLS record of total bytes, header included, of content type
// typ, random content; nonce >= 0 is written as a TLS 1.2 explicit nonce.
func tlsRec(t *testing.T, typ byte, total int, nonce int64) []byte {
	t.Helper()
	l := total - 5
	r := make([]byte, total)
	r[0], r[1], r[2], r[3], r[4] = typ, 3, 3, byte(l>>8), byte(l)
	if _, err := rand.Read(r[5:]); err != nil {
		t.Fatal(err)
	}
	if nonce >= 0 {
		binary.BigEndian.PutUint64(r[5:13], uint64(nonce))
	}
	return r
}

func concat(parts ...[]byte) []byte {
	var b []byte
	for _, p := range parts {
		b = append(b, p...)
	}
	return b
}

// fakeAEAD lays out, in this process's memory, what the tcp_sendmsg kprobe
// reads of a BoringSSL write key (membio_count_keystream): an SSLAEADContext
// whose AES-128 round keys sit at aeadToAESKey (AES_KEY.rounds 240 bytes
// on) and whose fixed nonce, the TLS 1.3 write IV, at aeadToNonce, and the
// SSL3_STATE.aead_write_ctx pointer to it (ptr). ks(seq) is the keystream
// block of the record of sequence number seq: what the record's first 16
// plaintext bytes are XORed with.
type fakeAEAD struct {
	buf []byte
	ptr *uint64
	ks  func(seq uint64) []byte
}

const (
	fakeAEADToAESKey = 288
	fakeAEADToNonce  = 584
)

func newFakeAEAD(t *testing.T) *fakeAEAD {
	t.Helper()
	key, iv := make([]byte, 16), make([]byte, 12)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(iv); err != nil {
		t.Fatal(err)
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	a := &fakeAEAD{buf: make([]byte, 1024), ptr: new(uint64)}
	copy(a.buf[fakeAEADToAESKey:], aes128RoundKeys(key))
	binary.LittleEndian.PutUint32(a.buf[fakeAEADToAESKey+240:], 10)
	copy(a.buf[fakeAEADToNonce:], iv)
	*a.ptr = uint64(uintptr(unsafe.Pointer(&a.buf[0])))
	a.ks = func(seq uint64) []byte {
		ctr := make([]byte, 16)
		copy(ctr, iv)
		for j := 0; j < 8; j++ {
			ctr[4+j] ^= byte(seq >> (56 - 8*j))
		}
		ctr[15] = 2
		out := make([]byte, 16)
		blk.Encrypt(out, ctr)
		return out
	}
	return a
}

// aes128RoundKeys expands an AES-128 key into its 176-byte encryption
// schedule (FIPS-197 5.2), as AES_KEY.rd_key holds it.
func aes128RoundKeys(key []byte) []byte {
	var sbox [256]byte
	// The S-box: the multiplicative inverse in GF(2^8), then the affine map.
	mul := func(a, b byte) byte {
		var p byte
		for ; b != 0; b >>= 1 {
			if b&1 != 0 {
				p ^= a
			}
			hi := a & 0x80
			a <<= 1
			if hi != 0 {
				a ^= 0x1b
			}
		}
		return p
	}
	for x := 0; x < 256; x++ {
		var inv byte
		for y := 1; y < 256 && x != 0; y++ {
			if mul(byte(x), byte(y)) == 1 {
				inv = byte(y)
				break
			}
		}
		s := inv
		for i := 1; i <= 4; i++ {
			s ^= inv<<i | inv>>(8-i)
		}
		sbox[x] = s ^ 0x63
	}
	rk := make([]byte, 176)
	copy(rk, key)
	rcon := byte(1)
	for i := 4; i < 44; i++ {
		tw := append([]byte(nil), rk[4*(i-1):4*i]...)
		if i%4 == 0 {
			tw = []byte{sbox[tw[1]] ^ rcon, sbox[tw[2]], sbox[tw[3]], sbox[tw[0]]}
			rcon = mul(rcon, 2)
		}
		for j := 0; j < 4; j++ {
			rk[4*i+j] = rk[4*(i-4)+j] ^ tw[j]
		}
	}
	return rk
}

// TestMemoryBIOCountedAnchor runs the tcp_sendmsg kprobes on the sends of a
// Bun-like memory-BIO connection (spinningfactory/kloak#383,
// briefs/membio-anchor-decision.md): its ClientHello, the sends before its
// count's first record, and the send that sets the count's base. The count
// (writes, the last one's references staged at its place after the others'
// ciphertext), the library's write_sequence and its write key (read by the
// kprobe through the count, here this process's memory: fakeAEAD) are
// seeded. The base is the one layout of the send whose record taken as the
// count's first is it: in TLS 1.3 its first block decrypts to the first
// counted write's opening bytes, in TLS 1.2 its explicit nonce is its
// sequence number. So a count that began after the connection's first
// writes, or after a KeyUpdate, is placed; a candidate of the count's
// lengths that is not its first record, or a key kloak cannot read, is
// refused and counted, never placed by a guess.
func TestMemoryBIOCountedAnchor(t *testing.T) {
	f := newInboxFixture(t, shadowSnapshot(t, realOfLen(300)))
	tgid := uint32(os.Getpid())
	one := uint8(1)
	if err := f.objs.TrackedTgids.Put(tgid, &one); err != nil {
		t.Fatal(err)
	}
	ksni, err := link.Kprobe("tcp_sendmsg", f.objs.BpfKprobeTcpSendmsgSni, nil)
	if err != nil {
		t.Skipf("cannot attach the SNI kprobe: %v", err)
	}
	t.Cleanup(func() { _ = ksni.Close() })
	addr := startDiscardServer(t)
	shadow := []byte(f.secrets[0].Shadow)
	want := f.wantRef(t, shadow, 100)
	const frag = 16384
	const finished13 = 58  // TLS_RECORD_HDR_LEN + 4 + 32 + 1 + 16
	const keyUpdate13 = 27 // TLS_RECORD_HDR_LEN + 4 + 1 + 1 + 16
	const finished12 = 45  // TLS_RECORD_HDR_LEN + 8 + 16 + 16
	ccs := []byte{20, 3, 3, 0, 1, 1}

	// The library's write_sequence, read by the kprobe at the count's seq_addr.
	seqNow := new(uint64)
	defer runtime.KeepAlive(seqNow)
	aead := newFakeAEAD(t)
	defer runtime.KeepAlive(aead)
	// The first counted write's opening bytes, and its first record as the
	// library seals it: its first block is them under the keystream of the
	// count's first sequence number.
	head := []byte("POST /v1/messages HTTP/1.1\r\n")[:16]
	type send struct {
		pre  [][]byte // sends before the count's first record is sealed
		base []byte   // the send that sets the base
	}
	for _, tc := range []struct {
		name    string
		tls12   bool
		seq0    uint64
		lens    []uint32 // the count's writes; the last carries the references
		sealed  uint64   // the count's records sealed at the base send
		flags   uint8    // the count's flags when seeded
		noIV    bool     // no fixed-nonce offset for the build
		sends   func(t *testing.T, first func(total int) []byte) send
		baseOff int // the count's first record's offset in the base send; -1: no base
		// what the base send does: published or the counter that went up
		published bool
		counter   string
		wantFlags uint8
	}{
		{name: "TLS 1.3, Finished in the first send", lens: []uint32{frag, frag}, sealed: 2,
			sends: func(t *testing.T, first func(int) []byte) send {
				return send{base: concat(ccs, tlsRec(t, 23, finished13, -1), first(frag+22), tlsRec(t, 23, frag+22, -1))}
			}, baseOff: 6 + finished13, published: true, wantFlags: membioCntBase},
		{name: "TLS 1.3, flight sent before", lens: []uint32{frag, frag}, sealed: 2,
			sends: func(t *testing.T, first func(int) []byte) send {
				return send{pre: [][]byte{concat(ccs, tlsRec(t, 23, finished13, -1))},
					base: concat(first(frag+22), tlsRec(t, 23, frag+22, -1))}
			}, baseOff: 0, published: true, wantFlags: membioCntBase},
		{name: "TLS 1.3, send one record short", lens: []uint32{2307, 2307}, sealed: 2,
			sends: func(t *testing.T, first func(int) []byte) send {
				return send{base: concat(ccs, tlsRec(t, 23, finished13, -1), first(2329))}
			}, baseOff: 6 + finished13, published: true, wantFlags: membioCntBase},
		{name: "TLS 1.3, records of a Finished's length", lens: []uint32{36, 36}, sealed: 2,
			sends: func(t *testing.T, first func(int) []byte) send {
				return send{base: concat(ccs, tlsRec(t, 23, finished13, -1), first(58), tlsRec(t, 23, 58, -1))}
			}, baseOff: 6 + finished13, published: true, wantFlags: membioCntBase},
		{name: "TLS 1.3, KeyUpdate restart", lens: []uint32{frag, frag}, sealed: 2,
			sends: func(t *testing.T, first func(int) []byte) send {
				return send{base: concat(tlsRec(t, 23, frag+22, -1), tlsRec(t, 23, keyUpdate13, -1),
					first(frag+22), tlsRec(t, 23, frag+22, -1))}
			}, baseOff: frag + 22 + keyUpdate13, published: true, wantFlags: membioCntBase},
		{name: "TLS 1.3 late count", seq0: 7, lens: []uint32{frag, frag}, sealed: 2,
			sends: func(t *testing.T, first func(int) []byte) send {
				return send{base: concat(tlsRec(t, 23, frag+22, -1), first(frag+22), tlsRec(t, 23, frag+22, -1))}
			}, baseOff: frag + 22, published: true, wantFlags: membioCntBase},
		{name: "TLS 1.3, mTLS flight of several records", lens: []uint32{frag, frag}, sealed: 2,
			sends: func(t *testing.T, first func(int) []byte) send {
				return send{base: concat(ccs, tlsRec(t, 23, frag+22, -1), tlsRec(t, 23, 900, -1),
					first(frag+22), tlsRec(t, 23, frag+22, -1))}
			}, baseOff: 6 + frag + 22 + 900, published: true, wantFlags: membioCntBase},
		{name: "TLS 1.3, a wrong candidate of the same length", seq0: 7, lens: []uint32{frag, frag}, sealed: 2,
			sends: func(t *testing.T, first func(int) []byte) send {
				return send{base: tlsRec(t, 23, frag+22, -1)}
			}, baseOff: -1, counter: "membio_base_ks_mismatch", wantFlags: membioCntBad},
		{name: "TLS 1.3, no fixed-nonce offset", lens: []uint32{frag, frag}, sealed: 2, noIV: true,
			sends: func(t *testing.T, first func(int) []byte) send {
				return send{base: concat(ccs, tlsRec(t, 23, finished13, -1), first(frag+22), tlsRec(t, 23, frag+22, -1))}
			}, baseOff: -1, counter: "membio_base_nokey", wantFlags: membioCntBad},
		{name: "TLS 1.3, no record of the count's lengths: waits", lens: []uint32{frag, frag}, sealed: 2,
			sends: func(t *testing.T, first func(int) []byte) send {
				return send{base: concat(ccs, tlsRec(t, 23, finished13, -1), tlsRec(t, 23, 1000, -1))}
			}, baseOff: -1, wantFlags: 0},
		{name: "TLS 1.2, Finished in the first send", tls12: true, seq0: 1, lens: []uint32{frag, frag}, sealed: 2,
			sends: func(t *testing.T, first func(int) []byte) send {
				return send{base: concat(ccs, tlsRec(t, 22, finished12, -1), tlsRec(t, 23, frag+29, 1), tlsRec(t, 23, frag+29, 2))}
			}, baseOff: 6 + finished12, published: true, wantFlags: membioCntTLS12 | membioCntBase},
		{name: "TLS 1.2 late count, placed by its nonces", tls12: true, seq0: 9, lens: []uint32{frag, frag}, sealed: 2,
			sends: func(t *testing.T, first func(int) []byte) send {
				return send{base: concat(tlsRec(t, 23, frag+29, 8), tlsRec(t, 23, frag+29, 9), tlsRec(t, 23, frag+29, 10))}
			}, baseOff: frag + 29, published: true, wantFlags: membioCntTLS12 | membioCntBase},
		{name: "TLS 1.2, nonces not the sequence: not placed", tls12: true, seq0: 9, lens: []uint32{frag, frag}, sealed: 2,
			sends: func(t *testing.T, first func(int) []byte) send {
				return send{base: concat(tlsRec(t, 23, frag+29, 100), tlsRec(t, 23, frag+29, 101))}
			}, baseOff: -1, wantFlags: membioCntTLS12},
		{name: "count disagreed", lens: []uint32{frag, frag}, sealed: 2, flags: membioCntBad,
			sends: func(t *testing.T, first func(int) []byte) send {
				return send{base: concat(ccs, tlsRec(t, 23, finished13, -1), first(frag+22), tlsRec(t, 23, frag+22, -1))}
			}, baseOff: -1, counter: "membio_unplaced", wantFlags: membioCntBad},
	} {
		t.Run(tc.name, func(t *testing.T) {
			overhead, nonce := 22, uint8(0)
			if tc.tls12 {
				overhead, nonce = 29, 8
			}
			// Only this connection's ClientHello in sni_state.
			var k uint64
			var sv sniStateVal
			for it := f.objs.SniState.Iterate(); it.Next(&k, &sv); {
				_ = f.objs.SniState.Delete(&k)
			}

			conn, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			// The socket's cookie, as tc generates it on the SYN in a pod.
			rc, err := conn.(*net.TCPConn).SyscallConn()
			if err != nil {
				t.Fatal(err)
			}
			var gerr error
			if err := rc.Control(func(fd uintptr) {
				_, gerr = unix.GetsockoptUint64(int(fd), unix.SOL_SOCKET, unix.SO_COOKIE)
			}); err != nil || gerr != nil {
				t.Fatal(err, gerr)
			}
			hello := clientHelloRecord(t)
			if _, err := conn.Write(hello); err != nil {
				t.Fatal(err)
			}
			var helloSeq uint32
			var random [32]byte
			found := 0
			for it := f.objs.SniState.Iterate(); it.Next(&k, &sv); {
				if sv.HelloSeen == 1 {
					helloSeq, random = sv.HelloSeq, sv.ClientRandom
					found++
				}
			}
			if found != 1 {
				t.Fatalf("%d ClientHellos in sni_state, want 1", found)
			}

			// The count after the last write's entry: the writes before it
			// committed, it open.
			var ct, recs uint64
			for _, l := range tc.lens[:len(tc.lens)-1] {
				r := (uint64(l) + frag - 1) / frag
				ct += uint64(l) + r*uint64(overhead)
				recs += r
			}
			last := tc.lens[len(tc.lens)-1]
			ck := tlsuprobeTlsRandomKey{R: random}
			cnt := tlsuprobeMembioCount{Ct: ct, Recs: recs, Seq0: tc.seq0,
				SeqAddr: uint64(uintptr(unsafe.Pointer(seqNow))), OpenLen: last,
				Frag: frag, Overhead: uint8(overhead), Flags: tc.flags, N_lens: uint8(len(tc.lens)),
				AeadAddr: uint64(uintptr(unsafe.Pointer(aead.ptr))), AeadToAeskey: fakeAEADToAESKey, AeadToNonce: fakeAEADToNonce}
			if tc.noIV {
				cnt.AeadToNonce = 0
			}
			copy(cnt.Head[:], head)
			if tc.tls12 {
				cnt.Flags |= membioCntTLS12
			}
			copy(cnt.Lens[:], tc.lens)
			*seqNow = tc.seq0 // nothing of the count sealed during the pre sends
			if err := f.objs.MembioCounts.Put(&ck, &cnt); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = f.objs.MembioCounts.Delete(&ck) })

			first := func(total int) []byte {
				r := tlsRec(t, 23, total, -1)
				ks := aead.ks(tc.seq0)
				for i := range 16 {
					r[5+i] = head[i] ^ ks[i]
				}
				return r
			}
			sd := tc.sends(t, first)
			preLen := 0
			for _, p := range sd.pre {
				if _, err := conn.Write(p); err != nil {
					t.Fatal(err)
				}
				preLen += len(p)
			}

			bind := uint8(membioBindRandom | membioBindCounted)
			pv := tlsuprobeXorPendingVal{
				SslPtr: 0x5151_0000, Tgid: tgid, Active: 1, MemoryBio: 1, H_valid: 1,
				PlaintextLen: last, CreatedAt: monotonicNow(t),
				CipherType: kloakCipherAESGCM, NonceLen: nonce,
				MembioBind: bind, MembioOvh: uint8(overhead), Frag: frag,
				BioWritten: ct, MembioSeq: tc.seq0 + recs, ClientRandom: random, RefCount: 1,
			}
			pv.GhashH[0] = 0x38
			for j := range pv.Refs[0].Key.Prefix {
				pv.Refs[0].Key.Prefix[j] = int8(want.key[j])
			}
			pv.Refs[0].Gen, pv.Refs[0].WriteOff, pv.Refs[0].DeltaOff, pv.Refs[0].Len, pv.Refs[0].First = want.gen, want.writeOff, want.deltaOff, want.len, want.len
			pk := tlsuprobeXorPendingKey{Tgid: tgid, Conn: membioConnID(random)}
			if err := f.objs.XorPending.Put(&pk, &pv); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = f.objs.XorPending.Delete(&pk) })
			qk := tlsuprobeMembioQueueKey{Tgid: tgid, Conn: pk.Conn}
			if err := f.objs.MembioQueue.Put(&qk, &tlsuprobeMembioQueueVal{Head: 0, Tail: 1}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = f.objs.MembioQueue.Delete(&qk) })

			*seqNow = tc.seq0 + tc.sealed
			all := make([]string, 0, len(debugEvents))
			for _, e := range debugEvents {
				all = append(all, e.name)
			}
			snap := f.counters(t, all...)
			if _, err := conn.Write(sd.base); err != nil {
				t.Fatal(err)
			}
			after := f.counters(t, all...)
			delta := func(n string) uint64 { return after[n] - snap[n] }
			var lk tlsuprobeLedgerKey
			copy(lk.DstIp[:], net.IPv4(127, 0, 0, 1).To16())
			local, remote := conn.LocalAddr().(*net.TCPAddr), conn.RemoteAddr().(*net.TCPAddr)
			lk.SrcPort = uint16(local.Port>>8) | uint16(local.Port&0xff)<<8
			lk.DstPort = uint16(remote.Port>>8) | uint16(remote.Port&0xff)<<8
			lk.CgroupId = f.cgroupID
			in, published := readPending(t, f.objs, lk)
			var lerr error
			if !published {
				lerr = ciliumebpf.ErrKeyNotExist
			}
			if err := f.objs.MembioCounts.Lookup(&ck, &cnt); err != nil {
				t.Fatal(err)
			}
			logDeltas := func() {
				for _, n := range all {
					if d := delta(n); d != 0 {
						t.Logf("%s +%d", n, d)
					}
				}
			}
			if cnt.Flags != tc.wantFlags {
				logDeltas()
				t.Errorf("count flags %#x, want %#x", cnt.Flags, tc.wantFlags)
			}

			if !tc.published {
				if lerr == nil {
					t.Errorf("published %d writes, want none", in.NextSeq-1)
				}
				if tc.counter == "" {
					// No base yet: the write waits for the send that gives one.
					var v tlsuprobeXorPendingVal
					if err := f.objs.XorPending.Lookup(&pk, &v); err != nil {
						logDeltas()
						t.Errorf("the write is no longer queued: %v", err)
					}
					return
				}
				if d := delta(tc.counter); d != 1 {
					logDeltas()
					t.Errorf("%s +%d, want +1", tc.counter, d)
				}
				return
			}
			if lerr != nil || delta("ledger_publish") != 1 {
				logDeltas()
				t.Fatalf("ledger_publish +%d (inbox: %v)", delta("ledger_publish"), lerr)
			}
			base := helloSeq + uint32(len(hello)+preLen+tc.baseOff)
			if cnt.BaseSeq != base {
				t.Errorf("count base %d (send start + %d), want %d (+%d)", cnt.BaseSeq,
					int(cnt.BaseSeq)-int(helloSeq)-len(hello)-preLen, base, tc.baseOff)
			}
			s := in.Slot[1]
			if got, wantSeq := s.WriteSeq, base+uint32(ct); got != wantSeq {
				t.Errorf("write anchored at %d (base + %d), want base + %d", got, got-base, ct)
			}
			if s.Flags != ledgerSlotMembio|ledgerSlotAnchored || s.Frag != frag || s.WriteLen != last {
				t.Errorf("slot flags %#x frag %d write_len %d, want anchored, %d, %d", s.Flags, s.Frag, s.WriteLen, frag, last)
			}
			if got := slotRefs(&in, 1); !slicesEqual(got, []ref{want}) {
				t.Errorf("refs %+v, want %+v", got, want)
			}
		})
	}
}

// membioConnID is membio_conn_id (bpf/tls_uprobe.c): a memory-BIO write's
// xor_pending_key.conn, the first 8 bytes of its ClientHello random.
func membioConnID(random [32]uint8) uint64 {
	return binary.NativeEndian.Uint64(random[:8])
}
