//go:build linux

package ebpf

import (
	"encoding/binary"
	"errors"
	"net"
	"os"
	"syscall"
	"testing"
	"unsafe"

	ciliumebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// Tests of the data plane's direction gate on OpenSSL's chain walk
// (ossl_enc_ctx_encrypts): the tcp_sendmsg kprobe takes H only from a cipher
// context that encrypts. OpenSSL 4.1.1 moved SSL_CONNECTION.rlayer by 8
// bytes, so 4.1.0's SSLToWRL read rlayer.rrl, the read record layer: its GCM
// context passed every other check, and every tag kloak recomputed used the
// peer's H (bad_record_mac on every rewritten connection).

// osslFake is an OpenSSL connection as the kprobe walks it, at a table row's
// offsets, in an anonymous mapping of this process: SSL → rlayer.{rrl,wrl} →
// enc_ctx → algctx (3.2+, read and write record layers side by side as in
// SSL_CONNECTION), or SSL → enc_write_ctx → algctx (3.0/3.1, WRLToEncCtx 0,
// with a read context in the field before it).
type osslFake struct {
	mem []byte
	ssl uintptr
	off TLSOffsets
}

// osslFakeSide is one direction's objects in mem: its record layer (4-hop
// only), cipher context and GCM provider context.
type osslFakeSide struct{ rl, enc, algctx int }

// newOSSLFake lays the connection out at off; each GCM context points gcm.key
// at algctx + off.AlgctxToKeySched, where the build keeps its key schedule.
func newOSSLFake(t *testing.T, off TLSOffsets, readH, writeH [16]byte) *osslFake {
	t.Helper()
	mem, err := unix.Mmap(-1, 0, 64<<10, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Munmap(mem) })
	base := uintptr(unsafe.Pointer(&mem[0]))
	f := &osslFake{mem: mem, ssl: base, off: off}
	// TLS 1.3: the kprobe derives the records' nonce length from it.
	binary.LittleEndian.PutUint32(mem[off.SSLToVersion:], 0x0304)

	put := func(at int, v uintptr) { binary.LittleEndian.PutUint64(mem[at:], uint64(v)) }
	for _, side := range []struct {
		objs    osslFakeSide
		rlField uint32 // rlayer.rrl sits right before rlayer.wrl
		encrypt uint32
		h       [16]byte
	}{
		{osslFakeSide{rl: 8 << 10, enc: 24 << 10, algctx: 28 << 10}, off.SSLToWRL - 8, 0, readH},
		{osslFakeSide{rl: 16 << 10, enc: 25 << 10, algctx: 30 << 10}, off.SSLToWRL, 1, writeH},
	} {
		o := side.objs
		if off.WRLToEncCtx == 0 {
			put(int(side.rlField), base+uintptr(o.enc))
		} else {
			put(int(side.rlField), base+uintptr(o.rl))
			put(o.rl+int(off.WRLToEncCtx), base+uintptr(o.enc))
		}
		binary.LittleEndian.PutUint32(mem[o.enc+int(off.EncCtxToEncrypt):], side.encrypt)
		put(o.enc+int(off.EncCtxToAlgctx), base+uintptr(o.algctx))
		// A keyed GCM context: gcm.key points at its own ks (the GCM gate),
		// and GCM128_CONTEXT.H holds H as native-order u64 halves.
		put(o.algctx+int(off.AlgctxToGCMKey), base+uintptr(o.algctx)+uintptr(off.AlgctxToKeySched))
		binary.LittleEndian.PutUint64(mem[o.algctx+int(off.AlgctxToH):], binary.BigEndian.Uint64(side.h[:8]))
		binary.LittleEndian.PutUint64(mem[o.algctx+int(off.AlgctxToH)+8:], binary.BigEndian.Uint64(side.h[8:]))
	}
	return f
}

// osslKprobeFixture runs writes staged for an osslFake through the real
// tcp_sendmsg kprobe.
type osslKprobeFixture struct {
	f        *verifyFixture
	cgroupID uint64
	exeIno   uint64
	addr     string
	payload  []byte
	r        ref
}

func newOSSLKprobeFixture(t *testing.T) *osslKprobeFixture {
	t.Helper()
	f := newVerifyFixtureObjs(t, loadTestObjects(t), shadowSnapshot(t, realOfLen(40)))
	cgroupID := selfCgroupID(t)
	var st syscall.Stat_t
	if err := syscall.Stat("/proc/self/exe", &st); err != nil {
		t.Fatal(err)
	}
	kp, err := link.Kprobe("tcp_sendmsg", f.objs.BpfKprobeTcpSendmsg, nil)
	if err != nil {
		t.Skipf("cannot attach the tcp_sendmsg kprobe: %v", err)
	}
	t.Cleanup(func() { _ = kp.Close() })
	shadow := []byte(f.secrets[0].Shadow)
	return &osslKprobeFixture{
		f: f, cgroupID: cgroupID, exeIno: st.Ino, addr: startDiscardServer(t),
		payload: append([]byte("Authorization: Bearer "), shadow...),
		r:       f.wantRef(t, shadow, 22),
	}
}

// write pushes off as this process's OpenSSL offsets, stages a write for fake
// as the SSL_write uprobe would (kprobe walk strategy: no H of its own), sends
// its TLS 1.3 record, and returns the counters' deltas and the ledger_inbox
// entry, if the kprobe published one.
func (k *osslKprobeFixture) write(t *testing.T, fake *osslFake, off TLSOffsets, names ...string) (
	delta func(string) uint64, in tlsuprobeLedgerInbox, published bool, cookie uint64) {
	t.Helper()
	val := bpfTLSOffsets{
		SSLToWRL:              off.SSLToWRL,
		WRLToEncCtx:           off.WRLToEncCtx,
		EncCtxToAlgctx:        off.EncCtxToAlgctx,
		AlgctxToH:             off.AlgctxToH,
		SSLToVersion:          off.SSLToVersion,
		SSLToWBIO:             off.SSLToWBIO,
		TLSLib:                bpfTLSLibOpenSSL,
		OsslAlgctxToGCMKey:    off.AlgctxToGCMKey,
		OsslAlgctxToKS:        off.AlgctxToKeySched,
		OsslAlgctxToVAESHKey1: off.AlgctxToVAESHKey1,
		OsslEncCtxToEncrypt:   off.EncCtxToEncrypt,
		OsslAlgctxToKSAlt:     off.AlgctxToKeySchedAlt,
	}
	bk := tlsuprobeTlsBinaryKey{CgroupId: k.cgroupID, ExeInode: k.exeIno}
	if err := k.f.objs.TlsOffsetConfig.Update(&bk, &val, 0); err != nil {
		t.Fatal(err)
	}

	conn, err := net.Dial("tcp", k.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	// Reading the cookie gives the socket one: the kprobe publishes only for
	// a socket that has one.
	raw, err := conn.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var gerr error
	if err := raw.Control(func(fd uintptr) {
		cookie, gerr = unix.GetsockoptUint64(int(fd), unix.SOL_SOCKET, unix.SO_COOKIE)
	}); err != nil || gerr != nil {
		t.Fatal(err, gerr)
	}
	var lk tlsuprobeLedgerKey
	copy(lk.DstIp[:], net.IPv4(127, 0, 0, 1).To16())
	local, remote := conn.LocalAddr().(*net.TCPAddr), conn.RemoteAddr().(*net.TCPAddr)
	lk.SrcPort = uint16(local.Port>>8) | uint16(local.Port&0xff)<<8
	lk.DstPort = uint16(remote.Port>>8) | uint16(remote.Port&0xff)<<8
	lk.CgroupId = k.cgroupID

	pv := tlsuprobeXorPendingVal{
		SslPtr:       uint64(fake.ssl),
		Tgid:         uint32(os.Getpid()),
		Active:       1,
		PlaintextLen: uint32(len(k.payload)),
		CreatedAt:    monotonicNow(t),
		RefCount:     1,
	}
	r := k.r
	for j := range pv.Refs[0].Key.Prefix {
		pv.Refs[0].Key.Prefix[j] = int8(r.key[j])
	}
	pv.Refs[0].Gen, pv.Refs[0].WriteOff, pv.Refs[0].DeltaOff, pv.Refs[0].Len, pv.Refs[0].First = r.gen, r.writeOff, r.deltaOff, r.len, r.len
	// Socket 0: a write whose socket the uprobe did not resolve, which the
	// process's next send takes (xor_pending_key).
	pk := tlsuprobeXorPendingKey{Tgid: uint32(os.Getpid())}
	if err := k.f.objs.XorPending.Put(&pk, &pv); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = k.f.objs.XorPending.Delete(&pk) })

	names = append(names, "ledger_publish")
	before := k.f.counters(t, names...)
	// The send carries the write's TLS 1.3 record: header, the ciphertext,
	// its content type and tag.
	if _, err := conn.Write(make([]byte, 5+len(k.payload)+1+16)); err != nil {
		t.Fatal(err)
	}
	after := k.f.counters(t, names...)
	delta = func(n string) uint64 { return after[n] - before[n] }

	lerr := k.f.objs.LedgerInbox.Lookup(&lk, &in)
	if lerr != nil && !errors.Is(lerr, ciliumebpf.ErrKeyNotExist) {
		t.Fatal(lerr)
	}
	published = lerr == nil
	if published != (delta("ledger_publish") == 1) {
		t.Fatalf("ledger_publish +%d but inbox entry found=%v", delta("ledger_publish"), published)
	}
	return delta, in, published, cookie
}

// TestKprobeOpenSSLDirectionGate: a write staged for an OpenSSL 4.1.1
// connection is published with the write context's H at 4.1.1's own row; at
// 4.1.0's row (SSLToWRL 8 bytes short: the read record layer), or with the
// gate uncalibrated, it is not published at all, and the gate counts it.
func TestKprobeOpenSSLDirectionGate(t *testing.T) {
	k := newOSSLKprobeFixture(t)
	row := opensslOffsetTable["4.1.1"]
	readH := [16]byte{0xee, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 0xee}
	writeH := [16]byte{0x11, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0x11}
	fake := newOSSLFake(t, row, readH, writeH)

	stale := row
	stale.SSLToWRL = opensslOffsetTable["4.1.0"].SSLToWRL
	ungated := row
	ungated.EncCtxToEncrypt = 0

	for _, tc := range []struct {
		name      string
		off       TLSOffsets
		published bool
	}{
		{"own row: the write record layer", row, true},
		{"4.1.0's row: the read record layer", stale, false},
		{"gate not calibrated", ungated, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d, in, published, cookie := k.write(t, fake, tc.off, "ossl_direction_gate_fail", "kprobe_bridge_h_fail")
			if !tc.published {
				if published {
					t.Fatalf("published: the write would go out with the read side's H")
				}
				if d("ossl_direction_gate_fail") != 1 || d("kprobe_bridge_h_fail") != 1 {
					t.Errorf("ossl_direction_gate_fail +%d kprobe_bridge_h_fail +%d, want +1, +1",
						d("ossl_direction_gate_fail"), d("kprobe_bridge_h_fail"))
				}
				return
			}
			if !published {
				t.Fatalf("not published (gate fail +%d, h_fail +%d)",
					d("ossl_direction_gate_fail"), d("kprobe_bridge_h_fail"))
			}
			if d("ossl_direction_gate_fail") != 0 {
				t.Errorf("ossl_direction_gate_fail +%d on the write side", d("ossl_direction_gate_fail"))
			}
			if in.Cookie != cookie {
				t.Errorf("entry cookie %d, want %d", in.Cookie, cookie)
			}
			if s := in.Slot[1]; s.H != writeH {
				t.Errorf("H %x, want the write context's %x (read side: %x)", s.H, writeH, readH)
			}
		})
	}
}

// TestKprobeOpenSSLDistroGCMGate: Ubuntu 24.04's OpenSSL 3.0.13 keeps the GCM
// key schedule at 696, not upstream's 704 (opensslDistroLayouts). With the
// offsets kloak looks up for 3.0.13, the GCM self-pointer gate accepts that
// build's contexts as well as upstream's, each by exact equality; with the
// upstream row alone it refuses Ubuntu's (no H, the write goes out as
// written), which is what every Ubuntu 24.04 client got before.
func TestKprobeOpenSSLDistroGCMGate(t *testing.T) {
	k := newOSSLKprobeFixture(t)
	looked, row, ok := lookupOpenSSLOffsets("3.0.13")
	if !ok || looked.AlgctxToKeySchedAlt == 0 {
		t.Fatalf("lookupOpenSSLOffsets(3.0.13) = row %q ok %v alt %d: want a distro ks", row, ok, looked.AlgctxToKeySchedAlt)
	}
	upstream := opensslOffsetTable[row]
	ubuntu := upstream
	ubuntu.AlgctxToKeySched = looked.AlgctxToKeySchedAlt
	readH := [16]byte{0xee, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 0xee}
	writeH := [16]byte{0x30, 0x13, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0x30}

	for _, tc := range []struct {
		name      string
		build     TLSOffsets // the library's real layout
		off       TLSOffsets // what kloak pushes
		published bool
		alt       uint64
	}{
		{"Ubuntu's build, the looked-up offsets", ubuntu, looked, true, 1},
		{"upstream's build, the looked-up offsets", upstream, looked, true, 0},
		{"Ubuntu's build, the upstream row alone", ubuntu, upstream, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := newOSSLFake(t, tc.build, readH, writeH)
			d, in, published, _ := k.write(t, fake, tc.off, "ossl_gcm_gate_fail", "ossl_gcm_gate_alt", "kprobe_bridge_h_fail")
			if published != tc.published {
				t.Fatalf("published %v, want %v (gcm gate fail +%d, alt +%d, h_fail +%d)", published, tc.published,
					d("ossl_gcm_gate_fail"), d("ossl_gcm_gate_alt"), d("kprobe_bridge_h_fail"))
			}
			if d("ossl_gcm_gate_alt") != tc.alt {
				t.Errorf("ossl_gcm_gate_alt +%d, want +%d", d("ossl_gcm_gate_alt"), tc.alt)
			}
			if !published {
				if d("ossl_gcm_gate_fail") == 0 || d("kprobe_bridge_h_fail") != 1 {
					t.Errorf("ossl_gcm_gate_fail +%d kprobe_bridge_h_fail +%d, want > 0, +1",
						d("ossl_gcm_gate_fail"), d("kprobe_bridge_h_fail"))
				}
				return
			}
			if s := in.Slot[1]; s.H != writeH {
				t.Errorf("H %x, want the write context's %x", s.H, writeH)
			}
		})
	}
}
