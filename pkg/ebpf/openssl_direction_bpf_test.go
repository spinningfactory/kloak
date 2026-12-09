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

// osslFake is an OpenSSL 3.2+ connection as the kprobe walks it, SSL →
// rlayer.{rrl,wrl} → enc_ctx → algctx, at a table row's offsets, with a read
// and a write record layer side by side as in SSL_CONNECTION, in an anonymous
// mapping of this process.
type osslFake struct {
	mem []byte
	ssl uintptr
	off TLSOffsets
}

// osslFakeSide is one direction's objects in mem: its record layer, cipher
// context and GCM provider context.
type osslFakeSide struct{ rl, enc, algctx int }

func newOSSLFake(t *testing.T, off TLSOffsets, readH, writeH [16]byte) *osslFake {
	t.Helper()
	if off.WRLToEncCtx == 0 {
		t.Fatal("osslFake models the 4-hop chain (3.2+)")
	}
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
		put(int(side.rlField), base+uintptr(o.rl))
		put(o.rl+int(off.WRLToEncCtx), base+uintptr(o.enc))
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

// TestKprobeOpenSSLDirectionGate: a write staged for an OpenSSL 4.1.1
// connection is published with the write context's H at 4.1.1's own row; at
// 4.1.0's row (SSLToWRL 8 bytes short: the read record layer), or with the
// gate uncalibrated, it is not published at all, and the gate counts it.
func TestKprobeOpenSSLDirectionGate(t *testing.T) {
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
	addr := startDiscardServer(t)

	row := opensslOffsetTable["4.1.1"]
	readH := [16]byte{0xee, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 0xee}
	writeH := [16]byte{0x11, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0x11}
	fake := newOSSLFake(t, row, readH, writeH)

	shadow := []byte(f.secrets[0].Shadow)
	payload := append([]byte("Authorization: Bearer "), shadow...)
	r := f.wantRef(t, shadow, 22)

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
			val := bpfTLSOffsets{
				SSLToWRL:              tc.off.SSLToWRL,
				WRLToEncCtx:           tc.off.WRLToEncCtx,
				EncCtxToAlgctx:        tc.off.EncCtxToAlgctx,
				AlgctxToH:             tc.off.AlgctxToH,
				SSLToVersion:          tc.off.SSLToVersion,
				SSLToWBIO:             tc.off.SSLToWBIO,
				TLSLib:                bpfTLSLibOpenSSL,
				OsslAlgctxToGCMKey:    tc.off.AlgctxToGCMKey,
				OsslAlgctxToKS:        tc.off.AlgctxToKeySched,
				OsslAlgctxToVAESHKey1: tc.off.AlgctxToVAESHKey1,
				OsslEncCtxToEncrypt:   tc.off.EncCtxToEncrypt,
			}
			bk := tlsuprobeTlsBinaryKey{CgroupId: cgroupID, ExeInode: st.Ino}
			if err := f.objs.TlsOffsetConfig.Update(&bk, &val, 0); err != nil {
				t.Fatal(err)
			}

			conn, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			// Reading the cookie gives the socket one: the kprobe publishes
			// only for a socket that has one.
			raw, err := conn.(*net.TCPConn).SyscallConn()
			if err != nil {
				t.Fatal(err)
			}
			var cookie uint64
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
			lk.CgroupId = cgroupID

			// What the SSL_write uprobe stages for the write (kprobe walk
			// strategy: no H of its own).
			pv := tlsuprobeXorPendingVal{
				SslPtr:       uint64(fake.ssl),
				Tgid:         uint32(os.Getpid()),
				Active:       1,
				PlaintextLen: uint32(len(payload)),
				CreatedAt:    monotonicNow(t),
				RefCount:     1,
			}
			for j := range pv.Refs[0].Key.Prefix {
				pv.Refs[0].Key.Prefix[j] = int8(r.key[j])
			}
			pv.Refs[0].Gen, pv.Refs[0].WriteOff, pv.Refs[0].DeltaOff, pv.Refs[0].Len = r.gen, r.writeOff, r.deltaOff, r.len
			// Socket 0: a write whose socket the uprobe did not resolve, which
			// the process's next send takes (xor_pending_key).
			pk := tlsuprobeXorPendingKey{Tgid: uint32(os.Getpid())}
			if err := f.objs.XorPending.Put(&pk, &pv); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = f.objs.XorPending.Delete(&pk) })

			names := []string{"ledger_publish", "ossl_direction_gate_fail", "kprobe_bridge_h_fail"}
			before := f.counters(t, names...)
			// The send carries the write's TLS 1.3 record: header, the
			// ciphertext, its content type and tag.
			if _, err := conn.Write(make([]byte, 5+len(payload)+1+16)); err != nil {
				t.Fatal(err)
			}
			after := f.counters(t, names...)
			d := func(n string) uint64 { return after[n] - before[n] }

			var in tlsuprobeLedgerInbox
			lerr := f.objs.LedgerInbox.Lookup(&lk, &in)
			if lerr != nil && !errors.Is(lerr, ciliumebpf.ErrKeyNotExist) {
				t.Fatal(lerr)
			}
			if !tc.published {
				if d("ledger_publish") != 0 || lerr == nil {
					t.Fatalf("published (ledger_publish +%d): the write would go out with the read side's H", d("ledger_publish"))
				}
				if d("ossl_direction_gate_fail") != 1 || d("kprobe_bridge_h_fail") != 1 {
					t.Errorf("ossl_direction_gate_fail +%d kprobe_bridge_h_fail +%d, want +1, +1",
						d("ossl_direction_gate_fail"), d("kprobe_bridge_h_fail"))
				}
				return
			}
			if d("ledger_publish") != 1 || lerr != nil {
				t.Fatalf("ledger_publish +%d (entry: %v), want +1 (gate fail +%d, h_fail +%d)", d("ledger_publish"),
					lerr, d("ossl_direction_gate_fail"), d("kprobe_bridge_h_fail"))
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
