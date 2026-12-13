//go:build linux

package ebpf

import (
	"crypto/aes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"syscall"
	"testing"
	"unsafe"

	ciliumebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// Tests of the TLS version the tcp_sendmsg kprobe publishes for a BoringSSL
// (or Bun) write (kloak#383): it reads SSL → SSL3_STATE → version at the
// offsets the controller pushes (BoringSSLOffsets.S3ToVersion), so tc knows
// the records' layout and can map a write over several of them. An unknown
// version (no offset, a version not negotiated, not TLS 1.2 / 1.3) is
// published as such: tc then patches only a write that is exactly one record.

// bsslFake is a BoringSSL connection's objects as the kprobe walks them,
// SSL → s3 → aead_write_ctx → AES_KEY, at the "default" row's offsets, in an
// anonymous mapping of this process (Go's heap may not be walked by
// pointers it does not know about).
type bsslFake struct {
	mem               []byte
	ssl, s3, aead     uintptr
	off               BoringSSLOffsets
	sslAt, s3At, aeAt int // the objects' offsets in mem
}

func newBSSLFake(t *testing.T, aesKey []byte) *bsslFake {
	t.Helper()
	off := boringsslOffsetTable["default"]
	mem, err := unix.Mmap(-1, 0, 4096, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Munmap(mem) })
	f := &bsslFake{mem: mem, off: off, sslAt: 0, s3At: 512, aeAt: 1536}
	base := uintptr(unsafe.Pointer(&mem[0]))
	f.ssl, f.s3, f.aead = base+uintptr(f.sslAt), base+uintptr(f.s3At), base+uintptr(f.aeAt)
	binary.LittleEndian.PutUint64(mem[f.sslAt+int(off.SSLToS3):], uint64(f.s3))
	binary.LittleEndian.PutUint64(mem[f.s3At+int(off.S3ToAEAD):], uint64(f.aead))
	// AES_KEY: rd_key (the round keys in byte order, as BoringSSL's AES-NI
	// and ARMv8 key setup store them) then rounds.
	ks := aesKeySchedule(t, aesKey)
	copy(mem[f.aeAt+int(off.AEADToAESKey):], ks)
	binary.LittleEndian.PutUint32(mem[f.aeAt+int(off.AEADToAESKey)+AESKeyRoundsOff:], uint32(len(ks)/16-1))
	return f
}

// setVersion stores the connection's SSL3_STATE.version.
func (f *bsslFake) setVersion(v uint16) {
	binary.LittleEndian.PutUint16(f.mem[f.s3At+int(f.off.S3ToVersion):], v)
}

// aesKeySchedule is FIPS-197's key expansion of key (16 or 32 bytes), the
// round keys as bytes.
func aesKeySchedule(t *testing.T, key []byte) []byte {
	t.Helper()
	nk := len(key) / 4
	nr := map[int]int{4: 10, 8: 14}[nk]
	if nr == 0 {
		t.Fatalf("AES key of %d bytes", len(key))
	}
	sbox := func(b byte) byte { return kloakAESSbox[b] }
	w := make([]byte, 16*(nr+1))
	copy(w, key)
	rcon := byte(1)
	for i := nk; i < 4*(nr+1); i++ {
		tmp := append([]byte(nil), w[4*(i-1):4*i]...)
		if i%nk == 0 {
			tmp = []byte{sbox(tmp[1]) ^ rcon, sbox(tmp[2]), sbox(tmp[3]), sbox(tmp[0])}
			rcon = rcon<<1 ^ (rcon>>7)*0x1b
		} else if nk > 6 && i%nk == 4 {
			for j := range tmp {
				tmp[j] = sbox(tmp[j])
			}
		}
		for j := 0; j < 4; j++ {
			w[4*i+j] = w[4*(i-nk)+j] ^ tmp[j]
		}
	}
	return w
}

// kloakAESSbox is the AES S-box (FIPS-197 figure 7).
var kloakAESSbox = func() (s [256]byte) {
	// Multiplicative inverse in GF(2^8) then the affine map.
	p, q := byte(1), byte(1)
	for {
		p = p ^ p<<1 ^ (p>>7)*0x1b // p *= 3
		q ^= q << 1                // q /= 3
		q ^= q << 2
		q ^= q << 4
		if q&0x80 != 0 {
			q ^= 0x09
		}
		x := q ^ (q<<1 | q>>7) ^ (q<<2 | q>>6) ^ (q<<3 | q>>5) ^ (q<<4 | q>>4)
		s[p] = x ^ 0x63
		if p == 1 {
			break
		}
	}
	s[0] = 0x63
	return s
}()

// startDiscardServer accepts TCP connections and reads everything they
// send.
func startDiscardServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				_, _ = io.Copy(io.Discard, c)
			}()
		}
	}()
	return ln.Addr().String()
}

// TestKprobePublishesBoringSSLVersion: a write staged for a BoringSSL
// connection is published with the version its SSL3_STATE holds, TLS 1.2 or
// 1.3, and the H recomputed from its AES key; with no version offset, no
// negotiated version or another one, the version is unknown (0).
func TestKprobePublishesBoringSSLVersion(t *testing.T) {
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

	aesKey := []byte("kloak#383 bssl k")
	fake := newBSSLFake(t, aesKey)
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		t.Fatal(err)
	}
	var wantH [16]byte
	block.Encrypt(wantH[:], make([]byte, 16))

	shadow := []byte(f.secrets[0].Shadow)
	payload := append([]byte("Authorization: Bearer "), shadow...)
	r := f.wantRef(t, shadow, 22)

	for _, tc := range []struct {
		name        string
		s3ToVersion uint32
		version     uint16
		wantVersion uint16
		wantNonce   uint8
	}{
		{"TLS 1.3", fake.off.S3ToVersion, 0x0304, 0x0304, 0},
		{"TLS 1.2", fake.off.S3ToVersion, 0x0303, 0x0303, 8},
		{"not negotiated", fake.off.S3ToVersion, 0, 0, 0xFF},
		{"TLS 1.1", fake.off.S3ToVersion, 0x0302, 0, 0xFF},
		{"no version offset", 0, 0x0304, 0, 0xFF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake.setVersion(tc.version)
			val := bpfTLSOffsets{
				SSLToVersion:     0xFFFFFFFF,
				SSLToWBIO:        fake.off.SSLToWBIO,
				TLSLib:           bpfTLSLibBoringSSL,
				BsslSSLToS3:      fake.off.SSLToS3,
				BsslS3ToAEAD:     fake.off.S3ToAEAD,
				BsslAEADToAESKey: fake.off.AEADToAESKey,
				BsslS3ToVersion:  tc.s3ToVersion,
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
			pv.Refs[0].Gen, pv.Refs[0].WriteOff, pv.Refs[0].DeltaOff, pv.Refs[0].Len, pv.Refs[0].First = r.gen, r.writeOff, r.deltaOff, r.len, r.len
			// For no socket in particular (xor_pending_key): the kprobe of
			// the process's next send takes it.
			pk := tlsuprobeXorPendingKey{Tgid: uint32(os.Getpid())}
			if err := f.objs.XorPending.Put(&pk, &pv); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = f.objs.XorPending.Delete(&pk) })

			before := f.counters(t, "ledger_publish", "kprobe_send_too_small")
			// The send carries the write's record: header, explicit nonce,
			// the ciphertext and its tag (and TLS 1.3's content type).
			if _, err := conn.Write(make([]byte, 5+8+len(payload)+1+16)); err != nil {
				t.Fatal(err)
			}
			if d := debugCounter(t, f.objs, "ledger_publish") - before["ledger_publish"]; d != 1 {
				t.Fatalf("ledger_publish +%d, want +1 (kprobe_send_too_small +%d)", d,
					debugCounter(t, f.objs, "kprobe_send_too_small")-before["kprobe_send_too_small"])
			}

			var in tlsuprobeLedgerInbox
			if err := f.objs.LedgerInbox.Lookup(&lk, &in); errors.Is(err, ciliumebpf.ErrKeyNotExist) {
				t.Fatal("no ledger_inbox entry")
			} else if err != nil {
				t.Fatal(err)
			}
			if in.Cookie != cookie || in.NextSeq != 2 {
				t.Errorf("entry: cookie %d next_seq %d, want %d, 2", in.Cookie, in.NextSeq, cookie)
			}
			s := in.Slot[1]
			if s.Version != tc.wantVersion || s.NonceLen != tc.wantNonce {
				t.Errorf("version %#x nonce_len %d, want %#x, %d", s.Version, s.NonceLen, tc.wantVersion, tc.wantNonce)
			}
			if s.H != wantH {
				t.Errorf("H %x, want AES_K(0) %x", s.H, wantH)
			}
			if got, want := slotRefs(&in, 1), []ref{r}; !slicesEqual(got, want) {
				t.Errorf("refs %+v, want %+v", got, want)
			}
			if s.WriteLen != uint32(len(payload)) {
				t.Errorf("write_len %d, want %d", s.WriteLen, len(payload))
			}
			if got := slotCsum(t, &in.Slot[1]); s.Csum != got {
				t.Errorf("csum %#x, want %#x", s.Csum, got)
			}
		})
	}
}
