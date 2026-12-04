//go:build linux

package ebpf

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"math/big"
	"net"
	"os"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	ciliumebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"github.com/spinningfactory/kloak/pkg/secrets"
)

// Tests of the tcp_sendmsg kprobe's pending writes (kloak#383,
// notes/ledger-design.md "Pending writes"): each write with references is
// published in its connection's ledger_inbox entry, with the references the
// socket may carry, the H it is encrypted under and its write_seq anchor.

// inboxFixture is a verifyFixture with the tcp_sendmsg kprobe attached and
// this binary's crypto/tls offsets loaded, so the kprobe finds each write's
// H, and a TLS server of its own that sends nothing (no session tickets: a
// send of the server's, in this process, would take the client's pending
// write).
type inboxFixture struct {
	*verifyFixture
	cgroupID uint64
}

func newInboxFixture(t *testing.T, snapshot []secrets.Secret) *inboxFixture {
	t.Helper()
	f := newVerifyFixtureWith(t, snapshot)
	cgroupID := selfCgroupID(t)

	var st syscall.Stat_t
	if err := syscall.Stat("/proc/self/exe", &st); err != nil {
		t.Fatal(err)
	}
	_, offsets, err := DetectGoTLSOffsets("/proc/self/exe")
	if err != nil {
		t.Skipf("no crypto/tls offsets for this binary: %v", err)
	}
	key := tlsuprobeTlsBinaryKey{CgroupId: cgroupID, ExeInode: st.Ino}
	if err := f.objs.GoTlsOffsetConfig.Update(&key, &offsets, 0); err != nil {
		t.Fatal(err)
	}
	kp, err := link.Kprobe("tcp_sendmsg", f.objs.BpfKprobeTcpSendmsg, nil)
	if err != nil {
		t.Skipf("cannot attach the tcp_sendmsg kprobe: %v", err)
	}
	t.Cleanup(func() { _ = kp.Close() })
	f.addr = startQuietTLSServer(t)
	return &inboxFixture{verifyFixture: f, cgroupID: cgroupID}
}

// startQuietTLSServer starts a TLS server that reads everything its clients
// send and sends nothing after the handshake.
func startQuietTLSServer(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{
		Certificates:           []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		SessionTicketsDisabled: true,
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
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

// inboxConn is a client connection of the fixture's server.
type inboxConn struct {
	*tls.Conn
	fix    *inboxFixture
	keyLog bytes.Buffer
	key    tlsuprobeTcDestKey // its ledger_inbox / tc_pending key
	cookie uint64             // 0: none generated
}

// dial connects to the server; withCookie generates the socket's cookie
// first, as tc does on its SYN in a pod.
func (f *inboxFixture) dial(t *testing.T, withCookie bool) *inboxConn {
	t.Helper()
	c := &inboxConn{fix: f}
	conn, err := tls.Dial("tcp", f.addr, &tls.Config{InsecureSkipVerify: true, KeyLogWriter: &c.keyLog})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	c.Conn = conn
	local := conn.LocalAddr().(*net.TCPAddr)
	copy(c.key.DstIp[:], net.IPv4(127, 0, 0, 1).To16()) // v4-mapped
	c.key.SrcPort = uint16(local.Port>>8) | uint16(local.Port&0xff)<<8
	c.key.CgroupId = f.cgroupID
	if withCookie {
		raw, err := conn.NetConn().(*net.TCPConn).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var gerr error
		if err := raw.Control(func(fd uintptr) {
			c.cookie, gerr = unix.GetsockoptUint64(int(fd), unix.SOL_SOCKET, unix.SO_COOKIE)
		}); err != nil || gerr != nil {
			t.Fatal(err, gerr)
		}
	}
	return c
}

// write sends payload in one Write, with no write of this process pending
// before it. Returns CLOCK_MONOTONIC (bpf_ktime_get_ns) before and after.
func (c *inboxConn) write(t *testing.T, payload []byte) (before, after uint64) {
	t.Helper()
	if err := c.fix.objs.XorPending.Delete(uint32(os.Getpid())); err != nil && !errors.Is(err, ciliumebpf.ErrKeyNotExist) {
		t.Fatal(err)
	}
	before = monotonicNow(t)
	if _, err := c.Write(payload); err != nil {
		t.Fatal(err)
	}
	after = monotonicNow(t)
	return before, after
}

// inbox returns c's ledger_inbox entry.
func (f *inboxFixture) inbox(t *testing.T, c *inboxConn) (tlsuprobeLedgerInbox, bool) {
	t.Helper()
	var v tlsuprobeLedgerInbox
	err := f.objs.LedgerInbox.Lookup(&c.key, &v)
	if errors.Is(err, ciliumebpf.ErrKeyNotExist) {
		return v, false
	} else if err != nil {
		t.Fatal(err)
	}
	return v, true
}

// tcPending returns the offsets of the inline patches of c's tc_pending
// entry, nil without one.
func (f *inboxFixture) tcPending(t *testing.T, c *inboxConn) []uint32 {
	t.Helper()
	var v tlsuprobeTcPendingVal
	err := f.objs.TcPending.Lookup(&c.key, &v)
	if errors.Is(err, ciliumebpf.ErrKeyNotExist) {
		return nil
	} else if err != nil {
		t.Fatal(err)
	}
	offs := []uint32{}
	for i := 0; i < int(v.PatchCount) && i < len(v.Patches); i++ {
		offs = append(offs, v.Patches[i].SecretOffset)
	}
	return offs
}

// slotRefs returns the references of in's slot i.
func slotRefs(in *tlsuprobeLedgerInbox, i int) []ref {
	s := &in.Slot[i]
	var refs []ref
	for i := 0; i < int(s.N_refs) && i < len(s.Refs); i++ {
		r := s.Refs[i]
		var k [secrets.ShadowPrefixLen]byte
		for j, b := range r.Key.Prefix {
			k[j] = byte(b)
		}
		refs = append(refs, ref{string(k[:]), r.Gen, r.WriteOff, r.DeltaOff, r.Len})
	}
	return refs
}

// slotCsum is ledger_slot_csum of in's slot i: FNV-1a over its words
// before csum.
func slotCsum(t *testing.T, in *tlsuprobeLedgerInbox, i int) uint64 {
	t.Helper()
	var b bytes.Buffer
	if err := binary.Write(&b, binary.NativeEndian, in.Slot[i]); err != nil {
		t.Fatal(err)
	}
	if b.Len() != 160 {
		t.Fatalf("ledger_slot is %d bytes, want 160", b.Len())
	}
	h := uint64(0xcbf29ce484222325)
	for i := 0; i < 152; i += 8 {
		h = (h ^ binary.NativeEndian.Uint64(b.Bytes()[i:])) * 0x100000001b3
	}
	return h
}

// clientH is the GHASH key of c's client application traffic (TLS 1.3,
// first key: CLIENT_TRAFFIC_SECRET_0): AES_K(0^128), K from the secret.
func (c *inboxConn) clientH(t *testing.T) [16]byte {
	t.Helper()
	state := c.ConnectionState()
	if state.Version != tls.VersionTLS13 {
		t.Fatalf("TLS version %x, want 1.3", state.Version)
	}
	var newHash func() hash.Hash
	keyLen := 16
	switch state.CipherSuite {
	case tls.TLS_AES_128_GCM_SHA256:
		newHash = sha256.New
	case tls.TLS_AES_256_GCM_SHA384:
		newHash, keyLen = sha512.New384, 32
	default:
		t.Skipf("cipher suite %s is not AES-GCM", tls.CipherSuiteName(state.CipherSuite))
	}
	var secret []byte
	sc := bufio.NewScanner(bytes.NewReader(c.keyLog.Bytes()))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 3 && f[0] == "CLIENT_TRAFFIC_SECRET_0" {
			var err error
			if secret, err = hex.DecodeString(f[2]); err != nil {
				t.Fatal(err)
			}
		}
	}
	if secret == nil {
		t.Fatal("no CLIENT_TRAFFIC_SECRET_0 in the key log")
	}
	// HKDF-Expand-Label(secret, "key", "", keyLen), RFC 8446 7.1.
	label := "tls13 key"
	info := append([]byte{byte(keyLen >> 8), byte(keyLen), byte(len(label))}, label...)
	info = append(info, 0)
	key, err := hkdf.Expand(newHash, secret, string(info), keyLen)
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	var h [16]byte
	block.Encrypt(h[:], make([]byte, 16))
	return h
}

// TestKprobePublishesWrites: two writes on one connection, the first with a
// placeholder of each kind (inline-patched and too long for that), the
// second with one, are published in slots 1 and 2 of its entry, whole.
func TestKprobePublishesWrites(t *testing.T) {
	short, long := realOfLen(40), realOfLen(300)
	f := newInboxFixture(t, shadowSnapshot(t, short, long))
	a, b := []byte(f.secrets[0].Shadow), []byte(f.secrets[1].Shadow)
	w1 := append(append(append([]byte("GET / "), a...), " and "...), b...)
	w1 = append(w1, bytes.Repeat([]byte{'.'}, 30)...)
	w2 := append(bytes.Repeat([]byte{'-'}, 77), b...)
	want1 := []ref{f.wantRef(t, a, 6), f.wantRef(t, b, 6+len(a)+5)}
	want2 := []ref{f.wantRef(t, b, 77)}

	before := f.counters(t, "ledger_publish", "ledger_no_cookie", "kprobe_send_too_small")
	c := f.dial(t, true)
	t0, t1 := c.write(t, w1)
	if got := f.tcPending(t, c); len(got) != 1 || got[0] != 6 {
		t.Errorf("tc_pending patches at %v, want [6] (the short placeholder's)", got)
	}
	t2, t3 := c.write(t, w2)
	f.checkDeltas(t, before, map[string]uint64{"ledger_publish": 2, "ledger_no_cookie": 0, "kprobe_send_too_small": 0})

	in, ok := f.inbox(t, c)
	if !ok {
		t.Fatal("no ledger_inbox entry")
	}
	if in.Epoch == 0 || in.Epoch&1 == 0 || in.NextSeq != 3 || in.Cookie != c.cookie {
		t.Errorf("entry: epoch %#x next_seq %d cookie %d, want odd epoch, 3, %d", in.Epoch, in.NextSeq, in.Cookie, c.cookie)
	}
	h := c.clientH(t)
	for i, w := range []struct {
		payload []byte
		refs    []ref
		t0, t1  uint64
	}{{w1, want1, t0, t1}, {w2, want2, t2, t3}} {
		si := (i + 1) % len(in.Slot)
		s := in.Slot[si]
		if s.Seq != uint64(i+1) {
			t.Fatalf("slot %d: seq %d", i+1, s.Seq)
		}
		if got := slotRefs(&in, si); !slicesEqual(got, w.refs) {
			t.Errorf("write %d: refs %+v, want %+v", i+1, got, w.refs)
		}
		if s.WriteLen != uint32(len(w.payload)) || s.Version != 0x0304 || s.NonceLen != 0 || s.Flags != 0 || s.MembioId != 0 {
			t.Errorf("write %d: len %d version %#x nonce %d flags %d membio %d, want %d, TLS 1.3, 0, 0, 0",
				i+1, s.WriteLen, s.Version, s.NonceLen, s.Flags, s.MembioId, len(w.payload))
		}
		if s.H != h {
			t.Errorf("write %d: H %x, want %x", i+1, s.H, h)
		}
		if s.CreatedAt < w.t0 || s.CreatedAt > w.t1 {
			t.Errorf("write %d: created_at %d outside its Write [%d, %d]", i+1, s.CreatedAt, w.t0, w.t1)
		}
		if got := slotCsum(t, &in, si); s.Csum != got {
			t.Errorf("write %d: csum %#x, want %#x", i+1, s.Csum, got)
		}
	}
	// Each write is one record (TLS 1.3: header, plaintext, content type,
	// tag), whose header the next write's anchor follows.
	if got, want := in.Slot[2].WriteSeq-in.Slot[1].WriteSeq, uint32(5+len(w1)+1+16); got != want {
		t.Errorf("write_seq 2 - write_seq 1 = %d, want write 1's record, %d", got, want)
	}
	for _, i := range []int{0, 3} {
		if !reflect.ValueOf(in.Slot[i]).IsZero() {
			t.Errorf("slot %d is not empty: %+v", i, in.Slot[i])
		}
	}
}

// TestKprobeFiltersRefsPerSocket: a placeholder whose secret is restricted
// to a host the socket did not connect to is left out of the slot, and so
// is its inline patch; the write's other placeholder is published.
func TestKprobeFiltersRefsPerSocket(t *testing.T) {
	snapshot := shadowSnapshot(t, realOfLen(24), realOfLen(32))
	snapshot[0].Host = "api.example.com"
	f := newInboxFixture(t, snapshot)
	a, b := []byte(f.secrets[0].Shadow), []byte(f.secrets[1].Shadow)
	w := append(append(append([]byte("x-a: "), a...), "\r\nx-b: "...), b...)
	offB := 5 + len(a) + 7

	before := f.counters(t, "ledger_publish", "vip_sock_host_deny")
	c := f.dial(t, true)
	c.write(t, w)
	f.checkDeltas(t, before, map[string]uint64{"ledger_publish": 1, "vip_sock_host_deny": 1})

	in, ok := f.inbox(t, c)
	if !ok {
		t.Fatal("no ledger_inbox entry")
	}
	if got, want := slotRefs(&in, 1), []ref{f.wantRef(t, b, offB)}; !slicesEqual(got, want) {
		t.Errorf("refs %+v, want %+v", got, want)
	}
	if got := f.tcPending(t, c); len(got) != 1 || got[0] != uint32(offB) {
		t.Errorf("tc_pending patches at %v, want [%d]", got, offB)
	}
}

// TestKprobeNeedsCookie: without a socket cookie tc could not tell the
// connection from a later one behind the same key: the write is not
// published (today's tc path still gets it).
func TestKprobeNeedsCookie(t *testing.T) {
	f := newInboxFixture(t, shadowSnapshot(t, realOfLen(40)))
	a := []byte(f.secrets[0].Shadow)
	before := f.counters(t, "ledger_publish", "ledger_no_cookie")
	c := f.dial(t, false)
	c.write(t, append([]byte("k="), a...))
	if in, ok := f.inbox(t, c); ok && in.Cookie != 0 {
		// Another program on this host (bpf_get_socket_cookie) gave it one.
		t.Skipf("the socket got a cookie (%d) elsewhere", in.Cookie)
	}
	f.checkDeltas(t, before, map[string]uint64{"ledger_publish": 0, "ledger_no_cookie": 1})
	if _, ok := f.inbox(t, c); ok {
		t.Error("ledger_inbox entry published without a cookie")
	}
	if got := f.tcPending(t, c); len(got) != 1 {
		t.Errorf("tc_pending patches at %v, want 1", got)
	}
}

// checkDeltas checks the counters of before against want, by how much each
// grew.
func (f *inboxFixture) checkDeltas(t *testing.T, before, want map[string]uint64) {
	t.Helper()
	for n, w := range want {
		if d := debugCounter(t, f.objs, n) - before[n]; d != w {
			t.Errorf("%s +%d, want +%d", n, d, w)
		}
	}
}

func slicesEqual(a, b []ref) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
