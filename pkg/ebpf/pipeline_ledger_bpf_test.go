//go:build linux

package ebpf

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"hash"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	ciliumebpf "github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// The producer and the tc ledger together (kloak#383): real crypto/tls
// writes go through the uprobe (verified references) and the tcp_sendmsg
// kprobe (ledger_inbox), and the bytes the connection sent, captured on lo
// with their TCP sequence numbers, through tc_egress_patch -> tc_ledger ->
// tc_ghash_stage with BPF_PROG_RUN, cut into segments. The patched stream
// must decrypt, every record's tag valid, to the writes with the real
// values in place of the placeholders.

// loCapture records the TCP payloads lo sends.
type loCapture struct {
	fd   int
	mu   sync.Mutex
	segs []loSeg
	stop chan struct{}
	done chan struct{}
}

type loSeg struct {
	sport, dport uint16
	seq          uint32
	payload      []byte
}

func startLoCapture(t *testing.T) *loCapture {
	t.Helper()
	proto := uint16(unix.ETH_P_ALL<<8) | uint16(unix.ETH_P_ALL>>8) // htons
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(proto))
	if err != nil {
		t.Skipf("AF_PACKET: %v", err)
	}
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: proto, Ifindex: lo.Index}); err != nil {
		t.Fatal(err)
	}
	// Room for a burst of a few MiB (lo shows each packet twice), which the
	// default receive buffer drops: SO_RCVBUFFORCE needs CAP_NET_ADMIN, as
	// root has.
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 64<<20); err != nil {
		_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 64<<20)
	}
	tv := unix.NsecToTimeval(int64(50 * time.Millisecond))
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		t.Fatal(err)
	}
	c := &loCapture{fd: fd, stop: make(chan struct{}), done: make(chan struct{})}
	go c.run()
	t.Cleanup(c.close)
	return c
}

func (c *loCapture) run() {
	defer close(c.done)
	buf := make([]byte, 1<<17)
	for {
		select {
		case <-c.stop:
			return
		default:
		}
		n, from, err := unix.Recvfrom(c.fd, buf, 0)
		if err != nil {
			continue
		}
		// lo shows each packet twice: going out, and coming in.
		if ll, ok := from.(*unix.SockaddrLinklayer); !ok || ll.Pkttype != unix.PACKET_OUTGOING {
			continue
		}
		p := buf[14:n] // lo's Ethernet header is zeros
		if len(p) < 20 || p[0]>>4 != 4 || p[9] != unix.IPPROTO_TCP {
			continue
		}
		ihl := int(p[0]&0xf) * 4
		total := int(binary.BigEndian.Uint16(p[2:]))
		if total > len(p) || ihl+20 > total {
			continue
		}
		tcp := p[ihl:total]
		doff := int(tcp[12]>>4) * 4
		if doff > len(tcp) || doff == len(tcp) {
			continue
		}
		c.mu.Lock()
		c.segs = append(c.segs, loSeg{
			sport:   binary.BigEndian.Uint16(tcp[0:]),
			dport:   binary.BigEndian.Uint16(tcp[2:]),
			seq:     binary.BigEndian.Uint32(tcp[4:]),
			payload: append([]byte{}, tcp[doff:]...),
		})
		c.mu.Unlock()
	}
}

func (c *loCapture) close() {
	select {
	case <-c.stop:
	default:
		close(c.stop)
		<-c.done
		_ = unix.Close(c.fd)
	}
}

// covers reports whether a segment sport sent, captured so far, ends at or
// past the sequence number end.
func (c *loCapture) covers(sport uint16, end uint32) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, s := range c.segs {
		if s.sport == sport && int32(s.seq+uint32(len(s.payload))-end) >= 0 {
			return true
		}
	}
	return false
}

// stream returns the bytes sport sent (from its first payload byte, the
// ClientHello's), the sequence number of the first, and the other port.
func (c *loCapture) stream(t *testing.T, sport uint16) (base uint32, data []byte, dport uint16) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	var segs []loSeg
	for _, s := range c.segs {
		if s.sport == sport {
			segs = append(segs, s)
		}
	}
	if len(segs) == 0 {
		t.Fatalf("no segment from port %d captured", sport)
	}
	base = segs[0].seq
	sort.SliceStable(segs, func(i, j int) bool { return segs[i].seq-base < segs[j].seq-base })
	for _, s := range segs {
		off := int(s.seq - base)
		if off > len(data) {
			t.Fatalf("capture hole at %d", len(data))
		}
		if end := off + len(s.payload); end > len(data) {
			data = append(data, s.payload[len(data)-off:]...)
		}
	}
	return base, data, segs[0].dport
}

// clientAppKey derives the client's application traffic AEAD and IV (TLS
// 1.3, CLIENT_TRAFFIC_SECRET_0) from c's key log.
func (c *inboxConn) clientAppKey(t *testing.T) (cipher.AEAD, []byte) {
	t.Helper()
	return tls13ClientAppKey(t, c.ConnectionState().CipherSuite, c.keyLog.Bytes())
}

// tls13ClientAppKey derives a TLS 1.3 client's application traffic AEAD and
// IV from the CLIENT_TRAFFIC_SECRET_0 line of its key log (NSS format).
func tls13ClientAppKey(t *testing.T, suite uint16, keyLog []byte) (cipher.AEAD, []byte) {
	t.Helper()
	var newHash func() hash.Hash
	keyLen := 16
	switch suite {
	case tls.TLS_AES_128_GCM_SHA256:
		newHash = sha256.New
	case tls.TLS_AES_256_GCM_SHA384:
		newHash, keyLen = sha512.New384, 32
	default:
		t.Skipf("cipher suite %s is not AES-GCM", tls.CipherSuiteName(suite))
	}
	var secret []byte
	sc := bufio.NewScanner(bytes.NewReader(keyLog))
	for sc.Scan() {
		if f := strings.Fields(sc.Text()); len(f) == 3 && f[0] == "CLIENT_TRAFFIC_SECRET_0" {
			secret, _ = hex.DecodeString(f[2])
		}
	}
	if secret == nil {
		t.Fatal("no CLIENT_TRAFFIC_SECRET_0 in the key log")
	}
	expand := func(label string, n int) []byte {
		l := "tls13 " + label
		info := append([]byte{byte(n >> 8), byte(n), byte(len(l))}, l...)
		out, err := hkdf.Expand(newHash, secret, string(append(info, 0)), n)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	block, err := aes.NewCipher(expand("key", keyLen))
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	return aead, expand("iv", 12)
}

// openTLS13Records decrypts the TLS 1.3 application records of stream from
// off on (the first under the key's sequence number 0) with aead and iv,
// failing t on any tag that does not verify, and returns their content
// (padding and inner content type removed).
func openTLS13Records(t *testing.T, aead cipher.AEAD, iv, stream []byte, off int) []byte {
	t.Helper()
	var got []byte
	for seq := uint64(0); off < len(stream); seq++ {
		if off+5 > len(stream) || stream[off] != 0x17 {
			t.Fatalf("no application record at %d", off)
		}
		n := int(binary.BigEndian.Uint16(stream[off+3:]))
		if off+5+n > len(stream) {
			t.Fatalf("record %d at %d (%d bytes) runs past the %d captured bytes", seq, off, n, len(stream))
		}
		nonce := append([]byte{}, iv...)
		for i := 0; i < 8; i++ {
			nonce[4+i] ^= byte(seq >> (56 - 8*i))
		}
		pt, err := aead.Open(nil, nonce, stream[off+5:off+5+n], stream[off:off+5])
		if err != nil {
			t.Fatalf("record %d at %d (%d bytes): %v", seq, off, n, err)
		}
		pt = bytes.TrimRight(pt, "\x00")
		if len(pt) == 0 || pt[len(pt)-1] != 0x17 {
			t.Fatalf("record %d: inner content type", seq)
		}
		got = append(got, pt[:len(pt)-1]...)
		off += 5 + n
	}
	return got
}

// newPipelineFixture is an inboxFixture with tc's programs in their
// tail-call slots.
func newPipelineFixture(t *testing.T, reals ...string) *inboxFixture {
	t.Helper()
	// tc runs under BPF_PROG_RUN, whose sockets do not outlive a run: the
	// ledgers go in ledger_conns (ledger_storage_hash).
	f := newInboxFixtureObjs(t, loadTestObjectsLedgerHash(t), shadowSnapshot(t, reals...))
	wireTCLedger(t, f.objs)
	return f
}

// realStream is payloads with the real values of f's secrets in place of
// their placeholders.
func (f *inboxFixture) realStream(payloads ...[]byte) []byte {
	var want []byte
	for _, w := range payloads {
		for _, s := range f.secrets {
			w = bytes.ReplaceAll(w, []byte(s.Shadow), []byte(s.Real))
		}
		want = append(want, w...)
	}
	return want
}

// checkPipeline checks that the bytes c sent decrypt to want, every
// record's tag valid (pipelineReceived).
func (f *inboxFixture) checkPipeline(t *testing.T, c *inboxConn, capture *loCapture, writes int, want []byte) {
	t.Helper()
	got := f.pipelineReceived(t, c, capture, writes)
	if !bytes.Equal(got, want) {
		i := 0
		for i < len(got) && i < len(want) && got[i] == want[i] {
			i++
		}
		t.Fatalf("receiver got %d bytes, want %d; first difference at %d", len(got), len(want), i)
	}
}

// pipelineReceived runs the bytes c sent (captured), from its first
// published write's first header on, through tc, and returns what the
// receiver decrypts, failing if a record's tag is not valid. writes is the
// number of writes c published (tc adopts them only now).
func (f *inboxFixture) pipelineReceived(t *testing.T, c *inboxConn, capture *loCapture, writes int) []byte {
	t.Helper()
	in, ok := f.inbox(t, c)
	if !ok || in.NextSeq != uint64(writes+1) {
		t.Fatalf("ledger_inbox: entry %v, next_seq %d, want %d writes published", ok, in.NextSeq, writes)
	}
	// The capture reads asynchronously: wait for the last write's records,
	// header, nonce and tag included (a slow kernel VM takes far longer than
	// the usual few ms).
	sport := uint16(c.LocalAddr().(*net.TCPAddr).Port)
	last := in.Slot[writes]
	recs := (last.WriteLen + 16383) / 16384
	per := uint32(5 + 1 + 16) // TLS 1.3: header, content type, tag
	if last.Version == tlsVersion12 {
		per = 5 + 8 + 16 // header, explicit nonce, tag
	}
	end := last.WriteSeq + last.WriteLen + recs*per
	for deadline := time.Now().Add(10 * time.Second); !capture.covers(sport, end); {
		if time.Now().After(deadline) {
			t.Fatalf("the capture did not see the last write's records (up to seq %d) within 10 s", end)
		}
		time.Sleep(20 * time.Millisecond)
	}
	capture.close()
	// BPF_PROG_RUN runs tc on a socket of its own, whose cookie is not the
	// connection's: the ledger checks no cookie of 0.
	in.Cookie = 0
	storeInbox(t, f.objs, c.key, &in.tlsuprobeLedgerInbox)

	base, stream, dport := capture.stream(t, sport)
	anchor := int(in.Slot[1].WriteSeq - base)
	if anchor <= 0 || anchor >= len(stream) || stream[anchor] != 0x17 {
		t.Fatalf("write 1's anchor %d is not a record header in the %d captured bytes", anchor, len(stream))
	}

	// tc, in segments of at most 1460 bytes from write 1's first header.
	before := ledgerCounter(t, f.objs, "ledger_adopted")
	lo := netip.MustParseAddr("127.0.0.1")
	patched := append([]byte{}, stream...)
	for off := anchor; off < len(stream); {
		n := min(1460, len(stream)-off)
		frame := tcpFrame(lo, lo, sport, dport, base+uint32(off), stream[off:off+n])
		out := make([]byte, len(frame))
		ret, err := f.objs.TcEgressPatch.Run(&ciliumebpf.RunOptions{Data: frame, DataOut: out})
		if err != nil {
			t.Fatal(err)
		}
		if ret != tcPass {
			t.Fatalf("segment [%d, %d): verdict %d", off, off+n, int32(ret))
		}
		copy(patched[off:], out[l4Offset(out)+20:])
		off += n
	}
	if d := ledgerCounter(t, f.objs, "ledger_adopted") - before; d != uint64(writes) {
		t.Errorf("ledger adopted %d writes, want %d", d, writes)
	}

	// The receiver's view: every application record from write 1's on.
	aead, iv := c.clientAppKey(t)
	return openTLS13Records(t, aead, iv, patched, anchor)
}

// TestPipelineGoTLSToLedger: three writes on one connection, after the
// handshake: one record with a short and a 300-byte placeholder, a
// 3000-byte write whose 2000-byte placeholder spans Go's first records, and
// a 20 KiB one with a 12 KiB placeholder.
func TestPipelineGoTLSToLedger(t *testing.T) {
	f := newPipelineFixture(t, realOfLen(40), realOfLen(300), realOfLen(2000), realOfLen(12<<10))
	sh := func(i int) []byte { return []byte(f.secrets[i].Shadow) }
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	writes := [][]byte{
		cat([]byte("A: "), sh(0), []byte(" B: "), sh(1), bytes.Repeat([]byte{'.'}, 20)),
		cat(bytes.Repeat([]byte{'-'}, 500), sh(2), bytes.Repeat([]byte{'-'}, 500)),
		cat(bytes.Repeat([]byte{'='}, 3000), sh(3), bytes.Repeat([]byte{'='}, 5000)),
	}
	capture := startLoCapture(t)
	c := f.dial(t, true)
	for _, w := range writes {
		c.write(t, w)
	}
	f.checkPipeline(t, c, capture, len(writes), f.realStream(writes...))
}

// TestPipelineContinuationToLedger: a 4 KiB bufio.Writer cuts a 6000-byte
// placeholder over three writes (references with delta_off 0, 1096 and
// 5192), and a 300-byte one after it over the third and fourth.
func TestPipelineContinuationToLedger(t *testing.T) {
	f := newPipelineFixture(t, realOfLen(6000), realOfLen(300))
	payload := bytes.Join([][]byte{bytes.Repeat([]byte{'.'}, 3000), []byte(f.secrets[0].Shadow),
		bytes.Repeat([]byte{'.'}, 3238), []byte(f.secrets[1].Shadow), bytes.Repeat([]byte{'.'}, 100)}, nil)
	capture := startLoCapture(t)
	c := f.dial(t, true)
	before := debugCounter(t, f.objs, "xor_cont_match")
	w := bufio.NewWriterSize(c.Conn, 4096)
	for p := payload; len(p) > 0; {
		n := min(100, len(p))
		if _, err := w.Write(p[:n]); err != nil {
			t.Fatal(err)
		}
		p = p[n:]
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if d := debugCounter(t, f.objs, "xor_cont_match") - before; d != 3 {
		t.Errorf("xor_cont_match +%d, want +3", d)
	}
	f.checkPipeline(t, c, capture, 4, f.realStream(payload))
}
