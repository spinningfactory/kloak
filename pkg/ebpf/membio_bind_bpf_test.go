//go:build linux

package ebpf

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	ciliumebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// membioBindPy is an OpenSSL client on memory BIOs (Python's ssl.SSLObject
// over ssl.MemoryBIO, as asyncio's TLS transport does it), one thread like an
// event loop. On a first line on stdin it opens two connections, handshakes
// them and prints their local ports; on a second it runs the rounds and
// prints, per round, the offset in A's TLS stream of the write carrying the
// placeholder (A's bytes sent so far plus its BIO's bytes not sent yet).
// Each round: B encrypts a write of the same length with no placeholder, A
// encrypts round's write(s), B sends, then A sends: the send on B comes
// between A's write and its send, as on any event loop serving two
// connections. In round 1, A has an earlier write of the same length still
// in its BIO (a backlog): A's send carries both.
const membioBindPy = `
import socket, ssl, sys
host, port = sys.argv[1].rsplit(":", 1)
rounds = int(sys.argv[2])
pa, filler = bytes.fromhex(sys.argv[3]), bytes.fromhex(sys.argv[4])
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
class Conn:
    def __init__(self):
        self.s = socket.create_connection((host, int(port)))
        self.s.getsockopt(socket.SOL_SOCKET, 57, 8)  # SO_COOKIE, as tc makes it
        self.i, self.o = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.obj = ctx.wrap_bio(self.i, self.o, server_hostname="api.example.com")
        self.sent = 0
        while True:
            try:
                self.obj.do_handshake()
                break
            except ssl.SSLWantReadError:
                self.flush()
                d = self.s.recv(65536)
                if not d:
                    raise EOFError
                self.i.write(d)
        self.flush()
    def flush(self):
        d = self.o.read()
        if d:
            self.s.sendall(d)
            self.sent += len(d)
print("ready", flush=True)
sys.stdin.readline()
a, b = Conn(), Conn()
print(a.s.getsockname()[1], b.s.getsockname()[1], flush=True)
sys.stdin.readline()
offs = []
for r in range(rounds):
    b.obj.write(filler)
    if r == 1:
        a.obj.write(filler)
    offs.append(a.sent + a.o.pending)
    a.obj.write(pa)
    b.flush()
    a.flush()
print(" ".join(str(o) for o in offs), flush=True)
sys.stdin.readline()
`

// TestMemoryBIOBinding: OpenSSL memory-BIO writes of one process on two
// connections, writes of the same length on both (only A's carry a
// placeholder, of a write cut into two records), B's sends coming between
// each A write and its send. Each A write is published on A only, anchored
// at its exact place in A's TLS stream (the ClientHello's sequence number
// plus the bytes A's SSL wrote before it, a backlog in its BIO included);
// B's sends do not take it, nor meet it: A's writes are keyed by A's
// ClientHello random. Before the binding, the first send of the process
// (B's) took A's write; keyed by the process, B's sends met it and refused
// it (membio_other_conn).
func TestMemoryBIOBinding(t *testing.T) {
	f := newInboxFixture(t, shadowSnapshot(t, realOfLen(300)))

	const rounds = 3
	shadow := []byte(f.secrets[0].Shadow)
	// 20000 bytes: OpenSSL cuts it into 16384 + 3616; the placeholder
	// straddles the cut.
	pa := bytes.Join([][]byte{bytes.Repeat([]byte{'-'}, 16300), shadow,
		bytes.Repeat([]byte{'-'}, 20000-16300-len(shadow))}, nil)
	filler := bytes.Repeat([]byte{'='}, len(pa))
	want := f.wantRef(t, shadow, 16300)

	py := startMembioPy(t, f, membioBindPy, 2, strconv.Itoa(rounds), hex.EncodeToString(pa), hex.EncodeToString(filler))
	keys, readLine, stdin := py.keys, py.readLine, py.stdin

	other := debugCounter(t, f.objs, "membio_other_conn")
	if _, err := io.WriteString(stdin, "go\n"); err != nil {
		t.Fatal(err)
	}
	var offs []uint32
	for _, s := range strings.Fields(readLine()) {
		o, err := strconv.ParseUint(s, 10, 32)
		if err != nil {
			t.Fatalf("python: offsets %q", s)
		}
		offs = append(offs, uint32(o))
	}
	if len(offs) != rounds {
		t.Fatalf("python: %d offsets, want %d", len(offs), rounds)
	}

	dump := func() {
		for _, e := range debugEvents {
			if v := debugCounter(t, f.objs, e.name); v != 0 {
				t.Logf("%s = %d", e.name, v)
			}
		}
	}
	in, ok := readPending(t, f.objs, keys[0])
	if !ok {
		dump()
		t.Fatal("connection A: no ledger_inbox entry")
	}
	if got := int(in.NextSeq) - 1; got != rounds {
		dump()
		t.Fatalf("connection A published %d writes, want %d", got, rounds)
	}
	// A's ClientHello: the sni_state entry whose sequence number places the
	// first write at its offset (the other is B's).
	var helloSeqs []uint32
	var sk uint64
	var sv sniStateVal
	for it := f.objs.SniState.Iterate(); it.Next(&sk, &sv); {
		if sv.HelloSeen == 1 {
			helloSeqs = append(helloSeqs, sv.HelloSeq)
		}
	}
	first := in.Slot[1]
	found := false
	for _, h := range helloSeqs {
		if first.WriteSeq == h+offs[0] {
			found = true
		}
	}
	if !found {
		t.Errorf("first write anchored at %d: no ClientHello at %d bytes before it (hellos %v)",
			first.WriteSeq, offs[0], helloSeqs)
	}
	for r := 0; r < rounds; r++ {
		s := uint64(r + 1)
		sl := &in.Slot[s]
		if sl.Seq != s {
			t.Fatalf("slot of publish %d holds %d", s, sl.Seq)
		}
		refs := slotRefs(&in, int(s))
		if sl.Flags != ledgerSlotMembio|ledgerSlotAnchored || int(sl.WriteLen) != len(pa) ||
			len(refs) != 1 || refs[0] != want {
			t.Errorf("publish %d: flags %#x, %d bytes, refs %v; want anchored, %d bytes, %v",
				s, sl.Flags, sl.WriteLen, refs, len(pa), want)
		}
		if got, want := sl.WriteSeq-first.WriteSeq, offs[r]-offs[0]; got != want {
			t.Errorf("publish %d anchored %d bytes after the first, want %d", s, got, want)
		}
	}
	if err := f.objs.LedgerInbox.Lookup(&keys[1], &in.tlsuprobeLedgerInbox); err == nil {
		t.Errorf("connection B published %d writes, want none", in.NextSeq-1)
	} else if !errors.Is(err, ciliumebpf.ErrKeyNotExist) {
		t.Fatal(err)
	}
	// A's writes are keyed by A's connection (xor_pending_key.conn): B's
	// sends do not find them at all, so none is refused as another
	// connection's either.
	if d := debugCounter(t, f.objs, "membio_other_conn") - other; d != 0 {
		t.Errorf("membio_other_conn +%d: B's sends met A's writes", d)
	}
}

// membioPy is a Python memory-BIO client (ssl.SSLObject over the system
// OpenSSL) with kloak's probes attached as the controller attaches them for
// Python (the libcrypto hook), and the SNI kprobe.
type membioPy struct {
	stdin    io.WriteCloser
	readLine func() string
	keys     []tlsuprobeLedgerKey // its connections' ledger_inbox keys, in the order it printed their ports
}

// startMembioPy runs script with f's server address and args. The script
// prints "ready", and on a first line on stdin opens conns connections and
// prints their local ports.
func startMembioPy(t *testing.T, f *inboxFixture, script string, conns int, args ...string) *membioPy {
	t.Helper()
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("no python3")
	}
	cgroupID := f.cgroupID
	one := uint8(1)
	if err := f.objs.TrackedCgroups.Put(cgroupID, &one); err != nil {
		t.Fatal(err)
	}
	ksni, err := link.Kprobe("tcp_sendmsg", f.objs.BpfKprobeTcpSendmsgSni, nil)
	if err != nil {
		t.Skipf("cannot attach the SNI kprobe: %v", err)
	}
	t.Cleanup(func() { _ = ksni.Close() })

	cmd := exec.Command(py, append([]string{"-c", script, f.addr}, args...)...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stdin.Close(); _ = cmd.Wait() })
	out := bufio.NewReader(stdout)
	readLine := func() string {
		t.Helper()
		ch := make(chan string, 1)
		go func() {
			l, err := out.ReadString('\n')
			if err != nil {
				l = "error: " + err.Error()
			}
			ch <- strings.TrimSpace(l)
		}()
		select {
		case l := <-ch:
			return l
		case <-time.After(30 * time.Second):
			t.Fatal("python client timed out")
			return ""
		}
	}
	if l := readLine(); l != "ready" {
		t.Fatalf("python: %q", l)
	}
	pid := cmd.Process.Pid
	tgid := uint32(pid)
	if err := f.objs.TrackedTgids.Put(tgid, &one); err != nil {
		t.Fatal(err)
	}
	// The probes as the controller attaches them for Python (libcrypto hook).
	lib, crypto := mappedLib(t, pid, "libssl.so"), mappedLib(t, pid, "libcrypto.so")
	_, _, offsets, err := DetectOpenSSLVersion(pid, crypto)
	if err != nil {
		t.Skipf("%s: %v", crypto, err)
	}
	val := bpfTLSOffsets{
		SSLToWRL: offsets.SSLToWRL, WRLToEncCtx: offsets.WRLToEncCtx, EncCtxToAlgctx: offsets.EncCtxToAlgctx,
		AlgctxToH: offsets.AlgctxToH, SSLToVersion: offsets.SSLToVersion, SSLToWBIO: offsets.SSLToWBIO,
		TLSLib: bpfTLSLibOpenSSL, OsslEncCtxToEncrypt: offsets.EncCtxToEncrypt,
		OsslAlgctxToGCMKey: offsets.AlgctxToGCMKey, OsslAlgctxToKS: offsets.AlgctxToKeySched,
		OsslAlgctxToKSAlt: offsets.AlgctxToKeySchedAlt, OsslAlgctxToVAESHKey1: offsets.AlgctxToVAESHKey1,
		OsslSSLToClientRandom: offsets.SSLToClientRandom, OsslBIOToNumWrite: offsets.BIOToNumWrite,
	}
	if err := f.objs.TlsOffsetConfig.Put(&tlsuprobeTlsBinaryKey{CgroupId: cgroupID}, &val); err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	if err := syscall.Stat(fmt.Sprintf("/proc/%d/exe", pid), &st); err != nil {
		t.Fatal(err)
	}
	hook := strategyLibcryptoHook
	if err := f.objs.TlsStrategy.Put(&tlsuprobeTlsBinaryKey{CgroupId: cgroupID, ExeInode: st.Ino}, &hook); err != nil {
		t.Fatal(err)
	}
	if err := f.objs.ProgArray.Put(uint32(2), uint32(f.objs.BpfH_extract.FD())); err != nil {
		t.Fatal(err)
	}
	opts := &link.UprobeOptions{PID: pid}
	attach := func(path, sym string, prog *ciliumebpf.Program, ret bool) bool {
		ex, err := link.OpenExecutable(path)
		if err != nil {
			t.Fatal(err)
		}
		up := ex.Uprobe
		if ret {
			up = ex.Uretprobe
		}
		l, err := up(sym, prog, opts)
		if err != nil {
			return false
		}
		t.Cleanup(func() { _ = l.Close() })
		return true
	}
	for _, sym := range []string{"SSL_write", "SSL_write_ex"} {
		if !attach(lib, sym, f.objs.BpfUprobeSslWrite, false) {
			t.Skipf("no %s in %s", sym, lib)
		}
	}
	hooked := false
	for _, sym := range []string{"EVP_CipherInit_ex", "EVP_CipherInit_ex2"} {
		if attach(crypto, sym, f.objs.BpfUprobeEvpCipherInit, false) &&
			attach(crypto, sym, f.objs.BpfUretprobeEvpCipherInit, true) {
			hooked = true
		}
	}
	if !hooked {
		t.Skipf("no EVP_CipherInit_ex in %s", crypto)
	}

	if _, err := io.WriteString(stdin, "connect\n"); err != nil {
		t.Fatal(err)
	}
	ports := strings.Fields(readLine())
	if len(ports) != conns {
		t.Fatalf("python: ports %q", ports)
	}
	remote, err := net.ResolveTCPAddr("tcp", f.addr)
	if err != nil {
		t.Fatal(err)
	}
	keys := make([]tlsuprobeLedgerKey, conns)
	for i, p := range ports {
		port, err := strconv.Atoi(p)
		if err != nil {
			t.Fatal(err)
		}
		copy(keys[i].DstIp[:], net.IPv4(127, 0, 0, 1).To16())
		keys[i].SrcPort = uint16(port>>8) | uint16(port&0xff)<<8
		keys[i].DstPort = uint16(remote.Port>>8) | uint16(remote.Port&0xff)<<8
		keys[i].CgroupId = cgroupID
	}
	return &membioPy{stdin: stdin, readLine: readLine, keys: keys}
}

// membioThreadsPy: two connections, each written and flushed by its own
// thread: every round, both threads write their payload, then (a barrier
// later) both send it, so each connection's write is staged while the
// other's is too, as two event loops on two threads do.
const membioThreadsPy = `
import socket, ssl, sys, threading
host, port = sys.argv[1].rsplit(":", 1)
rounds = int(sys.argv[2])
payloads = [bytes.fromhex(h) for h in sys.argv[3:]]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
class Conn:
    def __init__(self):
        self.s = socket.create_connection((host, int(port)))
        self.s.getsockopt(socket.SOL_SOCKET, 57, 8)  # SO_COOKIE, as tc makes it
        self.i, self.o = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.obj = ctx.wrap_bio(self.i, self.o, server_hostname="api.example.com")
        while True:
            try:
                self.obj.do_handshake()
                break
            except ssl.SSLWantReadError:
                self.flush()
                d = self.s.recv(65536)
                if not d:
                    raise EOFError
                self.i.write(d)
        self.flush()
    def flush(self):
        d = self.o.read()
        if d:
            self.s.sendall(d)
print("ready", flush=True)
sys.stdin.readline()
conns = [Conn() for _ in payloads]
print(" ".join(str(c.s.getsockname()[1]) for c in conns), flush=True)
sys.stdin.readline()
barrier = threading.Barrier(len(conns))
def run(c, p):
    for _ in range(rounds):
        c.obj.write(p)
        barrier.wait()
        c.flush()
        barrier.wait()
ts = [threading.Thread(target=run, args=(c, p)) for c, p in zip(conns, payloads)]
for t in ts: t.start()
for t in ts: t.join()
print("done", flush=True)
sys.stdin.readline()
`

// TestMemoryBIOThreads: two threads of one process, each with its own
// memory-BIO connection, each staging a write while the other's is staged
// too (kloak#383). Keyed by the process, the second write replaced the
// first before its send (xor_pending_replaced): that write went out as
// written. Keyed by the connection (its ClientHello random), each is
// published on its own connection, with its own reference.
func TestMemoryBIOThreads(t *testing.T) {
	f := newInboxFixture(t, shadowSnapshot(t, realOfLen(40), realOfLen(300)))
	const rounds = 20
	var payloads [][]byte
	var wants []ref
	args := []string{strconv.Itoa(rounds)}
	for i := range 2 {
		shadow := []byte(f.secrets[i].Shadow)
		p := bytes.Join([][]byte{bytes.Repeat([]byte{'-'}, 10+100*i), shadow, bytes.Repeat([]byte{'-'}, 20)}, nil)
		payloads = append(payloads, p)
		wants = append(wants, f.wantRef(t, shadow, 10+100*i))
		args = append(args, hex.EncodeToString(p))
	}
	py := startMembioPy(t, f, membioThreadsPy, 2, args...)
	names := []string{"ledger_publish", "xor_pending_replaced", "membio_other_conn", "membio_unplaced"}
	before := f.counters(t, names...)
	if _, err := io.WriteString(py.stdin, "go\n"); err != nil {
		t.Fatal(err)
	}
	if l := py.readLine(); l != "done" {
		t.Fatalf("python: %q", l)
	}
	want := map[string]uint64{"ledger_publish": 2 * rounds}
	for _, n := range names {
		if d := debugCounter(t, f.objs, n) - before[n]; d != want[n] {
			t.Errorf("%s +%d, want +%d", n, d, want[n])
		}
	}
	for i, k := range py.keys {
		in, ok := readPending(t, f.objs, k)
		if !ok || in.NextSeq != rounds+1 {
			t.Errorf("connection %d: entry %v, %d writes published, want %d", i, ok, in.NextSeq-1, rounds)
			continue
		}
		for s := 1; s <= rounds; s++ {
			sl := &in.Slot[s]
			refs := slotRefs(&in, s)
			if sl.Flags != ledgerSlotMembio|ledgerSlotAnchored || int(sl.WriteLen) != len(payloads[i]) ||
				len(refs) != 1 || refs[0] != wants[i] {
				t.Errorf("connection %d, publish %d: flags %#x, %d bytes, refs %v; want anchored, %d bytes, %v",
					i, s, sl.Flags, sl.WriteLen, refs, len(payloads[i]), wants[i])
			}
		}
	}
}

// membioBurstPy: one connection that encrypts every payload of argv, then
// sends them in one flush, rounds times (Node's cork, Bun's 16 KiB writes
// of one request).
const membioBurstPy = `
import socket, ssl, sys
host, port = sys.argv[1].rsplit(":", 1)
rounds = int(sys.argv[2])
payloads = [bytes.fromhex(h) for h in sys.argv[3:]]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
ctx.maximum_version = ssl.TLSVersion.TLSv1_3
print("ready", flush=True)
sys.stdin.readline()
s = socket.create_connection((host, int(port)))
s.getsockopt(socket.SOL_SOCKET, 57, 8)  # SO_COOKIE, as tc makes it
i, o = ssl.MemoryBIO(), ssl.MemoryBIO()
obj = ctx.wrap_bio(i, o, server_hostname="api.example.com")
while True:
    try:
        obj.do_handshake()
        break
    except ssl.SSLWantReadError:
        d = o.read()
        if d: s.sendall(d)
        d = s.recv(65536)
        if not d: raise EOFError
        i.write(d)
d = o.read()
if d: s.sendall(d)
print(s.getsockname()[1], flush=True)
sys.stdin.readline()
for _ in range(rounds):
    for p in payloads:
        obj.write(p)
    s.sendall(o.read())
print("done", flush=True)
sys.stdin.readline()
`

// TestMemoryBIOBurst: a connection that encrypts several writes before one
// send, one placeholder cut across two of them (kloak#383). Each write is
// published in its own slot, anchored at its own first record (its
// ciphertext follows the previous write's), with its own references: the
// cut placeholder's first part in the first write, its rest (prescan_continue)
// in the second. Nothing is replaced or joined.
func TestMemoryBIOBurst(t *testing.T) {
	f := newInboxFixture(t, shadowSnapshot(t, realOfLen(40), realOfLen(300)))
	const rounds = 10
	s0, s1 := []byte(f.secrets[0].Shadow), []byte(f.secrets[1].Shadow)
	cut := 100
	dash := func(n int) []byte { return bytes.Repeat([]byte{'-'}, n) }
	payloads := [][]byte{
		bytes.Join([][]byte{dash(10), s0, dash(20)}, nil),
		bytes.Join([][]byte{dash(500), s1[:cut]}, nil),
		bytes.Join([][]byte{s1[cut:], dash(30)}, nil),
		dash(64), // no placeholder: not published
		bytes.Join([][]byte{dash(7), s0}, nil),
	}
	r1 := f.wantRef(t, s1, 500)
	head, rest := r1, r1
	head.len, head.first = uint32(cut), uint32(cut)
	rest.writeOff, rest.deltaOff = 0, uint32(cut)
	rest.len, rest.first = uint32(len(s1)-cut), uint32(len(s1)-cut)
	wants := []struct {
		write int
		ref   ref
	}{
		{0, f.wantRef(t, s0, 10)}, {1, head}, {2, rest}, {4, f.wantRef(t, s0, 7)},
	}
	args := []string{strconv.Itoa(rounds)}
	for _, p := range payloads {
		args = append(args, hex.EncodeToString(p))
	}
	py := startMembioPy(t, f, membioBurstPy, 1, args...)
	names := []string{"ledger_publish", "xor_pending_replaced", "xor_pending_expired",
		"membio_other_conn", "membio_unplaced", "membio_queue_full", "membio_anchor_sent"}
	before := f.counters(t, append([]string{"membio_queue_depth_1", "membio_queue_depth_2_8",
		"membio_queue_depth_9_32"}, names...)...)
	if _, err := io.WriteString(py.stdin, "go\n"); err != nil {
		t.Fatal(err)
	}
	if l := py.readLine(); l != "done" {
		t.Fatalf("python: %q", l)
	}
	want := map[string]uint64{"ledger_publish": uint64(rounds * len(wants))}
	// Each flush queues 4 writes (the one with no placeholder is not
	// staged): depths 1, then 2 to 4.
	for n, w := range map[string]uint64{"membio_queue_depth_1": rounds, "membio_queue_depth_2_8": 3 * rounds,
		"membio_queue_depth_9_32": 0} {
		if d := debugCounter(t, f.objs, n) - before[n]; d != w {
			t.Errorf("%s +%d, want +%d", n, d, w)
		}
	}
	for _, n := range names {
		if d := debugCounter(t, f.objs, n) - before[n]; d != want[n] {
			t.Errorf("%s +%d, want +%d", n, d, want[n])
		}
	}
	in, ok := readPending(t, f.objs, py.keys[0])
	if !ok || int(in.NextSeq-1) != rounds*len(wants) {
		t.Fatalf("entry %v, %d writes published, want %d", ok, in.NextSeq-1, rounds*len(wants))
	}
	// TLS 1.3, AES-GCM, one record per write: 5 + len + 1 + 16 bytes.
	var round uint32
	for _, p := range payloads {
		round += uint32(len(p)) + 22
	}
	at := func(write int) uint32 {
		var n uint32
		for _, p := range payloads[:write] {
			n += uint32(len(p)) + 22
		}
		return n
	}
	first := in.Slot[1].WriteSeq
	for s := 1; s <= rounds*len(wants); s++ {
		r, w := (s-1)/len(wants), wants[(s-1)%len(wants)]
		sl := &in.Slot[s]
		refs := slotRefs(&in, s)
		if sl.Flags != ledgerSlotMembio|ledgerSlotAnchored || int(sl.WriteLen) != len(payloads[w.write]) ||
			len(refs) != 1 || refs[0] != w.ref {
			t.Errorf("publish %d: flags %#x, %d bytes, refs %v; want anchored, %d bytes, %v",
				s, sl.Flags, sl.WriteLen, refs, len(payloads[w.write]), w.ref)
		}
		if got, want := sl.WriteSeq-first, uint32(r)*round+at(w.write)-at(wants[0].write); got != want {
			t.Errorf("publish %d (round %d, write %d): at +%d of the first, want +%d", s, r, w.write, got, want)
		}
	}
}

// TestMemoryBIOQueueOverflow: a placeholder written over more writes than a
// connection's queue holds before a send (MEMBIO_QUEUE_MAX) fails closed:
// the write that finds the queue full is refused (membio_queue_full), every
// queued write is dropped with it (membio_queue_dropped) and the
// continuation ended, so the placeholder goes out whole as written, none of
// it real. The queue starts again: a placeholder written after it, in the
// same flush, is published.
func TestMemoryBIOQueueOverflow(t *testing.T) {
	const queueMax, piece = 128, 100
	f := newInboxFixture(t, shadowSnapshot(t, realOfLen(64), realOfLen((queueMax+2)*piece)))
	short, long := []byte(f.secrets[0].Shadow), []byte(f.secrets[1].Shadow)
	stream := bytes.Join([][]byte{bytes.Repeat([]byte{'-'}, 10), long, bytes.Repeat([]byte{'-'}, 10)}, nil)
	args := []string{"1"}
	writes := 0
	for off := 0; off < len(stream); off += piece {
		args = append(args, hex.EncodeToString(stream[off:min(off+piece, len(stream))]))
		writes++
	}
	if writes <= queueMax {
		t.Fatalf("%d writes do not overflow the queue", writes)
	}
	last := append(bytes.Repeat([]byte{'-'}, 7), short...)
	args = append(args, hex.EncodeToString(last))
	py := startMembioPy(t, f, membioBurstPy, 1, args...)
	names := []string{"ledger_publish", "membio_queue_full", "membio_queue_dropped", "xor_pending_replaced"}
	before := f.counters(t, names...)
	if _, err := io.WriteString(py.stdin, "go\n"); err != nil {
		t.Fatal(err)
	}
	if l := py.readLine(); l != "done" {
		t.Fatalf("python: %q", l)
	}
	f.checkDeltas(t, before, map[string]uint64{"ledger_publish": 1, "membio_queue_full": 1,
		"membio_queue_dropped": queueMax, "xor_pending_replaced": 0})
	in, ok := readPending(t, f.objs, py.keys[0])
	if !ok || in.NextSeq != 2 {
		t.Fatalf("entry %v, %d writes published, want the last one only", ok, in.NextSeq-1)
	}
	if refs := slotRefs(&in, 1); len(refs) != 1 || refs[0] != f.wantRef(t, short, 7) {
		t.Errorf("published refs %v, want %v", refs, f.wantRef(t, short, 7))
	}
}

// membioStepPy: one connection running argv in order: a hex payload is
// encrypted (one SSL_write), "send" sends what is encrypted so far, "pause"
// prints "paused" and waits for a line on stdin.
const membioStepPy = `
import socket, ssl, sys
host, port = sys.argv[1].rsplit(":", 1)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
ctx.maximum_version = ssl.TLSVersion.TLSv1_3
print("ready", flush=True)
sys.stdin.readline()
s = socket.create_connection((host, int(port)))
s.getsockopt(socket.SOL_SOCKET, 57, 8)  # SO_COOKIE, as tc makes it
i, o = ssl.MemoryBIO(), ssl.MemoryBIO()
obj = ctx.wrap_bio(i, o, server_hostname="api.example.com")
while True:
    try:
        obj.do_handshake()
        break
    except ssl.SSLWantReadError:
        d = o.read()
        if d: s.sendall(d)
        d = s.recv(65536)
        if not d: raise EOFError
        i.write(d)
d = o.read()
if d: s.sendall(d)
print(s.getsockname()[1], flush=True)
sys.stdin.readline()
for a in sys.argv[2:]:
    if a == "send":
        s.sendall(o.read())
    elif a == "pause":
        print("paused", flush=True)
        sys.stdin.readline()
    else:
        obj.write(bytes.fromhex(a))
print("done", flush=True)
sys.stdin.readline()
`

// TestMemoryBIOQueueEvicted: membio_queue is an LRU (kloak#383). A
// connection's queue evicted (here deleted) while the write that cut a
// placeholder waits in it leaves that write unpublished, and the next
// write, with the placeholder's rest, starts a new queue: it is refused too
// (membio_cont_evicted), and the queued write dropped, so neither part is
// patched (never the rest alone, part real, part placeholder). A later
// write of the connection is published as before. When a send had already
// published the first part, the rest is published.
func TestMemoryBIOQueueEvicted(t *testing.T) {
	for _, tc := range []struct {
		name string
		sent bool // the write with the first part is sent before the eviction
	}{{"queued", false}, {"sent", true}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newInboxFixture(t, shadowSnapshot(t, realOfLen(40), realOfLen(300)))
			s0, s1 := []byte(f.secrets[0].Shadow), []byte(f.secrets[1].Shadow)
			const cut = 100
			dash := func(n int) []byte { return bytes.Repeat([]byte{'-'}, n) }
			first := append(dash(500), s1[:cut]...)
			rest := append(append([]byte{}, s1[cut:]...), dash(30)...)
			after := append(dash(7), s0...)
			args := []string{hex.EncodeToString(first)}
			if tc.sent {
				args = append(args, "send")
			}
			args = append(args, "pause", hex.EncodeToString(rest), hex.EncodeToString(after), "send")
			py := startMembioPy(t, f, membioStepPy, 1, args...)
			names := []string{"ledger_publish", "membio_cont_evicted", "xor_cont_match", "membio_queue_full"}
			before := f.counters(t, names...)
			if _, err := io.WriteString(py.stdin, "go\n"); err != nil {
				t.Fatal(err)
			}
			if l := py.readLine(); l != "paused" {
				t.Fatalf("python: %q", l)
			}
			var (
				qk      tlsuprobeMembioQueueKey
				qv      tlsuprobeMembioQueueVal
				evicted []tlsuprobeMembioQueueKey
			)
			for it := f.objs.MembioQueue.Iterate(); it.Next(&qk, &qv); {
				evicted = append(evicted, qk)
			}
			if len(evicted) != 1 {
				t.Fatalf("%d memory-BIO queues, want the connection's", len(evicted))
			}
			if err := f.objs.MembioQueue.Delete(&evicted[0]); err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(py.stdin, "\n"); err != nil {
				t.Fatal(err)
			}
			if l := py.readLine(); l != "done" {
				t.Fatalf("python: %q", l)
			}

			headRef, restRef := f.wantRef(t, s1, 500), f.wantRef(t, s1, 500)
			headRef.len, headRef.first = uint32(cut), uint32(cut)
			restRef.writeOff, restRef.deltaOff = 0, uint32(cut)
			restRef.len, restRef.first = uint32(len(s1)-cut), uint32(len(s1)-cut)
			wantRefs := []ref{f.wantRef(t, s0, 7)}
			want := map[string]uint64{"ledger_publish": 1, "membio_cont_evicted": 1, "xor_cont_match": 1,
				"membio_queue_full": 0}
			if tc.sent {
				wantRefs = []ref{headRef, restRef, f.wantRef(t, s0, 7)}
				want = map[string]uint64{"ledger_publish": 3, "membio_cont_evicted": 0, "xor_cont_match": 1,
					"membio_queue_full": 0}
			}
			f.checkDeltas(t, before, want)
			in, ok := readPending(t, f.objs, py.keys[0])
			if !ok || int(in.NextSeq-1) != len(wantRefs) {
				t.Fatalf("entry %v, %d writes published, want %d", ok, in.NextSeq-1, len(wantRefs))
			}
			for s, w := range wantRefs {
				if refs := slotRefs(&in, s+1); len(refs) != 1 || refs[0] != w {
					t.Errorf("publish %d: refs %v, want %v", s+1, refs, w)
				}
			}
			// Nothing left staged: the evicted queue's write was dropped.
			var (
				pk tlsuprobeXorPendingKey
				pv tlsuprobeXorPendingVal
			)
			for it := f.objs.XorPending.Iterate(); it.Next(&pk, &pv); {
				if pk.Tgid == evicted[0].Tgid {
					t.Errorf("xor_pending still holds write %d of the connection", pk.Idx)
				}
			}
		})
	}
}

// TestMemoryBIOContNotStaged: a write that cuts a placeholder and is not
// staged (xor_pending full) ends its continuation (xor_cont_end): the next
// write, with the placeholder's rest, is scanned from its first byte and
// gets no reference, so the rest is not patched alone.
func TestMemoryBIOContNotStaged(t *testing.T) {
	f := newInboxFixture(t, shadowSnapshot(t, realOfLen(40), realOfLen(300)))
	s0, s1 := []byte(f.secrets[0].Shadow), []byte(f.secrets[1].Shadow)
	const cut = 100
	dash := func(n int) []byte { return bytes.Repeat([]byte{'-'}, n) }
	first := append(dash(500), s1[:cut]...)
	rest := append(append([]byte{}, s1[cut:]...), dash(30)...)
	after := append(dash(7), s0...)
	py := startMembioPy(t, f, membioStepPy, 1, hex.EncodeToString(first), "pause",
		hex.EncodeToString(rest), hex.EncodeToString(after), "send")

	// Fill it with the writes of a process that does not exist.
	var filler []tlsuprobeXorPendingKey
	for i := uint64(1); ; i++ {
		k := tlsuprobeXorPendingKey{Tgid: 0x383, Sk: i}
		if err := f.objs.XorPending.Update(&k, &tlsuprobeXorPendingVal{}, ciliumebpf.UpdateNoExist); err != nil {
			if i <= uint64(f.objs.XorPending.MaxEntries()) {
				t.Fatalf("xor_pending full after %d entries: %v", i-1, err)
			}
			break
		}
		filler = append(filler, k)
	}
	empty := func() {
		for i := range filler {
			_ = f.objs.XorPending.Delete(&filler[i])
		}
	}
	t.Cleanup(empty)

	names := []string{"ledger_publish", "xor_pending_full", "xor_cont_match"}
	before := f.counters(t, names...)
	if _, err := io.WriteString(py.stdin, "go\n"); err != nil {
		t.Fatal(err)
	}
	if l := py.readLine(); l != "paused" {
		t.Fatalf("python: %q", l)
	}
	empty()
	if _, err := io.WriteString(py.stdin, "\n"); err != nil {
		t.Fatal(err)
	}
	if l := py.readLine(); l != "done" {
		t.Fatalf("python: %q", l)
	}
	f.checkDeltas(t, before, map[string]uint64{"xor_pending_full": 1, "xor_cont_match": 0, "ledger_publish": 1})
	in, ok := readPending(t, f.objs, py.keys[0])
	if !ok || in.NextSeq != 2 {
		t.Fatalf("entry %v, %d writes published, want the last one only", ok, in.NextSeq-1)
	}
	if refs := slotRefs(&in, 1); len(refs) != 1 || refs[0] != f.wantRef(t, s0, 7) {
		t.Errorf("published refs %v, want %v", refs, f.wantRef(t, s0, 7))
	}
}
