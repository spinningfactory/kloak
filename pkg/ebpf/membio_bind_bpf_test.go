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
// B's sends do not take it. Before the binding, the first send of the
// process (B's) took A's write.
func TestMemoryBIOBinding(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("no python3")
	}
	f := newInboxFixture(t, shadowSnapshot(t, realOfLen(300)))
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

	const rounds = 3
	shadow := []byte(f.secrets[0].Shadow)
	// 20000 bytes: OpenSSL cuts it into 16384 + 3616; the placeholder
	// straddles the cut.
	pa := bytes.Join([][]byte{bytes.Repeat([]byte{'-'}, 16300), shadow,
		bytes.Repeat([]byte{'-'}, 20000-16300-len(shadow))}, nil)
	filler := bytes.Repeat([]byte{'='}, len(pa))
	want := f.wantRef(t, shadow, 16300)

	cmd := exec.Command(py, "-c", membioBindPy, f.addr, strconv.Itoa(rounds),
		hex.EncodeToString(pa), hex.EncodeToString(filler))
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
	if len(ports) != 2 {
		t.Fatalf("python: ports %q", ports)
	}
	remote, err := net.ResolveTCPAddr("tcp", f.addr)
	if err != nil {
		t.Fatal(err)
	}
	keys := make([]tlsuprobeLedgerKey, 2)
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
	var in tlsuprobeLedgerInbox
	if err := f.objs.LedgerInbox.Lookup(&keys[0], &in); err != nil {
		dump()
		t.Fatalf("connection A: no ledger_inbox entry: %v", err)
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
	first := in.Slot[1%len(in.Slot)]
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
		sl := &in.Slot[s%uint64(len(in.Slot))]
		if sl.Seq != s {
			t.Fatalf("slot of publish %d holds %d", s, sl.Seq)
		}
		refs := slotRefs(&in, int(s%uint64(len(in.Slot))))
		if sl.Flags != ledgerSlotMembio|ledgerSlotAnchored || int(sl.WriteLen) != len(pa) ||
			len(refs) != 1 || refs[0] != want {
			t.Errorf("publish %d: flags %#x, %d bytes, refs %v; want anchored, %d bytes, %v",
				s, sl.Flags, sl.WriteLen, refs, len(pa), want)
		}
		if got, want := sl.WriteSeq-first.WriteSeq, offs[r]-offs[0]; got != want {
			t.Errorf("publish %d anchored %d bytes after the first, want %d", s, got, want)
		}
	}
	if err := f.objs.LedgerInbox.Lookup(&keys[1], &in); err == nil {
		t.Errorf("connection B published %d writes, want none", in.NextSeq-1)
	} else if !errors.Is(err, ciliumebpf.ErrKeyNotExist) {
		t.Fatal(err)
	}
	if debugCounter(t, f.objs, "membio_other_conn") == other {
		t.Error("membio_other_conn not counted: B's sends never met A's writes")
	}
}
