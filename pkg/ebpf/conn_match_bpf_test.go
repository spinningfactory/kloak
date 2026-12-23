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
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	ciliumebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// Tests that a write's references are published on the connection that
// wrote them (kloak#383, review finding 7). The uprobe stages a write's
// references for the tcp_sendmsg kprobe; when they were staged per process,
// another thread's send on another socket of the process could take them
// (published on the wrong connection), and another thread's write could
// replace them before their own send (lost). Each test runs two threads,
// each writing on its own connection, and checks that each connection
// published exactly its own writes: as many as it made, each with its own
// length and references.

// connMatchWrites is the writes per connection: enough for the threads'
// writes to interleave between a write's uprobe and its send many times.
const connMatchWrites = 300

// connWrites is what one connection wrote: n writes of payload, whose
// placeholder is want.
type connWrites struct {
	key     tlsuprobeLedgerKey
	payload []byte
	want    ref
}

// checkConnPublished checks that every connection of conns published its n
// writes, and only its own: ledger_inbox's next_seq counts them, and every
// slot in ledger_pending carries its length and reference.
func checkConnPublished(t *testing.T, f *inboxFixture, conns []connWrites, n int) {
	t.Helper()
	for i, c := range conns {
		in, ok := readPending(t, f.objs, c.key)
		if !ok {
			t.Errorf("connection %d: no ledger_inbox entry", i)
			continue
		}
		if got := int(in.NextSeq) - 1; got != n {
			t.Errorf("connection %d published %d writes, want %d", i, got, n)
		}
		for s := range in.Slot {
			sl := &in.Slot[s]
			if sl.Seq == 0 {
				continue
			}
			refs := slotRefs(&in, s)
			if int(sl.WriteLen) != len(c.payload) || len(refs) != 1 || refs[0] != c.want {
				t.Errorf("connection %d, publish %d: write of %d bytes with refs %v, want %d bytes with %v",
					i, sl.Seq, sl.WriteLen, refs, len(c.payload), c.want)
			}
		}
	}
}

// TestConnMatchGoThreads: two goroutines, each locked to its own thread and
// writing on its own crypto/tls connection at the same time.
func TestConnMatchGoThreads(t *testing.T) {
	f := newInboxFixture(t, shadowSnapshot(t, realOfLen(40), realOfLen(300)))
	var conns []connWrites
	var tlsConns []*inboxConn
	for i := range 2 {
		c := f.dial(t, true)
		// Different lengths and offsets: a write published on the other
		// connection shows.
		payload := bytes.Join([][]byte{bytes.Repeat([]byte{'-'}, 10+100*i),
			[]byte(f.secrets[i].Shadow), bytes.Repeat([]byte{'-'}, 20)}, nil)
		conns = append(conns, connWrites{key: c.key, payload: payload,
			want: f.wantRef(t, []byte(f.secrets[i].Shadow), 10+100*i)})
		tlsConns = append(tlsConns, c)
	}
	// The writes' sockets are known: this binary's net.Conn is a
	// *net.TCPConn.
	_, offsets, err := DetectGoTLSOffsets("/proc/self/exe")
	if err != nil || offsets.TCPConnHash == 0 {
		t.Fatalf("no socket chain in this binary's offsets %+v: %v", offsets, err)
	}
	before := f.counters(t, "ledger_publish", "xor_conn_unbound")

	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, len(conns))
	for i := range conns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			<-start
			for range connMatchWrites {
				if _, err := tlsConns[i].Write(conns[i].payload); err != nil {
					errs <- err
					return
				}
			}
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if d := debugCounter(t, f.objs, "xor_conn_unbound") - before["xor_conn_unbound"]; d != 0 {
		t.Errorf("xor_conn_unbound +%d, want 0", d)
	}
	if d := debugCounter(t, f.objs, "ledger_publish") - before["ledger_publish"]; d != 2*connMatchWrites {
		t.Errorf("ledger_publish +%d, want +%d", d, 2*connMatchWrites)
	}
	checkConnPublished(t, f, conns, connMatchWrites)
}

// connMatchPy is an OpenSSL client (Python's ssl module). On a first line
// on stdin, it opens a connection per hex payload of argv to the address in
// argv and prints their local ports; on a second, it writes each payload n
// times on its connection, a thread per connection, and prints "done".
const connMatchPy = `
import socket, ssl, sys, threading
host, port = sys.argv[1].rsplit(":", 1)
n = int(sys.argv[2])
payloads = [bytes.fromhex(h) for h in sys.argv[3:]]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
print("ready", flush=True)
sys.stdin.readline()
conns = [ctx.wrap_socket(socket.create_connection((host, int(port)))) for _ in payloads]
for c in conns:
    c.getsockopt(socket.SOL_SOCKET, 57, 8)  # SO_COOKIE: generated, as tc does on a pod's SYN
print(" ".join(str(c.getsockname()[1]) for c in conns), flush=True)
sys.stdin.readline()
def run(c, p):
    for _ in range(n):
        c.sendall(p)
ts = [threading.Thread(target=run, args=(c, p)) for c, p in zip(conns, payloads)]
for t in ts: t.start()
for t in ts: t.join()
print("done", flush=True)
sys.stdin.readline()
`

// TestConnMatchOpenSSLThreads: an OpenSSL client with two threads, each
// writing on its own connection at the same time (SSL_write_ex on a socket
// BIO, the system libssl).
func TestConnMatchOpenSSLThreads(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("no python3")
	}
	f := newInboxFixture(t, shadowSnapshot(t, realOfLen(40), realOfLen(300)))
	cgroupID := f.cgroupID

	var conns []connWrites
	args := []string{"-c", connMatchPy, f.addr, strconv.Itoa(connMatchWrites)}
	for i := range 2 {
		payload := bytes.Join([][]byte{bytes.Repeat([]byte{'-'}, 10+100*i),
			[]byte(f.secrets[i].Shadow), bytes.Repeat([]byte{'-'}, 20)}, nil)
		conns = append(conns, connWrites{payload: payload, want: f.wantRef(t, []byte(f.secrets[i].Shadow), 10+100*i)})
		args = append(args, hex.EncodeToString(payload))
	}
	cmd := exec.Command(py, args...)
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
		l, err := out.ReadString('\n')
		if err != nil {
			t.Fatalf("python: %v", err)
		}
		return strings.TrimSpace(l)
	}
	if l := readLine(); l != "ready" {
		t.Fatalf("python: %q", l)
	}

	attachOpenSSLProcess(t, f, cmd.Process.Pid)

	if _, err := io.WriteString(stdin, "connect\n"); err != nil {
		t.Fatal(err)
	}
	ports := strings.Fields(readLine())
	if len(ports) != len(conns) {
		t.Fatalf("python: ports %q", ports)
	}
	remote, err := net.ResolveTCPAddr("tcp", f.addr)
	if err != nil {
		t.Fatal(err)
	}
	for i, p := range ports {
		port, err := strconv.Atoi(p)
		if err != nil {
			t.Fatal(err)
		}
		k := &conns[i].key
		copy(k.DstIp[:], net.IPv4(127, 0, 0, 1).To16())
		k.SrcPort = uint16(port>>8) | uint16(port&0xff)<<8
		k.DstPort = uint16(remote.Port>>8) | uint16(remote.Port&0xff)<<8
		k.CgroupId = cgroupID
	}

	before := debugCounter(t, f.objs, "ledger_publish")
	if _, err := io.WriteString(stdin, "go\n"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		l, err := out.ReadString('\n')
		if err == nil && l != "done\n" {
			err = fmt.Errorf("python: %q", l)
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("python client timed out")
	}
	d := debugCounter(t, f.objs, "ledger_publish") - before
	if d == 0 {
		for _, e := range debugEvents {
			if v := debugCounter(t, f.objs, e.name); v != 0 {
				t.Logf("%s = %d", e.name, v)
			}
		}
		t.Fatal("no write published")
	}
	if d != 2*connMatchWrites {
		t.Errorf("ledger_publish +%d, want +%d", d, 2*connMatchWrites)
	}
	checkConnPublished(t, f, conns, connMatchWrites)
}

// attachOpenSSLProcess attaches the probes of the libssl and libcrypto
// process pid mapped, as the controller attaches them for Python (the
// libcrypto-hook strategy: the EVP_CipherInit_ex hooks give the
// connection's H, before the handshake), with the offsets kloak looks up
// for that libssl, and returns them. Skips t when the library is not one
// kloak supports or lacks the symbols.
func attachOpenSSLProcess(t *testing.T, f *inboxFixture, pid int) TLSOffsets {
	t.Helper()
	one := uint8(1)
	if err := f.objs.TrackedCgroups.Put(f.cgroupID, &one); err != nil {
		t.Fatal(err)
	}
	// conn_ip_map: the uprobe takes only a socket BIO's client connections.
	for name, prog := range map[string]*ciliumebpf.Program{
		"sys_enter_connect": f.objs.TpEnterConnect, "sys_exit_connect": f.objs.TpExitConnect,
	} {
		l, err := link.Tracepoint("syscalls", name, prog, nil)
		if err != nil {
			t.Skipf("tracepoint %s: %v", name, err)
		}
		t.Cleanup(func() { _ = l.Close() })
	}
	lib, crypto := mappedLib(t, pid, "libssl.so"), mappedLib(t, pid, "libcrypto.so")
	version, _, offsets, err := DetectOpenSSLVersion(pid, crypto)
	if err != nil {
		t.Skipf("%s: %v", crypto, err)
	}
	// The padding fields where the host's build keeps them, as the
	// controller places them (Ubuntu's 3.0 moves them 16 bytes).
	offsets, _, err = opensslPaddingOffsets(offsets, paddingGetterPaths(crypto, []string{lib}, func(l string) string { return l }))
	if err != nil {
		t.Fatalf("OpenSSL %s padding offsets: %v", version, err)
	}
	// The offsets kloak looks up for the host's libssl, GCM gate included:
	// on Ubuntu 24.04's OpenSSL 3.0.13 (the CI runners' and kloak-k72's),
	// that takes the distro's key schedule offset (opensslDistroLayouts),
	// and on x86 CPUs with AVX-512 + VAES the HashKey_1 recovery.
	val := bpfTLSOffsets{
		SSLToWRL: offsets.SSLToWRL, WRLToEncCtx: offsets.WRLToEncCtx, EncCtxToAlgctx: offsets.EncCtxToAlgctx,
		AlgctxToH: offsets.AlgctxToH, SSLToVersion: offsets.SSLToVersion, SSLToWBIO: offsets.SSLToWBIO,
		TLSLib: bpfTLSLibOpenSSL, OsslEncCtxToEncrypt: offsets.EncCtxToEncrypt,
		OsslAlgctxToGCMKey: offsets.AlgctxToGCMKey, OsslAlgctxToKS: offsets.AlgctxToKeySched,
		OsslAlgctxToKSAlt: offsets.AlgctxToKeySchedAlt, OsslAlgctxToVAESHKey1: offsets.AlgctxToVAESHKey1,
		OsslSSLToPadCb: offsets.SSLToPaddingCb, OsslSSLToBlockPad: offsets.SSLToBlockPadding,
		OsslSSLToHSPad: offsets.SSLToHSPadding, OsslWRLToPadCb: offsets.WRLToPaddingCb,
		OsslWRLToBlockPad: offsets.WRLToBlockPadding, OsslWRLToHSPad: offsets.WRLToHSPadding,
	}
	if err := f.objs.TlsOffsetConfig.Put(&tlsuprobeTlsBinaryKey{CgroupId: f.cgroupID}, &val); err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	if err := syscall.Stat(fmt.Sprintf("/proc/%d/exe", pid), &st); err != nil {
		t.Fatal(err)
	}
	hook := strategyLibcryptoHook
	if err := f.objs.TlsStrategy.Put(&tlsuprobeTlsBinaryKey{CgroupId: f.cgroupID, ExeInode: st.Ino}, &hook); err != nil {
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
	return offsets
}

// clearPending deletes this process's xor_pending entries.
func clearPending(t *testing.T, objs *tlsuprobeObjects) {
	t.Helper()
	var k tlsuprobeXorPendingKey
	var v tlsuprobeXorPendingVal
	var mine []tlsuprobeXorPendingKey
	for it := objs.XorPending.Iterate(); it.Next(&k, &v); {
		if k.Tgid == uint32(os.Getpid()) {
			mine = append(mine, k)
		}
	}
	for _, k := range mine {
		if err := objs.XorPending.Delete(&k); err != nil && !errors.Is(err, ciliumebpf.ErrKeyNotExist) {
			t.Fatal(err)
		}
	}
}

// pendingOf returns process pid's xor_pending entries, one per socket
// (xor_pending_key).
func pendingOf(objs *tlsuprobeObjects, pid int) []tlsuprobeXorPendingVal {
	var k tlsuprobeXorPendingKey
	var v tlsuprobeXorPendingVal
	var found []tlsuprobeXorPendingVal
	for it := objs.XorPending.Iterate(); it.Next(&k, &v); {
		if k.Tgid == uint32(pid) {
			found = append(found, v)
		}
	}
	return found
}

// lookupPending returns this process's xor_pending entry (the tests that
// read it write on one connection at a time).
func lookupPending(t *testing.T, objs *tlsuprobeObjects) (tlsuprobeXorPendingVal, bool) {
	t.Helper()
	found := pendingOf(objs, os.Getpid())
	if len(found) > 1 {
		t.Fatalf("%d xor_pending entries for this process, want at most 1", len(found))
	}
	if len(found) == 0 {
		return tlsuprobeXorPendingVal{}, false
	}
	return found[0], true
}

// mappedLib returns the path, as pid sees it, of the first file pid mapped
// whose name contains name.
func mappedLib(t *testing.T, pid int, name string) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		maps, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range strings.Split(string(maps), "\n") {
			f := strings.Fields(l)
			if len(f) >= 6 && strings.Contains(f[5], name) {
				return fmt.Sprintf("/proc/%d/root%s", pid, f[5])
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Skipf("process %d mapped no %s", pid, name)
	return ""
}
