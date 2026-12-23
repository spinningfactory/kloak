//go:build linux

package ebpf

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf/link"
)

// Tests of the Go net.Conn wrappers the uprobe follows to their socket
// (go_conn_wrappers.go, go_conn_sock in tls_uprobe.c; kloak#383), and of
// TLS in TLS, which it must not publish on the socket. They run
// testdata/gowrap, a client built with its DWARF: go test links its own
// binaries without it.

// buildGoWrap builds testdata/gowrap with the go command on PATH, else
// the toolchain that built the test (sudo's secure_path, as CI runs the
// tests, has no go on it).
func buildGoWrap(t *testing.T) string {
	t.Helper()
	return buildGoProgram(t, "./testdata/gowrap", "")
}

// buildGoProgram builds the Go main package pkg (run in dir, "" for the
// package's own) with the toolchain the test runs on, statically.
func buildGoProgram(t *testing.T, pkg, dir string) string {
	t.Helper()
	gobin, err := exec.LookPath("go")
	if err != nil {
		root := os.Getenv("GOROOT")
		if root == "" {
			root = runtime.GOROOT() //nolint:staticcheck // the test runs where it was built
		}
		gobin = filepath.Join(root, "bin", "go")
	}
	if _, err := os.Stat(gobin); err != nil {
		t.Skipf("no go toolchain at %s: %v", gobin, err)
	}
	name := filepath.Base(pkg)
	if pkg == "." {
		name = filepath.Base(dir)
	}
	out := filepath.Join(t.TempDir(), name)
	cmd := exec.Command(gobin, "build", "-o", out, pkg)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOTOOLCHAIN=local", "CGO_ENABLED=0")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building %s: %v\n%s", pkg, err, b)
	}
	return out
}

// goWrapClient is a running gowrap.
type goWrapClient struct {
	cmd     *exec.Cmd
	stdin   io.WriteCloser
	out     *bufio.Reader
	port    int
	fwdHash uint32 // *fwdConn's type hash
	ownHash uint32 // *ownConn's
}

// startGoWrap runs bin against addr in mode, to write payload n times
// (extra: gowrap's further arguments), and waits for its handshake.
func startGoWrap(t *testing.T, bin, addr, mode string, n int, payload []byte, extra ...string) *goWrapClient {
	t.Helper()
	cmd := exec.Command(bin, append([]string{addr, mode, strconv.Itoa(n), hex.EncodeToString(payload)}, extra...)...)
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
	c := &goWrapClient{cmd: cmd, stdin: stdin, out: bufio.NewReader(stdout)}
	var fwd, own uint64
	if f := strings.Fields(c.line(t)); len(f) != 4 || f[0] != "ready" {
		t.Fatalf("gowrap: %q", f)
	} else {
		c.port, _ = strconv.Atoi(f[1])
		fwd, _ = strconv.ParseUint(f[2], 10, 32)
		own, _ = strconv.ParseUint(f[3], 10, 32)
	}
	c.fwdHash, c.ownHash = uint32(fwd), uint32(own)
	return c
}

func (c *goWrapClient) line(t *testing.T) string {
	t.Helper()
	got := make(chan string, 1)
	go func() {
		l, _ := c.out.ReadString('\n')
		got <- strings.TrimSpace(l)
	}()
	select {
	case l := <-got:
		return l
	case <-time.After(30 * time.Second):
		t.Fatal("gowrap timed out")
		return ""
	}
}

// write has c write its payload n times.
func (c *goWrapClient) write(t *testing.T) {
	t.Helper()
	if _, err := io.WriteString(c.stdin, "go\n"); err != nil {
		t.Fatal(err)
	}
	if l := c.line(t); l != "done" {
		t.Fatalf("gowrap: %q", l)
	}
}

// startNestedTLSServer starts a server of TLS in TLS: a TLS server whose
// connections carry another TLS server's, reading everything and sending
// nothing after the handshakes.
func startNestedTLSServer(t *testing.T) string {
	t.Helper()
	cfg := selfSignedServerConfig(t)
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
				_, _ = io.Copy(io.Discard, tls.Server(c, cfg))
			}()
		}
	}()
	return ln.Addr().String()
}

// TestGoConnWrappersFromDWARF: the wrappers DetectGoTLSOffsets finds in a
// binary's DWARF are the structs that embed a net.Conn and whose Write is
// the compiler's, with the embedded net.Conn's offset: gowrap's *fwdConn
// (after an 8-byte field), not its *ownConn (Write its own).
// TestGoConnWrappersDropped: a binary with more net.Conn wrappers than
// GO_CONN_WRAPS keeps the first by name and names the rest, which the
// controller logs once per executable (their writes stay unbound).
func TestGoConnWrappersDropped(t *testing.T) {
	const n = goConnWraps + 2
	var src strings.Builder
	src.WriteString("package main\n\nimport (\n\t\"crypto/tls\"\n\t\"net\"\n\t\"os\"\n)\n\n")
	for i := range n {
		fmt.Fprintf(&src, "type w%02d struct {\n\tid int\n\tnet.Conn\n}\n\n", i)
	}
	src.WriteString("func main() {\n\tvar cs []net.Conn\n")
	for i := range n {
		fmt.Fprintf(&src, "\tcs = append(cs, &w%02d{})\n", i)
	}
	// Never run: it keeps crypto/tls and *net.TCPConn in the binary.
	src.WriteString("\tif len(os.Args) > 5 {\n\t\tc, _ := net.Dial(\"tcp\", os.Args[1])\n" +
		"\t\t_, _ = tls.Client(c, &tls.Config{}).Write(nil)\n\t\tfor _, c := range cs {\n\t\t\t_, _ = c.Write(nil)\n\t\t}\n\t}\n}\n")
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module manywraps\n\ngo 1.21\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := buildGoProgram(t, ".", dir)
	_, off, dropped, err := detectGoTLSOffsets(bin)
	if err != nil {
		t.Fatal(err)
	}
	if off.WrapCount != goConnWraps {
		t.Errorf("%d wrappers followed, want %d", off.WrapCount, goConnWraps)
	}
	want := []string{fmt.Sprintf("main.w%02d", n-2), fmt.Sprintf("main.w%02d", n-1)}
	if !slices.Equal(dropped, want) {
		t.Errorf("dropped %v, want %v", dropped, want)
	}
}

func TestGoConnWrappersFromDWARF(t *testing.T) {
	bin := buildGoWrap(t)
	addr := startQuietTLSServer(t)
	c := startGoWrap(t, bin, addr, "fwd", 0, []byte("x"))
	_, off, err := DetectGoTLSOffsets(bin)
	if err != nil {
		t.Fatal(err)
	}
	if off.TCPConnHash == 0 {
		t.Fatalf("no *net.TCPConn hash: %+v", off)
	}
	found := map[uint32]uint32{}
	for i := range off.WrapCount {
		found[off.WrapHash[i]] = off.WrapOff[i]
	}
	if got, ok := found[c.fwdHash]; !ok || got != 8 {
		t.Errorf("*fwdConn (hash %#x): wrapper %v at %d, want at 8; wrappers %v", c.fwdHash, ok, got, found)
	}
	if _, ok := found[c.ownHash]; ok {
		t.Errorf("*ownConn (hash %#x), whose Write is its own, taken for a wrapper", c.ownHash)
	}
	if _, ok := found[off.TCPConnHash]; ok {
		t.Error("*net.TCPConn taken for a wrapper")
	}
}

// TestGoConnWrapperBound: a crypto/tls Conn over a wrapper whose Write is
// the promoted one is bound to the wrapper's socket, as over the
// *net.TCPConn itself; over a wrapper whose Write is its own, unbound
// (taken by its goroutine's next send, its own); TLS in TLS is dropped,
// never published on the socket, whose records carry the inner Conn's as
// plaintext.
func TestGoConnWrapperBound(t *testing.T) {
	bin := buildGoWrap(t)
	const n = 20
	for _, tc := range []struct {
		mode                     string
		unbound, nested, publish uint64
	}{
		{mode: "fwd", publish: n},
		{mode: "own", unbound: n, publish: n},
		{mode: "nested", unbound: n, nested: n},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			f := newInboxFixture(t, shadowSnapshot(t, realOfLen(64)))
			addr := f.addr
			if tc.mode == "nested" {
				addr = startNestedTLSServer(t)
			}
			payload := bytes.Join([][]byte{[]byte("Authorization: Bearer "),
				[]byte(f.secrets[0].Shadow), []byte("\r\n")}, nil)
			c := startGoWrap(t, bin, addr, tc.mode, n, payload)
			lk := attachGoWrap(t, f, bin, c, addr)

			names := []string{"ledger_publish", "xor_conn_unbound", "xor_conn_nested"}
			before := f.counters(t, names...)
			c.write(t)
			want := map[string]uint64{"ledger_publish": tc.publish, "xor_conn_unbound": tc.unbound, "xor_conn_nested": tc.nested}
			for _, name := range names {
				if d := debugCounter(t, f.objs, name) - before[name]; d != want[name] {
					t.Errorf("%s +%d, want +%d", name, d, want[name])
				}
			}
			in, ok := readPending(t, f.objs, lk)
			if tc.publish == 0 {
				if ok && in.NextSeq > 1 {
					t.Errorf("%d writes published on the socket, want none", in.NextSeq-1)
				}
				return
			}
			if !ok || in.NextSeq != tc.publish+1 {
				t.Fatalf("ledger_inbox: entry %v, %d writes published, want %d", ok, in.NextSeq-1, tc.publish)
			}
			wantRef := f.wantRef(t, []byte(f.secrets[0].Shadow), len("Authorization: Bearer "))
			for s := range in.Slot {
				if in.Slot[s].Seq == 0 {
					continue
				}
				if refs := slotRefs(&in, s); int(in.Slot[s].WriteLen) != len(payload) || len(refs) != 1 || refs[0] != wantRef {
					t.Errorf("publish %d: write of %d bytes with refs %v, want %d bytes with %v",
						in.Slot[s].Seq, in.Slot[s].WriteLen, refs, len(payload), wantRef)
				}
			}
		})
	}
}

// attachGoWrap pushes gowrap's offsets and attaches the Go Write uprobe to
// c (detached at the test's end), and returns the ledger key of c's
// connection to addr.
func attachGoWrap(t *testing.T, f *inboxFixture, bin string, c *goWrapClient, addr string) tlsuprobeLedgerKey {
	t.Helper()
	_, offsets, err := DetectGoTLSOffsets(bin)
	if err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	if err := syscall.Stat(bin, &st); err != nil {
		t.Fatal(err)
	}
	key := tlsuprobeTlsBinaryKey{CgroupId: f.cgroupID, ExeInode: st.Ino}
	if err := f.objs.GoTlsOffsetConfig.Update(&key, &offsets, 0); err != nil {
		t.Fatal(err)
	}
	body, err := goFuncBodyOffset(bin, goTLSWriteSymbol)
	if err != nil {
		t.Fatal(err)
	}
	ex, err := link.OpenExecutable(bin)
	if err != nil {
		t.Fatal(err)
	}
	up, err := ex.Uprobe("", f.objs.BpfUprobeGoTlsWrite, &link.UprobeOptions{Address: body, PID: c.cmd.Process.Pid})
	if err != nil {
		t.Skipf("cannot attach the Go TLS uprobe: %v", err)
	}
	t.Cleanup(func() { _ = up.Close() })

	var lk tlsuprobeLedgerKey
	copy(lk.DstIp[:], net.IPv4(127, 0, 0, 1).To16())
	lk.SrcPort = uint16(c.port>>8) | uint16(c.port&0xff)<<8
	remote, err := net.ResolveTCPAddr("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	lk.DstPort = uint16(remote.Port>>8) | uint16(remote.Port&0xff)<<8
	lk.CgroupId = f.cgroupID
	return lk
}

// TestGoConnNestedContinuation: an unbound Go write dropped because its
// goroutine entered another Conn's Write ends the continuation it left on
// its Conn, and only that one.
//
//   - nested: TLS in TLS, each payload written as two inner Writes, the
//     first cutting the placeholder: it is dropped, and the second gets no
//     reference for the rest (xor_cont_match 0), so has nothing to stage.
//   - handoff: a wrapper that holds the bytes. Another goroutine's write
//     on the same Conn cuts a placeholder after the dropped write was
//     staged: its continuation stays, and its next write continues it.
func TestGoConnNestedContinuation(t *testing.T) {
	bin := buildGoWrap(t)
	const n = 3
	for _, tc := range []struct {
		mode                                 string
		extra                                []string
		unbound, nested, cut, match, publish uint64
	}{
		{mode: "nested", extra: []string{"split"}, unbound: n, nested: n, cut: n},
		// Per round: the held payload (dropped), the head (cuts), the rest
		// (continues it; it replaces the head, which strips it: nothing is
		// published on the flush).
		{mode: "handoff", unbound: 3 * n, nested: n, cut: n, match: n},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			f := newInboxFixture(t, shadowSnapshot(t, realOfLen(64)))
			addr := f.addr
			if tc.mode == "nested" {
				addr = startNestedTLSServer(t)
			}
			payload := bytes.Join([][]byte{[]byte("Authorization: Bearer "),
				[]byte(f.secrets[0].Shadow), []byte("\r\n")}, nil)
			c := startGoWrap(t, bin, addr, tc.mode, n, payload, tc.extra...)
			lk := attachGoWrap(t, f, bin, c, addr)

			names := []string{"ledger_publish", "xor_conn_unbound", "xor_conn_nested", "xor_placeholder_cut", "xor_cont_match"}
			before := f.counters(t, names...)
			c.write(t)
			want := map[string]uint64{"ledger_publish": tc.publish, "xor_conn_unbound": tc.unbound,
				"xor_conn_nested": tc.nested, "xor_placeholder_cut": tc.cut, "xor_cont_match": tc.match}
			for _, name := range names {
				if d := debugCounter(t, f.objs, name) - before[name]; d != want[name] {
					t.Errorf("%s +%d, want +%d", name, d, want[name])
				}
			}
			if in, ok := readPending(t, f.objs, lk); ok && in.NextSeq > 1 {
				t.Errorf("%d writes published on the socket, want none", in.NextSeq-1)
			}
		})
	}
}
