//go:build linux

package ebpf

import (
	"crypto/tls"
	"net"
	"os"
	"testing"
	"unsafe"
)

// TestGoConnSocketChain follows the socket chain the uprobe follows
// (go_conn_sock in tls_uprobe.c) in this binary's own memory, at the
// offsets DetectGoTLSOffsets finds for it (from the table when, as under
// go test, the binary has no DWARF): a crypto/tls Conn's net.Conn is a
// *net.TCPConn (its itab's hash), whose netFD holds the connection's fd.
func TestGoConnSocketChain(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	_, off, err := DetectGoTLSOffsets(exe)
	if err != nil {
		t.Skipf("no crypto/tls offsets for this binary: %v", err)
	}
	if off.TCPConnHash == 0 {
		t.Fatalf("no *net.TCPConn hash for this binary: %+v", off)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	conn := tls.Client(raw, &tls.Config{InsecureSkipVerify: true})

	word := func(p unsafe.Pointer, off uint32) unsafe.Pointer {
		return *(*unsafe.Pointer)(unsafe.Add(p, off))
	}
	c := unsafe.Pointer(conn)
	itab, data := word(c, off.ConnToNetConn), word(c, off.ConnToNetConn+8)
	if h := *(*uint32)(unsafe.Add(itab, off.ItabToHash)); h != off.TCPConnHash {
		t.Fatalf("itab hash %#x, want *net.TCPConn's %#x", h, off.TCPConnHash)
	}
	if data != unsafe.Pointer(raw.(*net.TCPConn)) {
		t.Fatal("Conn.conn's data word is not the *net.TCPConn")
	}
	fd := *(*int)(unsafe.Add(word(data, off.TCPConnToNetFD), off.NetFDToSysfd))
	sc, err := raw.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var want int
	if err := sc.Control(func(f uintptr) { want = int(f) }); err != nil {
		t.Fatal(err)
	}
	if fd != want {
		t.Fatalf("netFD's fd %d, want %d", fd, want)
	}

	// Another net.Conn type (a wrapper) does not pass for a *net.TCPConn.
	type wrapped struct{ net.Conn }
	other := tls.Client(wrapped{raw}, &tls.Config{InsecureSkipVerify: true})
	if h := *(*uint32)(unsafe.Add(word(unsafe.Pointer(other), off.ConnToNetConn), off.ItabToHash)); h == off.TCPConnHash {
		t.Fatal("a wrapper's itab has *net.TCPConn's hash")
	}
}
