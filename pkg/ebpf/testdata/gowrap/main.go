// gowrap is the Go TLS client of the net.Conn wrapper tests
// (go_conn_wrappers_bpf_test.go), built with its DWARF, which go test's
// own binaries do not carry. It dials argv[1] and hands crypto/tls a
// net.Conn of the kind argv[2] names, prints "ready <local port> <hash of
// *fwdConn> <hash of *ownConn>", and on a line on stdin writes the hex
// payload argv[4] argv[3] times, then prints "done".
//
//	fwd:    a *fwdConn, which embeds the *net.TCPConn after another field,
//	        its Write the promoted one
//	own:    a *ownConn, which embeds it and defines its own Write
//	nested: a *tls.Conn over the *net.TCPConn (TLS in TLS)
package main

import (
	"bufio"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"strconv"
	"syscall"
	"unsafe"
)

type fwdConn struct {
	id uint64
	net.Conn
}

type ownConn struct{ net.Conn }

func (c *ownConn) Write(b []byte) (int, error) { return c.Conn.Write(b) }

// typeHash is the type hash of v's dynamic type (internal/abi.Type.Hash).
func typeHash(v any) uint32 {
	typ := (*[2]unsafe.Pointer)(unsafe.Pointer(&v))[0]
	return *(*uint32)(unsafe.Add(typ, 16))
}

func main() {
	addr, mode := os.Args[1], os.Args[2]
	n, err := strconv.Atoi(os.Args[3])
	if err != nil {
		panic(err)
	}
	payload, err := hex.DecodeString(os.Args[4])
	if err != nil {
		panic(err)
	}
	raw, err := net.Dial("tcp", addr)
	if err != nil {
		panic(err)
	}
	// SO_COOKIE: generated, as tc does on a pod's SYN (the kprobe publishes
	// nothing for a socket without one).
	sc, err := raw.(*net.TCPConn).SyscallConn()
	if err != nil {
		panic(err)
	}
	_ = sc.Control(func(fd uintptr) {
		var cookie uint64
		l := uint32(unsafe.Sizeof(cookie))
		_, _, _ = syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, syscall.SOL_SOCKET, 57,
			uintptr(unsafe.Pointer(&cookie)), uintptr(unsafe.Pointer(&l)), 0)
	})
	cfg := &tls.Config{InsecureSkipVerify: true} //nolint:gosec // a test server's self-signed certificate
	var under net.Conn
	switch mode {
	case "fwd":
		under = &fwdConn{id: 1, Conn: raw}
	case "own":
		under = &ownConn{raw}
	case "nested":
		outer := tls.Client(raw, cfg)
		if err := outer.Handshake(); err != nil {
			panic(err)
		}
		under = outer
	default:
		panic("mode " + mode)
	}
	c := tls.Client(under, cfg)
	if err := c.Handshake(); err != nil {
		panic(err)
	}
	fmt.Println("ready", raw.LocalAddr().(*net.TCPAddr).Port, typeHash(&fwdConn{}), typeHash(&ownConn{}))
	in := bufio.NewReader(os.Stdin)
	if _, err := in.ReadString('\n'); err != nil {
		return // the test is done with it
	}
	for range n {
		if _, err := c.Write(payload); err != nil {
			panic(err)
		}
	}
	fmt.Println("done")
	_, _ = in.ReadString('\n')
}
