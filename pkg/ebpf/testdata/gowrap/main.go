// gowrap is the Go TLS client of the net.Conn wrapper tests
// (go_conn_wrappers_bpf_test.go), built with its DWARF, which go test's
// own binaries do not carry. It dials argv[1] and hands crypto/tls a
// net.Conn of the kind argv[2] names, prints "ready <local port> <hash of
// *fwdConn> <hash of *ownConn>", and on a line on stdin writes the hex
// payload argv[4] argv[3] times, then prints "done". With argv[5] "split",
// each payload is written as two Writes, the second its last 10 bytes.
//
//	fwd:     a *fwdConn, which embeds the *net.TCPConn after another field,
//	         its Write the promoted one
//	own:     a *ownConn, which embeds it and defines its own Write
//	nested:  a *tls.Conn over the *net.TCPConn (TLS in TLS)
//	handoff: a *bufConn, which holds what is written after the handshake
//	         until flushed. Each round: this goroutine writes the payload
//	         (held, not sent); a second goroutine writes it but its last 10
//	         bytes on the same Conn; this goroutine writes on a second Conn
//	         (to argv[1]); the second goroutine writes the last 10 bytes and
//	         flushes.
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

// bufConn's Write is its own and sends later: once hold is set, what is
// written waits for flush.
type bufConn struct {
	net.Conn
	hold bool
	buf  []byte
}

func (c *bufConn) Write(b []byte) (int, error) {
	if c.hold {
		c.buf = append(c.buf, b...)
		return len(b), nil
	}
	return c.Conn.Write(b)
}

func (c *bufConn) flush() error {
	_, err := c.Conn.Write(c.buf)
	c.buf = nil
	return err
}

func must(_ int, err error) {
	if err != nil {
		panic(err)
	}
}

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
	var bc *bufConn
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
	case "handoff":
		bc = &bufConn{Conn: raw}
		under = bc
	default:
		panic("mode " + mode)
	}
	c := tls.Client(under, cfg)
	if err := c.Handshake(); err != nil {
		panic(err)
	}
	var c2 *tls.Conn
	if bc != nil {
		raw2, err := net.Dial("tcp", addr)
		if err != nil {
			panic(err)
		}
		c2 = tls.Client(raw2, cfg)
		if err := c2.Handshake(); err != nil {
			panic(err)
		}
		bc.hold = true
	}
	fmt.Println("ready", raw.LocalAddr().(*net.TCPAddr).Port, typeHash(&fwdConn{}), typeHash(&ownConn{}))
	in := bufio.NewReader(os.Stdin)
	if _, err := in.ReadString('\n'); err != nil {
		return // the test is done with it
	}
	head, rest := payload[:len(payload)-10], payload[len(payload)-10:]
	if bc != nil {
		run, ran := make(chan func()), make(chan struct{})
		go func() {
			for f := range run {
				f()
				ran <- struct{}{}
			}
		}()
		other := func(f func()) { run <- f; <-ran }
		for range n {
			must(c.Write(payload))
			other(func() { must(c.Write(head)) })
			must(c2.Write([]byte("x")))
			other(func() { must(c.Write(rest)) })
			other(func() { must(0, bc.flush()) })
		}
	} else {
		for range n {
			if len(os.Args) > 5 && os.Args[5] == "split" {
				must(c.Write(head))
				must(c.Write(rest))
				continue
			}
			must(c.Write(payload))
		}
	}
	fmt.Println("done")
	_, _ = in.ReadString('\n')
}
