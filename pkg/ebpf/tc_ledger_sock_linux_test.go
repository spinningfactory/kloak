//go:build linux

package ebpf

import (
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"runtime"
	"testing"
	"time"

	ciliumebpf "github.com/cilium/ebpf"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// TCP_REPAIR_QUEUE's send queue, and TCP_REPAIR's "off, no window probe"
// (include/uapi/linux/tcp.h).
const (
	tcpSendQueue     = 2
	tcpRepairOffNoWP = -1
)

// tcpWriteSeq is the socket's write_seq: the sequence number of the next
// byte written, read in TCP repair mode (CAP_NET_ADMIN) while the socket is
// idle, as the tcp_sendmsg kprobe reads it.
func tcpWriteSeq(t *testing.T, c *net.TCPConn) uint32 {
	t.Helper()
	raw, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var seq int
	var serr error
	if err := raw.Control(func(fd uintptr) {
		if serr = unix.SetsockoptInt(int(fd), unix.SOL_TCP, unix.TCP_REPAIR, 1); serr != nil {
			return
		}
		defer func() { _ = unix.SetsockoptInt(int(fd), unix.SOL_TCP, unix.TCP_REPAIR, tcpRepairOffNoWP) }()
		if serr = unix.SetsockoptInt(int(fd), unix.SOL_TCP, unix.TCP_REPAIR_QUEUE, tcpSendQueue); serr != nil {
			return
		}
		seq, serr = unix.GetsockoptInt(int(fd), unix.SOL_TCP, unix.TCP_QUEUE_SEQ)
	}); err != nil {
		t.Fatal(err)
	}
	if serr != nil {
		t.Skipf("reading write_seq in TCP repair mode: %v", serr)
	}
	return uint32(seq)
}

func socketCookie(t *testing.T, c *net.TCPConn) uint64 {
	t.Helper()
	raw, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var cookie uint64
	var serr error
	if err := raw.Control(func(fd uintptr) {
		cookie, serr = unix.GetsockoptUint64(int(fd), unix.SOL_SOCKET, unix.SO_COOKIE)
	}); err != nil || serr != nil {
		t.Fatalf("SO_COOKIE: %v %v", err, serr)
	}
	return cookie
}

// TestTCLedgerRealSocket runs the ledger as the controller loads it (in
// sk_storage, ledger_storage_hash 0) on a real connection: a pod netns's
// veth peer, tc_egress_patch at ingress on the host side, a 40 KB write of
// Go-sized records carrying a 30 KB placeholder, published in the inbox as
// the kprobe would (the socket's write_seq and cookie). The server gets the
// real value under valid tags; once it acknowledged everything, the next
// segment frees every record by snd_una.
func TestTCLedgerRealSocket(t *testing.T) {
	e := newTCTestEnv(t) // this goroutine's thread, in a new host-side netns
	objs := loadTestObjects(t)
	for _, w := range []struct {
		slot uint32
		prog *ciliumebpf.Program
	}{{0, objs.TcGhashUpdate}, {1, objs.TcGhashStage}, {2, objs.TcLedger}} {
		if err := objs.TcProgArray.Put(w.slot, uint32(w.prog.FD())); err != nil {
			t.Fatal(err)
		}
	}

	pod := newNetns(t)
	podNS, err := netlink.NewHandleAt(netns.NsHandle(pod.Fd()), unix.NETLINK_ROUTE)
	if err != nil {
		t.Fatal(err)
	}
	defer podNS.Close()
	e.inTestNS(t)
	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "kl-host0"}, PeerName: "kl-pod0"}
	if err := netlink.LinkAdd(veth); err != nil {
		t.Skipf("creating a veth pair: %v", err)
	}
	host, err := netlink.LinkByName("kl-host0")
	if err != nil {
		t.Fatal(err)
	}
	peer, err := netlink.LinkByName("kl-pod0")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetNsFd(peer, int(pod.Fd())); err != nil {
		t.Fatal(err)
	}
	hostIP, podIP := netip.MustParseAddr("10.200.0.1"), netip.MustParseAddr("10.200.0.2")
	addr := func(h *netlink.Handle, name string, ip netip.Addr) {
		l, err := h.LinkByName(name)
		if err != nil {
			t.Fatal(err)
		}
		a := &netlink.Addr{IPNet: &net.IPNet{IP: ip.AsSlice(), Mask: net.CIDRMask(30, 32)}}
		if err := h.AddrAdd(l, a); err != nil {
			t.Fatal(err)
		}
		if err := h.LinkSetUp(l); err != nil {
			t.Fatal(err)
		}
	}
	hostNS, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		t.Fatal(err)
	}
	defer hostNS.Close()
	addr(hostNS, "kl-host0", hostIP)
	addr(podNS, "kl-pod0", podIP)
	closer, err := testManager(TCAttachAuto).attachTCProgram(objs.TcEgressPatch, host.Attrs().Index, true, e.nsFile)
	if err != nil {
		// The test kernels before 6.6 have neither TCX nor clsact (vimto's
		// ci-kernels): attaching is tested where it can be.
		t.Skipf("attaching tc_egress_patch: %v", err)
	}
	defer func() { _ = closer.Close() }()

	ln, err := net.Listen("tcp4", netip.AddrPortFrom(hostIP, 8443).String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	type dialed struct {
		c   *net.TCPConn
		err error
	}
	dc := make(chan dialed, 1)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread stays in the pod netns
		if err := unix.Setns(int(pod.Fd()), unix.CLONE_NEWNET); err != nil {
			dc <- dialed{err: err}
			return
		}
		c, err := net.DialTimeout("tcp4", netip.AddrPortFrom(hostIP, 8443).String(), 5*time.Second)
		if err != nil {
			dc <- dialed{err: err}
			return
		}
		dc <- dialed{c: c.(*net.TCPConn)}
	}()
	d := <-dc
	if d.err != nil {
		t.Fatal(d.err)
	}
	client := d.c
	defer func() { _ = client.Close() }()
	srv, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()

	rng := rand.New(rand.NewPCG(383, 30))
	s := newLedgerStream(t, rng, false, 0, nil, goRecordSizes(false, 40000), nil, [][3]int{{100, 30000, 0}})
	s.base = tcpWriteSeq(t, client)
	f := &ledgerFixture{objs: objs, cgroupID: selfCgroupID(t), dst: hostIP}
	sport := uint16(client.LocalAddr().(*net.TCPAddr).Port)
	c := f.connPorts(t, s, sport, 8443)
	c.inboxCookie = socketCookie(t, client)
	c.publish(t, nil)

	got := make([]byte, len(s.stream))
	readErr := make(chan error, 1)
	go func() {
		_ = srv.SetReadDeadline(time.Now().Add(10 * time.Second))
		_, err := io.ReadFull(srv, got)
		readErr <- err
	}()
	if _, err := client.Write(s.stream); err != nil {
		t.Fatal(err)
	}
	if err := <-readErr; err != nil {
		t.Fatal(err)
	}
	if string(got) != string(s.expected) {
		t.Fatalf("server's stream: %s", firstDiff(got, s.expected))
	}
	s.verify(t, got, true)

	count := func(m *ciliumebpf.Map) int {
		n := 0
		var k, v []byte
		for it := m.Iterate(); it.Next(&k, &v); {
			n++
		}
		return n
	}
	recs := count(objs.LedgerRecs)
	if recs == 0 {
		t.Fatal("no decided record in ledger_recs")
	}
	if n := count(objs.LedgerConns); n != 0 {
		t.Errorf("%d ledgers in ledger_conns: the controller's go in sk_storage", n)
	}
	// Everything is acknowledged by now (the server read it): the next
	// segment frees the records by snd_una.
	acked := ledgerCounter(t, objs, "ledger_freed_acked")
	time.Sleep(100 * time.Millisecond)
	if _, err := client.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(srv, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("second write: %q %v", buf, err)
	}
	if freed := ledgerCounter(t, objs, "ledger_freed_acked") - acked; freed != uint64(recs) {
		t.Errorf("%d of %d records freed by snd_una", freed, recs)
	}
	if n := count(objs.LedgerRecs); n != 0 {
		t.Errorf("%d records left in ledger_recs", n)
	}
}
