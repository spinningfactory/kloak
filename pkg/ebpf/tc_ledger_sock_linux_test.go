//go:build linux

package ebpf

import (
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"runtime"
	"testing"
	"time"

	ciliumebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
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

// vethPod is a pod netns's veth peer to a host-side netns (newTCTestEnv),
// with the test objects loaded and tc_prog_array filled.
type vethPod struct {
	e       *tcTestEnv
	objs    *tlsuprobeObjects
	pod     *os.File
	hostIdx int
	hostIP  netip.Addr
}

func newVethPod(t *testing.T) *vethPod {
	t.Helper()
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
	return &vethPod{e: e, objs: objs, pod: pod, hostIdx: host.Attrs().Index, hostIP: hostIP}
}

// attach attaches tc_egress_patch at ingress on the host side of the veth.
func (v *vethPod) attach(t *testing.T) {
	t.Helper()
	closer, err := testManager(TCAttachAuto).attachTCProgram(v.objs.TcEgressPatch, v.hostIdx, true, v.e.nsFile)
	if err != nil {
		// The test kernels before 6.6 have neither TCX nor clsact (vimto's
		// ci-kernels): attaching is tested where it can be.
		t.Skipf("attaching tc_egress_patch: %v", err)
	}
	t.Cleanup(func() { _ = closer.Close() })
}

// dial connects from the pod to a listener on the host side, returning
// the client's and the server's ends.
func (v *vethPod) dial(t *testing.T) (*net.TCPConn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp4", netip.AddrPortFrom(v.hostIP, 8443).String())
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
		if err := unix.Setns(int(v.pod.Fd()), unix.CLONE_NEWNET); err != nil {
			dc <- dialed{err: err}
			return
		}
		c, err := net.DialTimeout("tcp4", netip.AddrPortFrom(v.hostIP, 8443).String(), 5*time.Second)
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
	t.Cleanup(func() { _ = d.c.Close() })
	srv, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return d.c, srv
}

// TestTCLedgerRealSocket runs the ledger as the controller loads it (in
// sk_storage, ledger_storage_hash 0) on a real connection: a pod netns's
// veth peer, tc_egress_patch at ingress on the host side, a 40 KB write of
// Go-sized records carrying a 30 KB placeholder, published in the inbox as
// the kprobe would (the socket's write_seq and cookie). The server gets the
// real value under valid tags; once it acknowledged everything, the next
// segment frees every record by snd_una.
func TestTCLedgerRealSocket(t *testing.T) {
	v := newVethPod(t)
	v.attach(t)
	client, srv := v.dial(t)
	objs, hostIP := v.objs, v.hostIP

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

// TestTCSocketCookieAfterAttach: a connection opened before tc_egress_patch
// was attached (and outside kloak's cgroup connect hooks: kloak started
// after the pod) has no socket cookie, so the tcp_sendmsg kprobe, which can
// only read it, publishes nothing for it. tc gives it one on its first
// segment after the attach, so its next write is seen with one.
func TestTCSocketCookieAfterAttach(t *testing.T) {
	v := newVethPod(t)
	client, srv := v.dial(t)

	// fentry on tcp_sendmsg reads the socket's cookie as the kprobe does
	// (without making one), for this process's writes.
	kspec, err := btf.LoadKernelSpec()
	if err != nil {
		t.Skipf("kernel BTF: %v", err)
	}
	var sc *btf.Struct
	if err := kspec.TypeByName("sock_common", &sc); err != nil {
		t.Fatal(err)
	}
	off := -1
	for _, m := range sc.Members {
		if m.Name == "skc_cookie" {
			off = int(m.Offset.Bytes())
		}
	}
	if off < 0 {
		t.Fatal("sock_common has no skc_cookie")
	}
	seen, err := ciliumebpf.NewMap(&ciliumebpf.MapSpec{Type: ciliumebpf.Array, KeySize: 4, ValueSize: 8, MaxEntries: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer seen.Close()
	prog, err := ciliumebpf.NewProgram(&ciliumebpf.ProgramSpec{
		Type:       ciliumebpf.Tracing,
		AttachType: ciliumebpf.AttachTraceFEntry,
		AttachTo:   "tcp_sendmsg",
		License:    "GPL",
		Instructions: asm.Instructions{
			asm.Mov.Reg(asm.R6, asm.R1),
			asm.FnGetCurrentPidTgid.Call(),
			asm.RSh.Imm(asm.R0, 32),
			asm.JNE.Imm(asm.R0, int32(os.Getpid()), "out"),
			asm.LoadMem(asm.R2, asm.R6, 0, asm.DWord),          // sk
			asm.LoadMem(asm.R3, asm.R2, int16(off), asm.DWord), // sk->skc_cookie
			asm.StoreMem(asm.RFP, -8, asm.R3, asm.DWord),
			asm.StoreImm(asm.RFP, -12, 0, asm.Word),
			asm.LoadMapPtr(asm.R1, seen.FD()),
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Imm(asm.R2, -12),
			asm.Mov.Reg(asm.R3, asm.RFP),
			asm.Add.Imm(asm.R3, -8),
			asm.Mov.Imm(asm.R4, 0),
			asm.FnMapUpdateElem.Call(),
			asm.Mov.Imm(asm.R0, 0).WithSymbol("out"),
			asm.Return(),
		},
	})
	if err != nil {
		t.Skipf("fentry program: %v", err)
	}
	defer prog.Close()
	l, err := link.AttachTracing(link.TracingOptions{Program: prog})
	if err != nil {
		t.Skipf("attaching fentry/tcp_sendmsg: %v", err)
	}
	defer l.Close()

	// write sends b and returns the cookie tcp_sendmsg saw.
	write := func(b string) uint64 {
		t.Helper()
		none := ^uint64(0)
		if err := seen.Put(uint32(0), none); err != nil {
			t.Fatal(err)
		}
		if _, err := client.Write([]byte(b)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(b))
		if _, err := io.ReadFull(srv, buf); err != nil || string(buf) != b {
			t.Fatalf("server read %q, %v", buf, err)
		}
		var c uint64
		if err := seen.Lookup(uint32(0), &c); err != nil {
			t.Fatal(err)
		}
		if c == none {
			t.Fatal("fentry/tcp_sendmsg did not see the write")
		}
		return c
	}
	if c := write("before"); c != 0 {
		t.Fatalf("the socket has cookie %d before tc saw it", c)
	}
	v.attach(t)
	if c := write("first"); c != 0 {
		t.Fatalf("cookie %d at the first write after the attach: tc runs after tcp_sendmsg", c)
	}
	c := write("second")
	if c == 0 {
		t.Fatal("no cookie at the second write: tc did not give the socket one")
	}
	if want := socketCookie(t, client); c != want {
		t.Errorf("cookie %d, SO_COOKIE says %d", c, want)
	}
}
