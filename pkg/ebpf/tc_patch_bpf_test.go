//go:build linux

package ebpf

import (
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/spinningfactory/kloak/pkg/cgroups"
)

// tcpFrame wraps payload in Ethernet, IPv4 or IPv6 (by src's family) and TCP
// headers. The TCP checksum is left zero: tc_egress_patch, like the stack on
// a veth, leaves it to checksum offload.
func tcpFrame(src, dst netip.Addr, sport, dport uint16, seq uint32, payload []byte) []byte {
	tcp := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(tcp[0:], sport)
	binary.BigEndian.PutUint16(tcp[2:], dport)
	binary.BigEndian.PutUint32(tcp[4:], seq)
	tcp[12] = 5 << 4 // data offset: 20 bytes
	tcp[13] = 0x18   // PSH, ACK
	binary.BigEndian.PutUint16(tcp[14:], 65535)
	copy(tcp[20:], payload)
	return ipFrame(src, dst, unix.IPPROTO_TCP, tcp)
}

// selfCgroupID returns the cgroup v2 ID of this process.
func selfCgroupID(t *testing.T) uint64 {
	t.Helper()
	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if p, ok := strings.CutPrefix(line, "0::"); ok {
			id, err := cgroups.GetCgroupInodeFromPath(filepath.Join("/sys/fs/cgroup", p))
			if err != nil {
				t.Skipf("cgroup ID: %v", err)
			}
			return id
		}
	}
	t.Skip("not on cgroup v2")
	return 0
}

// monotonicNow returns CLOCK_MONOTONIC in nanoseconds: bpf_ktime_get_ns.
func monotonicNow(t *testing.T) uint64 {
	t.Helper()
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		t.Fatal(err)
	}
	return uint64(ts.Nano())
}

// monotonicAgo returns the CLOCK_MONOTONIC timestamp of age nanoseconds ago,
// for an entry that old. CLOCK_MONOTONIC starts at boot: in a VM booted for
// the test (the Kernels workflow's), age can exceed the uptime, and now - age
// would wrap to a timestamp after now, of an entry not yet created. So it
// first waits for the uptime to pass age (at most age, once per boot).
func monotonicAgo(t *testing.T, age uint64) uint64 {
	t.Helper()
	now := monotonicNow(t)
	if now <= age {
		wait := time.Duration(age-now) + 100*time.Millisecond
		t.Logf("waiting %s for the uptime to pass %s", wait, time.Duration(age))
		time.Sleep(wait)
		now = monotonicNow(t)
	}
	return now - age
}
