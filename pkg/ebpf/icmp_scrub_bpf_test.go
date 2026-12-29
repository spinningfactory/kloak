//go:build linux

package ebpf

import (
	"encoding/binary"
	"testing"

	ciliumebpf "github.com/cilium/ebpf"
)

// icmp4Frame builds an Ethernet + IPv4 + ICMPv4 error frame whose quoted
// inner datagram is an IPv4 TCP segment with innerDoff-byte TCP header and
// payload bytes of application data. icmpType is the ICMP message type.
func icmp4Frame(icmpType byte, innerDoff, payload int) []byte {
	f := make([]byte, 14+20+8+20+innerDoff+payload)
	binary.BigEndian.PutUint16(f[12:], 0x0800)
	ip := f[14:34]
	ip[0] = 0x45
	ip[9] = 1 // ICMP
	binary.BigEndian.PutUint16(ip[2:], uint16(len(f)-14))
	f[34] = icmpType // ICMP type, header is 8 bytes (34..42)
	in := f[42:62]   // inner IPv4 header
	in[0] = 0x45
	in[9] = 6 // inner protocol TCP
	// inner TCP header at 62; data offset nibble = innerDoff/4
	f[62+12] = byte((innerDoff / 4) << 4)
	return f
}

// icmp4OptsFrame is icmp4Frame with outerIHL- and innerIHL-byte IPv4
// headers (options), a 20-byte inner TCP header and payload bytes after it.
// A non-zero fragOff makes the quoted packet a non-first fragment.
func icmp4OptsFrame(icmpType byte, outerIHL, innerIHL, payload int, fragOff uint16) []byte {
	f := make([]byte, 14+outerIHL+8+innerIHL+20+payload)
	binary.BigEndian.PutUint16(f[12:], 0x0800)
	ip := f[14 : 14+outerIHL]
	ip[0] = 0x40 | byte(outerIHL/4)
	ip[9] = 1 // ICMP
	binary.BigEndian.PutUint16(ip[2:], uint16(len(f)-14))
	f[14+outerIHL] = icmpType
	in := f[14+outerIHL+8:]
	in[0] = 0x40 | byte(innerIHL/4)
	in[9] = 6 // TCP
	binary.BigEndian.PutUint16(in[6:], fragOff&0x1fff)
	in[innerIHL+12] = 0x50 // inner TCP data offset 5
	return f
}

// icmp6Frame is icmp4Frame for IPv6 (outer and inner), innerDoff-byte inner
// TCP header. icmpType is the ICMPv6 message type.
func icmp6Frame(icmpType byte, innerDoff, payload int) []byte {
	f := make([]byte, 14+40+8+40+innerDoff+payload)
	binary.BigEndian.PutUint16(f[12:], 0x86DD)
	ip := f[14:54]
	ip[0] = 0x60
	ip[6] = 58 // ICMPv6
	binary.BigEndian.PutUint16(ip[4:], uint16(len(f)-54))
	f[54] = icmpType // ICMPv6 type, 8-byte header (54..62)
	in := f[62:102]  // inner IPv6 header
	in[0] = 0x60
	in[6] = 6 // inner next header TCP
	f[102+12] = byte((innerDoff / 4) << 4)
	return f
}

func runICMPScrub(t *testing.T, prog *ciliumebpf.Program, in []byte) uint32 {
	t.Helper()
	ret, err := prog.Run(&ciliumebpf.RunOptions{Data: in})
	if err != nil {
		t.Fatalf("running tc_icmp_scrub: %v", err)
	}
	return ret
}

// TestICMPScrubDropsPayloadQuotes: tc_icmp_scrub drops inbound ICMP / ICMPv6
// error messages whose quote reaches into the inner TCP payload (patched
// ciphertext), and passes everything else (header-only quotes, informational
// messages, non-TCP inner, non-ICMP), so path-MTU discovery keeps working.
func TestICMPScrubDropsPayloadQuotes(t *testing.T) {
	objs := loadTestObjects(t)
	prog := objs.TcIcmpScrub

	cases := []struct {
		name string
		in   []byte
		want uint32
	}{
		{"v4 dest-unreach quoting payload", icmp4Frame(3, 20, 16), tcShot},
		{"v4 time-exceeded quoting payload", icmp4Frame(11, 20, 64), tcShot},
		{"v4 inner TCP options + payload", icmp4Frame(3, 32, 8), tcShot},
		{"v4 header-only quote", icmp4Frame(3, 20, 0), tcPass},
		{"v4 echo request (informational)", icmp4Frame(8, 20, 64), tcPass},
		{"v6 packet-too-big quoting payload", icmp6Frame(2, 20, 16), tcShot},
		{"v6 param-problem quoting payload", icmp6Frame(4, 20, 64), tcShot},
		{"v6 header-only quote", icmp6Frame(1, 20, 0), tcPass},
		{"v6 echo request (informational)", icmp6Frame(128, 20, 64), tcPass},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := runICMPScrub(t, prog, c.in); got != c.want {
				t.Fatalf("verdict %d, want %d", int32(got), int32(c.want))
			}
		})
	}

	// The pod picks its own IP options, and Linux echoes them into the
	// error's outer header: 60-byte headers on both sides put the inner TCP
	// header at byte 128 of the frame's L3, which must still be read.
	t.Run("v4 max IP options quoting payload", func(t *testing.T) {
		f := icmp4OptsFrame(11, 60, 60, 8, 0)
		if got := runICMPScrub(t, prog, f); got != tcShot {
			t.Fatalf("verdict %d, want drop", int32(got))
		}
	})
	t.Run("v4 max IP options, header-only quote", func(t *testing.T) {
		f := icmp4OptsFrame(11, 60, 60, 0, 0)
		if got := runICMPScrub(t, prog, f); got != tcPass {
			t.Fatalf("verdict %d, want pass", int32(got))
		}
	})
	// A non-first fragment's bytes after its IP header are payload.
	t.Run("v4 non-first fragment quoting payload", func(t *testing.T) {
		f := icmp4OptsFrame(3, 20, 20, 8, 185)
		if got := runICMPScrub(t, prog, f); got != tcShot {
			t.Fatalf("verdict %d, want drop", int32(got))
		}
	})
	t.Run("v4 unknown error type quoting payload", func(t *testing.T) {
		if got := runICMPScrub(t, prog, icmp4Frame(40, 20, 16)); got != tcShot {
			t.Fatalf("verdict %d, want drop", int32(got))
		}
	})

	// Inner protocol other than TCP is left alone.
	t.Run("v4 inner UDP passes", func(t *testing.T) {
		f := icmp4Frame(3, 20, 64)
		f[42+9] = 17 // inner protocol UDP
		if got := runICMPScrub(t, prog, f); got != tcPass {
			t.Fatalf("verdict %d, want pass", int32(got))
		}
	})
	// A plain (non-ICMP) IPv4 packet with payload passes untouched.
	t.Run("v4 non-icmp passes", func(t *testing.T) {
		f := icmp4Frame(3, 20, 64)
		f[14+9] = 6 // outer protocol TCP, not ICMP
		if got := runICMPScrub(t, prog, f); got != tcPass {
			t.Fatalf("verdict %d, want pass", int32(got))
		}
	})
}
