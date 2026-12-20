//go:build linux

package ebpf

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	ciliumebpf "github.com/cilium/ebpf"
)

// Tests of the TLS 1.3 record padding refusal (ossl_write_pads, kloak#383):
// tc places a write's bytes by its records' lengths, which padding breaks,
// so the writes of an OpenSSL connection that pads are not staged, counted
// by reason, and leave as the library wrote them.

// opensslPadPy is an OpenSSL client driven through ctypes (the system
// libssl: Python's ssl module has no padding settings), TLS 1.3 with
// TLS_AES_128_GCM_SHA256 unless argv[2] is "tls12". argv[2] picks the
// padding:
//
//	none        no padding
//	block       SSL_CTX_set_block_padding(64): every record padded
//	callback    a record padding callback (32 bytes)
//	hs          SSL_CTX_set_block_padding_ex(1, 64): handshake records only (3.4+)
//	tls12       block padding on a TLS 1.2 connection (never padded)
//	ssl-after   SSL_set_block_padding(64) after the handshake: the SSL's
//	            setting, not its current record layer's (3.2+)
//	wrl-only    block padding from the context, then SSL_set_block_padding(1)
//	            after the handshake: the record layer's setting, not the SSL's
//
// It prints "ready", then on a first stdin line connects to argv[1] and
// prints its key log ("keylog <line>") and its local port; on a second, it
// writes argv[3] (hex) in one SSL_write and prints "done".
const opensslPadPy = `
import ctypes, ctypes.util, socket, sys
host, port = sys.argv[1].rsplit(":", 1)
mode, payload = sys.argv[2], bytes.fromhex(sys.argv[3])
L = ctypes.CDLL(ctypes.util.find_library("ssl") or "libssl.so.3")
P, I, S = ctypes.c_void_p, ctypes.c_int, ctypes.c_size_t
for name, res, args in [
        ("TLS_client_method", P, []), ("SSL_CTX_new", P, [P]), ("SSL_new", P, [P]),
        ("SSL_CTX_ctrl", ctypes.c_long, [P, I, ctypes.c_long, P]),
        ("SSL_CTX_set_ciphersuites", I, [P, ctypes.c_char_p]),
        ("SSL_CTX_set_block_padding", I, [P, S]), ("SSL_set_block_padding", I, [P, S]),
        ("SSL_CTX_set_record_padding_callback", None, [P, P]),
        ("SSL_CTX_set_keylog_callback", None, [P, P]),
        ("SSL_set_fd", I, [P, I]), ("SSL_connect", I, [P]),
        ("SSL_write", I, [P, ctypes.c_char_p, I])]:
    f = getattr(L, name)
    f.restype, f.argtypes = res, args
if mode == "hs" and not hasattr(L, "SSL_CTX_set_block_padding_ex"):
    print("skip: no SSL_CTX_set_block_padding_ex (OpenSSL < 3.4)", flush=True)
    sys.exit(0)
KEYLOG = ctypes.CFUNCTYPE(None, P, ctypes.c_char_p)
PADCB = ctypes.CFUNCTYPE(S, P, I, S, P)
keylog = KEYLOG(lambda ssl, line: print("keylog", line.decode(), flush=True))
padcb = PADCB(lambda ssl, typ, n, arg: 32)
ctx = L.SSL_CTX_new(L.TLS_client_method())
assert L.SSL_CTX_set_ciphersuites(ctx, b"TLS_AES_128_GCM_SHA256") == 1
L.SSL_CTX_set_keylog_callback(ctx, ctypes.cast(keylog, P))
if mode == "tls12":
    assert L.SSL_CTX_ctrl(ctx, 124, 0x0303, None) == 1  # SSL_CTRL_SET_MAX_PROTO_VERSION
if mode in ("block", "tls12", "wrl-only"):
    assert L.SSL_CTX_set_block_padding(ctx, 64) == 1
elif mode == "callback":
    L.SSL_CTX_set_record_padding_callback(ctx, ctypes.cast(padcb, P))
elif mode == "hs":
    L.SSL_CTX_set_block_padding_ex.restype = I
    L.SSL_CTX_set_block_padding_ex.argtypes = [P, S, S]
    assert L.SSL_CTX_set_block_padding_ex(ctx, 1, 64) == 1
print("ready", flush=True)
sys.stdin.readline()
sock = socket.create_connection((host, int(port)))
sock.getsockopt(socket.SOL_SOCKET, 57, 8)  # SO_COOKIE: generated, as tc does on a pod's SYN
ssl = L.SSL_new(ctx)
L.SSL_set_fd(ssl, sock.fileno())
assert L.SSL_connect(ssl) == 1
if mode == "ssl-after":
    assert L.SSL_set_block_padding(ssl, 64) == 1
elif mode == "wrl-only":
    assert L.SSL_set_block_padding(ssl, 1) == 1
print(sock.getsockname()[1], flush=True)
sys.stdin.readline()
assert L.SSL_write(ssl, payload, len(payload)) == len(payload)
print("done", flush=True)
sys.stdin.readline()
`

// opensslPadCase is one padding configuration of opensslPadPy and what the
// data plane does with its write: the counter that refuses it, or "" for a
// write that is published.
type opensslPadCase struct {
	mode, refusedBy string
	// shift moves the write record layer's padding callback offset pushed
	// (a neighbour row's, off by a patch release's change).
	shift int32
}

// TestPipelineOpenSSLPadding: a real OpenSSL client (the system libssl,
// through ctypes) writes one request with a placeholder on a connection
// with each padding configuration. A connection that pads (or whose SSL
// will: the next record layer's settings) has its write refused, counted by
// reason, nothing published, and its records go through tc unchanged,
// decrypting to the placeholder; one that does not, or that negotiated TLS
// 1.2 (never padded), has it published, and its records decrypt to the real
// value once tc has patched them.
func TestPipelineOpenSSLPadding(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("no python3")
	}
	cases := []opensslPadCase{
		{"none", "", 0},
		{"block", "ossl_pad_block", 0},
		{"callback", "ossl_pad_callback", 0},
		{"hs", "ossl_pad_hs", 0},
		{"tls12", "", 0},
		{"ssl-after", "ossl_pad_block", 0},
		{"wrl-only", "ossl_pad_block", 0},
		{"wrl-only", "ossl_pad_block", 8},
		{"wrl-only", "ossl_pad_block", -8},
	}
	for _, c := range cases {
		name := c.mode
		if c.shift != 0 {
			name = fmt.Sprintf("%s, row %+d", c.mode, c.shift)
		}
		t.Run(name, func(t *testing.T) {
			runOpenSSLPadCase(t, py, c)
		})
	}
}

func runOpenSSLPadCase(t *testing.T, py string, c opensslPadCase) {
	f := newPipelineFixture(t, realOfLen(300))
	shadow := []byte(f.secrets[0].Shadow)
	payload := bytes.Join([][]byte{[]byte("GET / HTTP/1.1\r\nAuthorization: Bearer "), shadow,
		[]byte("\r\n\r\n")}, nil)

	cmd := exec.Command(py, "-c", opensslPadPy, f.addr, c.mode, hex.EncodeToString(payload))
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
		lines := make(chan string, 1)
		go func() {
			l, err := out.ReadString('\n')
			if err != nil {
				l = "error: " + err.Error()
			}
			lines <- strings.TrimSpace(l)
		}()
		select {
		case l := <-lines:
			if strings.HasPrefix(l, "error: ") {
				t.Fatalf("python: %s", l)
			}
			return l
		case <-time.After(30 * time.Second):
			t.Fatal("python client timed out")
			return ""
		}
	}
	switch l := readLine(); {
	case strings.HasPrefix(l, "skip: "):
		t.Skip(l)
	case l != "ready":
		t.Fatalf("python: %q", l)
	}
	offsets := attachOpenSSLProcess(t, f, cmd.Process.Pid)
	if offsets.SSLToBlockPadding == 0 {
		t.Fatal("no padding offsets for the system libssl")
	}
	want := c.refusedBy
	if c.mode == "wrl-only" && offsets.WRLToEncCtx == 0 {
		// 3.0/3.1 pad with the SSL's settings as they seal each record:
		// SSL_set_block_padding(1) turned padding off.
		want = ""
	}
	if c.shift != 0 && offsets.WRLToEncCtx != 0 {
		// A neighbour row's write record layer offsets, 8 bytes off (as
		// 3.5.0's are for 3.5.8): the data plane places the padding
		// callback by the record layer's cbarg.
		key := tlsuprobeTlsBinaryKey{CgroupId: f.cgroupID}
		var val bpfTLSOffsets
		if err := f.objs.TlsOffsetConfig.Lookup(&key, &val); err != nil {
			t.Fatal(err)
		}
		val.OsslWRLToPadCb = uint32(int32(val.OsslWRLToPadCb) + c.shift)
		if err := f.objs.TlsOffsetConfig.Put(&key, &val); err != nil {
			t.Fatal(err)
		}
	}

	capture := startLoCapture(t)
	if _, err := io.WriteString(stdin, "connect\n"); err != nil {
		t.Fatal(err)
	}
	var keyLog bytes.Buffer
	var portLine string
	for {
		l := readLine()
		if rest, ok := strings.CutPrefix(l, "keylog "); ok {
			keyLog.WriteString(rest + "\n")
			continue
		}
		portLine = l
		break
	}
	sport, err := strconv.Atoi(portLine)
	if err != nil {
		t.Fatalf("python: port %q", portLine)
	}
	remote, err := net.ResolveTCPAddr("tcp", f.addr)
	if err != nil {
		t.Fatal(err)
	}
	var key tlsuprobeLedgerKey
	copy(key.DstIp[:], net.IPv4(127, 0, 0, 1).To16())
	key.SrcPort = uint16(sport>>8) | uint16(sport&0xff)<<8
	key.DstPort = uint16(remote.Port>>8) | uint16(remote.Port&0xff)<<8
	key.CgroupId = f.cgroupID

	names := []string{"ledger_publish", "ossl_pad_block", "ossl_pad_callback", "ossl_pad_hs", "ossl_pad_unread"}
	before := f.counters(t, names...)
	if _, err := io.WriteString(stdin, "write\n"); err != nil {
		t.Fatal(err)
	}
	if l := readLine(); l != "done" {
		t.Fatalf("python: %q", l)
	}
	time.Sleep(100 * time.Millisecond) // the last segments reach the capture
	capture.close()

	for _, n := range names[1:] {
		wantD := uint64(0)
		if n == want {
			wantD = 1
		}
		if d := debugCounter(t, f.objs, n) - before[n]; d != wantD {
			t.Errorf("%s +%d, want +%d", n, d, wantD)
		}
	}
	in, published := readPending(t, f.objs, key)
	published = published && in.NextSeq == 2
	if d := debugCounter(t, f.objs, "ledger_publish") - before["ledger_publish"]; (d == 1) != (want == "") || (d == 1) != published {
		t.Fatalf("ledger_publish +%d, the connection's write published %v: want published %v", d, published, want == "")
	}
	if c.mode == "tls12" {
		if in.Slot[1].Version != tlsVersion12 {
			t.Errorf("published TLS version %#x, want TLS 1.2", in.Slot[1].Version)
		}
		return // published: the TLS 1.3 tests check its records
	}

	// tc over the connection's bytes from its first application record:
	// the client's Finished is its only record under the handshake key.
	base, stream, dport := capture.stream(t, uint16(sport))
	anchor := tls13FirstAppRecord(t, stream)
	if published {
		if got := int(in.Slot[1].WriteSeq - base); got != anchor {
			t.Fatalf("write published at %d, its first record is at %d", got, anchor)
		}
		in.Cookie = 0 // BPF_PROG_RUN's socket is not the connection's
		storeInbox(t, f.objs, key, &in.tlsuprobeLedgerInbox)
	}
	lo := netip.MustParseAddr("127.0.0.1")
	patched := append([]byte{}, stream...)
	for off := anchor; off < len(stream); {
		n := min(1460, len(stream)-off)
		frame := tcpFrame(lo, lo, uint16(sport), dport, base+uint32(off), stream[off:off+n])
		fo := make([]byte, len(frame))
		ret, err := f.objs.TcEgressPatch.Run(&ciliumebpf.RunOptions{Data: frame, DataOut: fo})
		if err != nil {
			t.Fatal(err)
		}
		if ret != tcPass {
			t.Fatalf("segment [%d, %d): verdict %d", off, off+n, int32(ret))
		}
		copy(patched[off:], fo[l4Offset(fo)+20:])
		off += n
	}
	aead, iv := tls13ClientAppKey(t, tls.TLS_AES_128_GCM_SHA256, keyLog.Bytes())
	got := openTLS13Records(t, aead, iv, patched, anchor)
	if published {
		if wantPT := f.realStream(payload); !bytes.Equal(got, wantPT) {
			t.Fatalf("receiver got %q, want the real value", got)
		}
		return
	}
	if !bytes.Equal(patched, stream) {
		t.Error("tc changed the records of a refused write")
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("receiver got %q, want the write as written", got)
	}
	if c.mode == "block" {
		// The records were padded (64-byte blocks): what the ledger cannot
		// place, and why the write is refused.
		if n := int(binary.BigEndian.Uint16(stream[anchor+3:])) - 16; n%64 != 0 {
			t.Errorf("block padding: record plaintext of %d bytes, not a multiple of 64", n)
		}
	}
}

// tls13FirstAppRecord returns the offset of a TLS 1.3 client's first
// application record in its stream: past its ClientHello, any
// ChangeCipherSpec and its Finished, the one record under the handshake key
// (no client certificate).
func tls13FirstAppRecord(t *testing.T, stream []byte) int {
	t.Helper()
	encrypted := 0
	for off := 0; off+5 <= len(stream); {
		n := int(binary.BigEndian.Uint16(stream[off+3:]))
		switch stream[off] {
		case 0x16, 0x14: // handshake (ClientHello), ChangeCipherSpec
		case 0x17:
			if encrypted++; encrypted == 2 {
				return off
			}
		default:
			t.Fatalf("record type %#x at %d", stream[off], off)
		}
		off += 5 + n
	}
	t.Fatalf("no application record in the %d captured bytes", len(stream))
	return 0
}
