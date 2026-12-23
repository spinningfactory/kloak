package ebpf

import (
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// arm64Code assembles arm64 instruction words.
func arm64Code(words ...uint32) []byte {
	b := make([]byte, 4*len(words))
	for i, w := range words {
		binary.LittleEndian.PutUint32(b[4*i:], w)
	}
	return b
}

// arm64LdrX0 is LDR X0, [Xn, #off].
func arm64LdrX0(n, off uint32) uint32 { return 0xf9400000 | (off/8)<<10 | n<<5 }

const (
	arm64Ret     = 0xd65f03c0
	arm64BtiC    = 0xd503245f
	arm64MovX0Z  = 0xd2800000 // MOV X0, #0
	arm64LdrW1X0 = 0xb9400001 // LDR W1, [X0]
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestDecodePaddingArgLoad decodes SSL_get_record_padding_callback_arg as
// builds compile it, and refuses what is not one load of one field.
func TestDecodePaddingArgLoad(t *testing.T) {
	for _, tc := range []struct {
		name    string
		machine elf.Machine
		code    []byte
		want    uint32 // 0: refused
	}{
		// Ubuntu 24.04's 3.0.13: endbr64; mov 0x1d68(%rdi),%rax; xor %edi,%edi; ret.
		{"x86 3.0 (Ubuntu)", elf.EM_X86_64, mustHex(t, "f30f1efa488b87681d000031ffc3"), 7528},
		// Debian 13's 3.5.10: the SSL itself, or a QUIC object's handshake
		// layer (a call), both loading rlayer.record_padding_arg.
		{"x86 3.5 (Debian 13)", elf.EM_X86_64, mustHex(t,
			"f30f1efa4885ff74478b0785c07421a880743d4883ec08e8546b03004885c0741f488b80f00c00004883c40831ffc3"+
				"90488b87f00c000031ffc3660f1f44000031c04883c40831ffc30f1f800000000031c031ffc3"), 3312},
		// Alpine's 3.3.7: a QUIC connection's handshake layer through
		// qc->tls (0x40), inlined; NULL on the other returns.
		{"x86 3.3 (Alpine)", elf.EM_X86_64, mustHex(t,
			"4889f84885ff741d8b1785d2740dffca7511488b47404885c0740a488b80580c0000c331c0c3"), 3160},
		{"x86, chained loads", elf.EM_X86_64, mustHex(t, "488b4740488b80580c0000c3"), 3160},
		{"x86, two fields", elf.EM_X86_64, mustHex(t, "488b87681d0000c3488b87701d0000c3"), 0},
		{"x86, moved after the load", elf.EM_X86_64, mustHex(t, "488b87681d00004889f8c3"), 0},
		{"x86, called after the load", elf.EM_X86_64, mustHex(t, "488b87681d0000e800000000c3"), 0},
		{"x86, tail call", elf.EM_X86_64, mustHex(t, "488b87681d0000e900100000"), 0},
		{"x86, no load", elf.EM_X86_64, mustHex(t, "31c0c3"), 0},
		{"x86, undecodable", elf.EM_X86_64, mustHex(t, "488b87681d0000ffff"), 0},
		{"arm64 3.0", elf.EM_AARCH64, arm64Code(arm64BtiC, arm64LdrX0(0, 7528), arm64Ret), 7528},
		{"arm64 3.2+, two paths", elf.EM_AARCH64, arm64Code(
			arm64LdrW1X0,
			0x34000061, // CBZ W1, +12
			arm64MovX0Z,
			arm64Ret,
			arm64LdrX0(0, 3312),
			arm64Ret,
			arm64LdrX0(19, 3312), // after a call, from a saved register
			arm64Ret), 3312},
		{"arm64, chained loads", elf.EM_AARCH64, arm64Code(arm64LdrX0(0, 0x40), arm64LdrX0(0, 0xc58), arm64Ret), 3160},
		{"arm64, two fields", elf.EM_AARCH64, arm64Code(arm64LdrX0(0, 7528), arm64Ret, arm64LdrX0(0, 7536), arm64Ret), 0},
		{"arm64, moved after the load", elf.EM_AARCH64, arm64Code(arm64LdrX0(0, 7528), 0xaa1303e0 /* MOV X0, X19 */, arm64Ret), 0},
		{"arm64, stored, not written", elf.EM_AARCH64, arm64Code(arm64LdrX0(0, 7528), 0xf9000be0 /* STR X0, [SP, #16] */, arm64Ret), 7528},
		{"arm64, tail branch", elf.EM_AARCH64, arm64Code(arm64LdrX0(0, 7528), 0x14000400 /* B +4096 */), 0},
		{"arm64, indirect branch", elf.EM_AARCH64, arm64Code(arm64LdrX0(0, 7528), 0xd61f0020 /* BR X1 */), 0},
		{"arm64, no load", elf.EM_AARCH64, arm64Code(arm64MovX0Z, arm64Ret), 0},
		{"other machine", elf.EM_RISCV, []byte{0x13, 0, 0, 0}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := decodePaddingArgLoad(tc.machine, tc.code)
			if tc.want == 0 {
				if !errors.Is(err, errPaddingGetterUnrecognized) {
					t.Fatalf("decoded %d, %v; want refused", got, err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("decoded %d, %v; want %d", got, err, tc.want)
			}
		})
	}
}

// TestApplyPaddingArg moves the SSL's padding fields with the field the
// getter reads, and refuses a field too far to be the same layout.
func TestApplyPaddingArg(t *testing.T) {
	row30 := opensslOffsetTable["3.0.16"]
	got, err := applyPaddingArg(row30, 7528) // Ubuntu: 16 bytes past upstream
	if err != nil {
		t.Fatal(err)
	}
	if got.SSLToPaddingCb != 7520 || got.SSLToBlockPadding != 7536 || got.SSLToHSPadding != 0 {
		t.Errorf("Ubuntu 3.0: cb %d block %d hs %d, want 7520 7536 0", got.SSLToPaddingCb, got.SSLToBlockPadding, got.SSLToHSPadding)
	}
	if got.SSLToWRL != row30.SSLToWRL {
		t.Errorf("SSLToWRL moved: %d", got.SSLToWRL)
	}
	row34 := opensslOffsetTable["3.4.8"]
	if got, err := applyPaddingArg(row34, row34.SSLToPaddingCb+8); err != nil || got != row34 {
		t.Errorf("upstream 3.4: %+v, %v; want the row", got, err)
	}
	got, err = applyPaddingArg(row34, row34.SSLToPaddingCb+8-16)
	if err != nil || got.SSLToHSPadding != row34.SSLToHSPadding-16 || got.WRLToHSPadding != row34.WRLToHSPadding {
		t.Errorf("3.4 moved back: %+v, %v", got, err)
	}
	for _, arg := range []uint32{row34.SSLToPaddingCb + 8 + 4, row34.SSLToPaddingCb + 8 + 1024, 8} {
		if _, err := applyPaddingArg(row34, arg); !errors.Is(err, errPaddingGetterMismatch) {
			t.Errorf("arg %d: %v, want a mismatch", arg, err)
		}
	}
}

// TestOpenSSLPaddingLayout checks every committed release keeps the SSL's
// padding fields as their declaration does (record_padding_cb,
// record_padding_arg, block_padding, then hs_padding from 3.4), which
// applyPaddingArg relies on to place them from record_padding_arg. A
// release that moves one apart needs applyPaddingArg to learn it.
func TestOpenSSLPaddingLayout(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("..", "..", "tools", "openssl-offsets", "results", "openssl-*.json"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no reference JSONs: %v", err)
	}
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var ref opensslReferenceJSON
		if err := json.Unmarshal(data, &ref); err != nil {
			t.Fatal(err)
		}
		k := ref.KloakConfig
		if k.SSLToPaddingCb == nil || k.SSLToBlockPadding == nil || k.SSLToHSPadding == nil {
			t.Errorf("%s: padding offsets missing", filepath.Base(p))
			continue
		}
		cb := *k.SSLToPaddingCb
		if *k.SSLToBlockPadding != cb+16 {
			t.Errorf("%s: block_padding at %d, record_padding_cb at %d: not cb, arg, block", filepath.Base(p), *k.SSLToBlockPadding, cb)
		}
		if hs := *k.SSLToHSPadding; hs != 0 && hs != cb+24 {
			t.Errorf("%s: hs_padding at %d, record_padding_cb at %d: not right after block_padding", filepath.Base(p), hs, cb)
		}
	}
}

// TestOpenSSLPaddingOffsetsSystemLib places the padding fields for the
// host's libssl, when it has one of a release kloak knows: the decoded
// offset must be the row's, or a distro's move of it.
func TestOpenSSLPaddingOffsetsSystemLib(t *testing.T) {
	var lib string
	for _, p := range []string{"/lib/x86_64-linux-gnu/libssl.so.3", "/lib/aarch64-linux-gnu/libssl.so.3",
		"/usr/lib64/libssl.so.3", "/usr/lib/libssl.so.3"} {
		if _, err := os.Stat(p); err == nil {
			lib = p
			break
		}
	}
	if lib == "" {
		t.Skip("no system libssl.so.3")
	}
	crypto := filepath.Join(filepath.Dir(lib), "libcrypto.so.3")
	version, _, offsets, err := DetectOpenSSLVersion(os.Getpid(), "/proc/self/root"+crypto)
	if err != nil {
		t.Skipf("%s: %v", crypto, err)
	}
	got, getter, err := opensslPaddingOffsets(offsets, paddingGetterPaths(crypto, []string{lib}, func(l string) string { return l }))
	if err != nil {
		t.Fatalf("OpenSSL %s: %v", version, err)
	}
	if getter != lib {
		t.Errorf("getter read from %q, want %q", getter, lib)
	}
	if got.SSLToBlockPadding != got.SSLToPaddingCb+16 {
		t.Errorf("OpenSSL %s: cb %d block %d", version, got.SSLToPaddingCb, got.SSLToBlockPadding)
	}
	t.Logf("OpenSSL %s: padding cb %d (row %d), block %d, hs %d", version, got.SSLToPaddingCb,
		offsets.SSLToPaddingCb, got.SSLToBlockPadding, got.SSLToHSPadding)
}

// TestOpenSSLPaddingOffsetsUnchecked: a build without the getter, or with
// one kloak cannot decode, gets no padding check (all padding fields 0),
// and the reason.
func TestOpenSSLPaddingOffsetsUnchecked(t *testing.T) {
	row := opensslOffsetTable["3.4.8"]
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	got, getter, err := opensslPaddingOffsets(row, []string{self})
	if !errors.Is(err, errPaddingGetterMissing) || getter != "" {
		t.Fatalf("no getter: %q, %v", getter, err)
	}
	if paddingUncheckedReason(err) != paddingUncheckedMissing {
		t.Errorf("reason %q", paddingUncheckedReason(err))
	}
	if got.SSLToPaddingCb|got.SSLToBlockPadding|got.SSLToHSPadding|got.WRLToPaddingCb|got.WRLToBlockPadding|got.WRLToHSPadding != 0 {
		t.Errorf("padding fields kept: %+v", got)
	}
	if got.SSLToWRL != row.SSLToWRL {
		t.Errorf("SSLToWRL changed")
	}
	_, _, err = opensslPaddingOffsets(row, []string{filepath.Join(t.TempDir(), "missing")})
	if paddingUncheckedReason(err) != paddingUncheckedUnreadable {
		t.Errorf("unreadable: reason %q (%v)", paddingUncheckedReason(err), err)
	}
	for err, want := range map[error]string{
		errPaddingGetterUnrecognized: paddingUncheckedUnrecognized,
		errPaddingGetterMismatch:     paddingUncheckedMismatch,
	} {
		if got := paddingUncheckedReason(err); got != want {
			t.Errorf("%v: reason %q, want %q", err, got, want)
		}
	}
}

// TestPaddingGetterPaths: the file the version was read in, then the libssl
// beside it, then the others; no libcrypto.
func TestPaddingGetterPaths(t *testing.T) {
	got := paddingGetterPaths("/r/usr/lib/libcrypto.so.3",
		[]string{"/opt/lib/libssl.so.3", "/usr/lib/libcrypto.so.3", "/usr/lib/libssl.so.3"},
		func(l string) string { return "/r" + l })
	want := []string{"/r/usr/lib/libcrypto.so.3", "/r/usr/lib/libssl.so.3", "/r/opt/lib/libssl.so.3"}
	if len(got) != len(want) {
		t.Fatalf("%q, want %q", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("%q, want %q", got, want)
		}
	}
}
