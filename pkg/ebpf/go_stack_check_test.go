package ebpf

import (
	"debug/elf"
	"encoding/hex"
	"errors"
	"testing"
)

// goStackCheckCases are whole Go functions, compiled for linux by Go 1.24
// (go build, then their symbols' bytes): a frame of at most StackSmall
// (CMP SP), up to StackBig (SUB/LEA, then CMP) and above it (the underflow
// guard; on arm64 the frame size through REGTMP), each with its morestack
// block at the end. end is where the stack check ends.
var goStackCheckCases = []struct {
	name    string
	machine elf.Machine
	end     int
	code    string
}{
	{name: "amd64 small", machine: elf.EM_X86_64, end: 6,
		code: "493b6610762d554889e54883ec18488d0c0348030d6fe80a0048894c24106690e83b000000488b4c24104801c84883c4" +
			"185dc3488944240848895c24100f1f00e8bb10ffff488b442408488b5c2410ebaf"},
	{name: "amd64 medium", machine: elf.EM_X86_64, end: 15,
		code: "4c8d6424b84d3b66100f86b7000000554889e54881ecc0000000488d7c2420488d7fe048896c24f0488d6c24f0e80234" +
			"ffff488b6d0031c9eb0f4889ca480fafd0488954cc2048ffc14883f9147ceb48899c24d8000000488b052ae50a0031db" +
			"31c94889cfe836f1ffff488b9424d80000004889d648c1fa3f48b8cdcccccccccccccc4889d148f7ee4801f248c1fa04" +
			"4829ca488d149248c1e2024829d666904883fe14730e488b44f4204881c4c00000005dc34889f0b9140000000f1f4000" +
			"e8db30ffff90488944240848895c2410e8cb0fffff488b442408488b5c241090e91bffffff"},
	{name: "amd64 large", machine: elf.EM_X86_64, end: 26,
		code: "4989e44981ec283e00000f82b60000004d3b66100f86ac000000554889e54881eca03e0000488d7c2420b9d007000048" +
			"89c231c0f348ab31c0eb0f4889c6480faff2488974c42048ffc0483dd00700007ce948899c24b83e0000488b0527e40a" +
			"0031db31c94889cfe833f0ffff488b9424b83e00004889d648c1fa3f48b89eefa7c64b3789414889d148f7ee48c1fa09" +
			"4829ca4869d2d00700004829d60f1f004881fed0070000730e488b44f4204881c4a03e00005dc34889f0b9d007000090" +
			"e8db2fffff90488944240848895c2410e8cb0effff488b442408488b5c241090e91bffffff"},
	{name: "arm64 small", machine: elf.EM_AARCH64, end: 12,
		code: "900b40f9ff6330eb29020054fe0f1df8fd831ff8fd2300d12200008be21300f9fb0500b0620742f9e20f00f90d000094" +
			"e20f40f9e31340f94200038b0000028bfd835ff8fe0743f8c0035fd6e08700a9e3031eaa17c5ff97e08740a9e9ffff17"},
	{name: "arm64 medium", machine: elf.EM_AARCH64, end: 16,
		code: "900b40f9f14301d13f0210ebc9050054fe0f13f8fd831ff8fd2300d1f4a300919b000010fdef3ea9fd6300d1b3ceff97" +
			"fd2300d1e2031faa05000014447c009be5a30091a47822f8420400915f5000f16bffff54e17300f9fb0500b060b740f9" +
			"e1031faae2031faae30302aa3dfcff97a49999d28499b9f28499d9f28499f9f2e57340f9847c459b8400058b84fc4493" +
			"84fc85cb8408048ba00804cb1f5000f1c2000054e1a30091207860f8fd835ff8fe074df8c0035fd6810280d22dceff97" +
			"1f2003d5e08700a9e3031eaae1c4ff97e08740a9cbffff170000000000000000"},
	{name: "arm64 large", machine: elf.EM_AARCH64, end: 24,
		code: "900b40f91bc687d2f1633beb230600543f0210ebe90500541bd687d2f4633bcb9dfa3fa99f020091fd2300d1f0a30091" +
			"e40f409184603a911f7e81a81f0204ebcdffff54e2031faa05000014447c009be5a30091a47822f8420400915f401ff1" +
			"6bffff54e1631ff9fb0500b060b740f9e1031faae2031faae30302aa01fcff97c4f39dd2e4d4b8f264e9c6f22431e8f2" +
			"e5635ff9847c459b84fc499384fc85cb01fa80d22094049b1f401ff1e2000054e1a30091207860f8fdfb7fa91bd687d2" +
			"ff633b8bc0035fd6f2cdff971f2003d5e08700a9e3031eaaa6c4ff97e08740a9c8ffff17000000000000000000000000"},
}

func goStackCheckCode(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestGoStackCheckEnd(t *testing.T) {
	for _, c := range goStackCheckCases {
		t.Run(c.name, func(t *testing.T) {
			got, err := goStackCheckEnd(c.machine, goStackCheckCode(t, c.code))
			if err != nil || got != c.end {
				t.Fatalf("goStackCheckEnd = %d, %v; want %d", got, err, c.end)
			}
		})
	}
}

// TestGoStackCheckEndRefuses checks that code that is not a Go stack check,
// or one that writes a register the uprobe reads, is an error, never an
// offset.
func TestGoStackCheckEndRefuses(t *testing.T) {
	edit := func(name string, at int, b ...byte) []byte {
		for _, c := range goStackCheckCases {
			if c.name == name {
				code := goStackCheckCode(t, c.code)
				copy(code[at:], b)
				return code
			}
		}
		t.Fatalf("no case %q", name)
		return nil
	}
	for _, c := range []struct {
		name    string
		machine elf.Machine
		code    []byte
	}{
		{"empty", elf.EM_AARCH64, nil},
		{"other machine", elf.EM_386, edit("amd64 small", 0)},
		// arm64: the guard loaded into x0, the first argument.
		{"arm64 ldr into x0", elf.EM_AARCH64, edit("arm64 small", 0, 0x80, 0x0b, 0x40, 0xf9)},
		// arm64: sub x1, sp, #80 (the second argument) in place of x17.
		{"arm64 sub into x1", elf.EM_AARCH64, edit("arm64 medium", 4, 0xe1, 0x43, 0x01, 0xd1)},
		// arm64: b.ge in place of b.ls.
		{"arm64 b.ge", elf.EM_AARCH64, edit("arm64 small", 8, 0x2a)},
		// arm64: the morestack block's jump back aimed one instruction late.
		{"arm64 no jump back", elf.EM_AARCH64, edit("arm64 small", 92, 0xea)},
		// arm64: a NOSPLIT function: no stack check.
		{"arm64 nosplit", elf.EM_AARCH64, edit("arm64 small", 0, 0xfe, 0x0f, 0x1d, 0xf8)},
		// amd64: cmp rax, [r14+16] is fine, but lea rax (an argument) is not.
		{"amd64 lea into rax", elf.EM_X86_64, edit("amd64 medium", 0, 0x48, 0x8d, 0x44)},
		// amd64: mov r12, rsp stored to memory.
		{"amd64 store", elf.EM_X86_64, edit("amd64 large", 0, 0x49, 0x89, 0x24)},
		// amd64: jg in place of jls.
		{"amd64 jg", elf.EM_X86_64, edit("amd64 small", 4, 0x7f)},
		// amd64: the jump back aimed one byte late.
		{"amd64 no jump back", elf.EM_X86_64, edit("amd64 small", 80, 0xb0)},
		// amd64: a NOSPLIT function starting with push rbp.
		{"amd64 nosplit", elf.EM_X86_64, edit("amd64 small", 0, 0x55)},
		{"amd64 truncated", elf.EM_X86_64, goStackCheckCode(t, goStackCheckCases[1].code)[:7]},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := goStackCheckEnd(c.machine, c.code)
			if err == nil {
				t.Fatalf("goStackCheckEnd = %d, want an error", got)
			}
			t.Log(err)
			if c.machine != elf.EM_386 && !errors.Is(err, errNoGoStackCheck) {
				t.Fatalf("error %v, want errNoGoStackCheck", err)
			}
		})
	}
}
