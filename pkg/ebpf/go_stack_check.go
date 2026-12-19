package ebpf

import (
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/prometheus/client_golang/prometheus"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
)

// A Go function starts with a stack-split check: it compares the stack
// pointer with the goroutine's stack guard and, when the frame does not fit,
// branches to a block at the function's end that calls runtime.morestack and
// jumps back to the function's first instruction once the stack has grown
// (cmd/internal/obj/{x86/obj6,arm64/obj7}.go, stacksplit). A uprobe on that
// first instruction therefore runs twice for one call whenever the call
// grows the goroutine's stack, which happens at no particular call: a
// goroutine starts with a small stack (sized from the average use of the
// others since Go 1.19), so whether a given Write grows it depends on how
// deep it is called and on the stacks the runtime saw at its last GC. A
// second run of the crypto/tls Write uprobe re-stages the write and counts
// and reports it twice, and takes a placeholder's continuation
// (prescan_continue) on its first run, leaving the second one, whose
// references the kprobe publishes, without it.
//
// goStackCheckEnd returns the offset of a Go function's first instruction
// after that check: a uprobe there runs once per call, with the arguments
// still in their registers (the check only writes scratch registers and the
// flags). code is the function's machine code from its first instruction
// (it may run past the function's end). The check is recognized
// instruction by instruction, and the block its branch goes to must call a
// function and jump back to the first instruction: anything else is an
// error, never a guess.
func goStackCheckEnd(machine elf.Machine, code []byte) (int, error) {
	switch machine {
	case elf.EM_AARCH64:
		return goStackCheckEndArm64(code)
	case elf.EM_X86_64:
		return goStackCheckEndAmd64(code)
	default:
		return 0, fmt.Errorf("no Go stack check decoder for %v", machine)
	}
}

// goStackCheckMaxInsns bounds the instructions of a stack check: the longest
// form (a frame above StackBig) has 6 on amd64 and on arm64, 7 on arm64 when
// the frame size needs a MOVZ/MOVK to load.
const goStackCheckMaxInsns = 8

// goMorestackBlockMaxInsns bounds the morestack block: it spills and reloads
// the register arguments around the call (9 integer and 15 floating-point
// ones at most on amd64, in pairs on arm64), then jumps back.
const goMorestackBlockMaxInsns = 64

var errNoGoStackCheck = errors.New("no Go stack check")

// errNotGoFunction is goFuncBodyOffset's error for a file that is not a Go
// executable, or a Go executable without the function: there is nothing of
// it to attach (a Go program that does not link crypto/tls, say).
var errNotGoFunction = errors.New("no such Go function")

// goStackCheckEndArm64 decodes the arm64 stack check:
//
//	MOVD 16(g), R16                      ldr x16, [x28, #16]
//	[SUB(S) $(frame-StackSmall), RSP, R17; [BLO morestack]]
//	CMP R16, RSP|R17                     cmp sp|x17, x16
//	BLS morestack                        b.ls
//
// with the scratch registers R16, R17 and R27 (REGTMP, a constant too large
// for an immediate) as the only ones written.
func goStackCheckEndArm64(code []byte) (int, error) {
	scratch := func(r uint32) bool { return r == 16 || r == 17 || r == 27 }
	for i := 0; i < goStackCheckMaxInsns && 4*i+4 <= len(code); i++ {
		pc := 4 * i
		ins := binary.LittleEndian.Uint32(code[pc:])
		rd := ins & 0x1f
		switch {
		case ins&0xff000010 == 0x54000000: // B.cond
			cond := ins & 0xf
			target := pc + 4*int(int32(ins<<8)>>13) // imm19, sign-extended
			if cond != 0x9 && cond != 0x3 {         // LS, LO
				return 0, fmt.Errorf("%w: b.cond %#x at %#x", errNoGoStackCheck, cond, pc)
			}
			if err := checkMorestackArm64(code, target); err != nil {
				return 0, err
			}
			if cond == 0x9 {
				return pc + 4, nil
			}
		case ins&0xffc00000 == 0xf9400000: // LDR Xt, [Xn, #imm]
			if !scratch(rd) {
				return 0, fmt.Errorf("%w: ldr into x%d at %#x", errNoGoStackCheck, rd, pc)
			}
		case ins&0x9f800000 == 0x91000000, // ADD/SUB(S) Xd, Xn, #imm
			ins&0x9f000000 == 0x8b000000: // ADD/SUB(S) Xd, Xn, Xm (shifted or extended)
			setsFlags := ins&(1<<29) != 0
			if !scratch(rd) && (!setsFlags || rd != 31) { // CMP: SUBS XZR
				return 0, fmt.Errorf("%w: add/sub into x%d at %#x", errNoGoStackCheck, rd, pc)
			}
		case ins&0x9f800000 == 0x92800000: // MOVN/MOVZ/MOVK Xd, #imm
			if ins&0x60000000 == 0x20000000 || !scratch(rd) { // opc 01 is unallocated
				return 0, fmt.Errorf("%w: mov into x%d at %#x", errNoGoStackCheck, rd, pc)
			}
		default:
			return 0, fmt.Errorf("%w: instruction %#08x at %#x", errNoGoStackCheck, ins, pc)
		}
	}
	return 0, fmt.Errorf("%w: no b.ls in the first %d instructions", errNoGoStackCheck, goStackCheckMaxInsns)
}

// checkMorestackArm64 checks that the block at target calls a function (BL)
// and then jumps back to the first instruction (B).
func checkMorestackArm64(code []byte, target int) error {
	if target <= 0 || target%4 != 0 || target >= len(code) {
		return fmt.Errorf("%w: branch to %#x, outside the code", errNoGoStackCheck, target)
	}
	called := false
	for i := 0; i < goMorestackBlockMaxInsns && target+4*i+4 <= len(code); i++ {
		pc := target + 4*i
		ins := binary.LittleEndian.Uint32(code[pc:])
		off := 4 * int(int32(ins<<6)>>6) // imm26, sign-extended
		switch ins & 0xfc000000 {
		case 0x94000000: // BL
			called = true
		case 0x14000000: // B
			if called && pc+off == 0 {
				return nil
			}
			return fmt.Errorf("%w: the block at %#x branches to %#x", errNoGoStackCheck, target, pc+off)
		}
	}
	return fmt.Errorf("%w: the block at %#x does not call and jump back", errNoGoStackCheck, target)
}

// goStackCheckEndAmd64 decodes the amd64 stack check (register ABI: g in
// R14):
//
//	CMPQ SP, 16(R14)                     | LEAQ -(frame-StackSmall)(SP), R12
//	                                     | CMPQ R12, 16(R14)
//	                                     | MOVQ SP, R12; SUBQ $(frame-StackSmall), R12
//	                                     | JCS morestack; CMPQ R12, 16(R14)
//	JLS morestack
//
// with R12 and R13 (not argument registers) as the only ones written.
func goStackCheckEndAmd64(code []byte) (int, error) {
	scratch := func(r byte) bool { return r == 12 || r == 13 }
	pc := 0
	for i := 0; i < goStackCheckMaxInsns; i++ {
		at := pc
		byteAt := func(n int) (byte, error) {
			if pc+n >= len(code) {
				return 0, fmt.Errorf("%w: code ends in the instruction at %#x", errNoGoStackCheck, at)
			}
			return code[pc+n], nil
		}
		b, err := byteAt(0)
		if err != nil {
			return 0, err
		}
		var rex byte
		if b&0xf0 == 0x40 {
			rex = b
			pc++
			if b, err = byteAt(0); err != nil {
				return 0, err
			}
		}
		// Jcc rel8 and Jcc rel32: JLS (BE) ends the check, JCS (B) is the
		// underflow guard of a frame above StackBig.
		if rex == 0 && (b&0xf0 == 0x70 || b == 0x0f) {
			var cond byte
			var rel, n int
			if b == 0x0f {
				op, err := byteAt(1)
				if err != nil {
					return 0, err
				}
				if op&0xf0 != 0x80 || pc+6 > len(code) {
					return 0, fmt.Errorf("%w: instruction 0f %#02x at %#x", errNoGoStackCheck, op, at)
				}
				cond, rel, n = op&0x0f, int(int32(binary.LittleEndian.Uint32(code[pc+2:]))), 6
			} else {
				r, err := byteAt(1)
				if err != nil {
					return 0, err
				}
				cond, rel, n = b&0x0f, int(int8(r)), 2
			}
			pc += n
			if cond != 0x6 && cond != 0x2 {
				return 0, fmt.Errorf("%w: jcc %#x at %#x", errNoGoStackCheck, cond, at)
			}
			if err := checkMorestackAmd64(code, pc+rel); err != nil {
				return 0, err
			}
			if cond == 0x6 {
				return pc, nil
			}
			continue
		}
		if rex&0x08 == 0 { // every other instruction of the check is 64-bit
			return 0, fmt.Errorf("%w: instruction %#02x at %#x", errNoGoStackCheck, b, at)
		}
		modrm, err := byteAt(1)
		if err != nil {
			return 0, err
		}
		mod, reg, rm := modrm>>6, (modrm>>3&7)|(rex&4)<<1, modrm&7|(rex&1)<<3
		pc += 2
		// The memory operand's SIB byte and displacement.
		if mod != 3 {
			if rm&7 == 4 {
				sib, err := byteAt(0)
				if err != nil {
					return 0, err
				}
				pc++
				if mod == 0 && sib&7 == 5 {
					pc += 4
				}
			}
			switch {
			case mod == 1:
				pc++
			case mod == 2, mod == 0 && rm&7 == 5:
				pc += 4
			}
		}
		var writes bool
		var dst byte
		switch b {
		case 0x3b, 0x39: // CMP r, r/m; CMP r/m, r
		case 0x8d: // LEA r, m
			writes, dst = true, reg
		case 0x8b: // MOV r, r/m
			writes, dst = true, reg
		case 0x89: // MOV r/m, r
			if mod != 3 {
				return 0, fmt.Errorf("%w: store at %#x", errNoGoStackCheck, at)
			}
			writes, dst = true, rm
		case 0x83, 0x81: // SUB r/m, imm (/5); CMP r/m, imm (/7)
			if reg&7 != 5 && reg&7 != 7 {
				return 0, fmt.Errorf("%w: group-1 /%d at %#x", errNoGoStackCheck, reg&7, at)
			}
			if reg&7 == 5 {
				if mod != 3 {
					return 0, fmt.Errorf("%w: store at %#x", errNoGoStackCheck, at)
				}
				writes, dst = true, rm
			}
			if b == 0x83 {
				pc++
			} else {
				pc += 4
			}
		default:
			return 0, fmt.Errorf("%w: instruction %#02x at %#x", errNoGoStackCheck, b, at)
		}
		if writes && !scratch(dst) {
			return 0, fmt.Errorf("%w: write to r%d at %#x", errNoGoStackCheck, dst, at)
		}
		if pc > len(code) {
			return 0, fmt.Errorf("%w: code ends in the instruction at %#x", errNoGoStackCheck, at)
		}
	}
	return 0, fmt.Errorf("%w: no jls in the first %d instructions", errNoGoStackCheck, goStackCheckMaxInsns)
}

// checkMorestackAmd64 checks that the block at target calls a function
// (CALL rel32) and then jumps back to the first instruction (JMP rel32 or
// rel8). The block's other instructions (argument spills and reloads) are
// not decoded: the call and the jump are found by their encodings, the
// jump's by its exact displacement back to offset 0.
func checkMorestackAmd64(code []byte, target int) error {
	if target <= 0 || target >= len(code) {
		return fmt.Errorf("%w: branch to %#x, outside the code", errNoGoStackCheck, target)
	}
	end := min(len(code), target+8*goMorestackBlockMaxInsns)
	called := false
	for pc := target; pc < end; pc++ {
		switch {
		case code[pc] == 0xe8 && pc+5 <= end:
			called = true
		case called && code[pc] == 0xe9 && pc+5 <= end &&
			pc+5+int(int32(binary.LittleEndian.Uint32(code[pc+1:]))) == 0:
			return nil
		case called && code[pc] == 0xeb && pc+2 <= end && pc+2+int(int8(code[pc+1])) == 0:
			return nil
		}
	}
	return fmt.Errorf("%w: the block at %#x does not call and jump back", errNoGoStackCheck, target)
}

// goFuncBodyOffset returns the file offset of symbol's first instruction
// after its stack check (goStackCheckEnd) in the Go executable at path: the
// address a uprobe that must run once per call attaches at.
func goFuncBodyOffset(path, symbol string) (uint64, error) {
	f, err := elf.Open(path)
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	if f.Section(".go.buildinfo") == nil {
		// Not a Go executable: no need to read its symbol table.
		return 0, fmt.Errorf("%w: %s is not a Go executable", errNotGoFunction, path)
	}
	// Looked up, not loaded (elf_scan.go): a Go binary's symbol table is
	// large.
	var sym *elf.Symbol
	err = scanELFSymbols(f, elf.SHT_SYMTAB, []string{symbol}, func(s elf.Symbol) {
		if sym == nil && elf.ST_TYPE(s.Info) == elf.STT_FUNC {
			sym = &s
		}
	})
	if err != nil {
		return 0, fmt.Errorf("reading the symbols of %s: %w", path, err)
	}
	if sym == nil {
		return 0, fmt.Errorf("%w: no function %s in %s", errNotGoFunction, symbol, path)
	}
	// The segment that maps the function, to turn its address into a file
	// offset (as cilium/ebpf's link.Executable does).
	for _, prog := range f.Progs {
		if prog.Type != elf.PT_LOAD || prog.Flags&elf.PF_X == 0 ||
			sym.Value < prog.Vaddr || sym.Value+sym.Size > prog.Vaddr+prog.Filesz {
			continue
		}
		// Bounded: a corrupt size must not allocate gigabytes.
		const maxFuncSize = 1 << 20
		if sym.Size == 0 || sym.Size > maxFuncSize {
			return 0, fmt.Errorf("function %s in %s has size %d", symbol, path, sym.Size)
		}
		code := make([]byte, sym.Size)
		if _, err := prog.ReadAt(code, int64(sym.Value-prog.Vaddr)); err != nil {
			return 0, fmt.Errorf("reading %s in %s: %w", symbol, path, err)
		}
		n, err := goStackCheckEnd(f.Machine, code)
		if err != nil {
			return 0, fmt.Errorf("%s in %s: %w", symbol, path, err)
		}
		return sym.Value - prog.Vaddr + prog.Off + uint64(n), nil
	}
	return 0, fmt.Errorf("no executable segment of %s maps %s", path, symbol)
}

// Reasons of a Go crypto/tls Write uprobe attached at the function's entry
// (goWriteEntryFallbacks).
const (
	// goWriteFallbackStackCheck: the function's first instructions are not
	// a stack check goStackCheckEnd recognizes (a Go release or build mode
	// that changed it): the decoder needs to learn the new form.
	goWriteFallbackStackCheck = "stack_check_unrecognized"
	// goWriteFallbackUnreadable: the function's code could not be read
	// (no Go build info, a size of 0 or above 1 MiB, no executable segment
	// that maps it), though the uprobe found its symbol.
	goWriteFallbackUnreadable = "function_unreadable"
)

// goWriteEntryFallbacks counts the Go crypto/tls Write uprobes attached at
// the function's entry because goFuncBodyOffset failed, by reason. There,
// a Write that grows the goroutine's stack runs the uprobe twice
// (goStackCheckEnd): its references are staged twice, and the first run
// takes a placeholder's continuation from the previous Write, so a
// placeholder cut across Writes goes out with its rest unpatched.
//
// A counter rather than a gauge of the processes attached that way: the
// cause is the binary (its Go version or build mode), so one attach is
// enough to act on, and the reason, which says what to fix, is known only
// at the attach. A gauge would have to follow every way a uprobe goes
// (process exit and exec, the lifecycle sweep, adoption by the next
// controller) to stay exact, and would lose the reason.
var goWriteEntryFallbacks = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "kloak_go_write_uprobe_entry_fallbacks_total",
	Help: "Go crypto/tls Write uprobes attached at the function's entry instead of past its stack check, " +
		"where a Write that grows its goroutine's stack runs the uprobe twice (a placeholder cut across Writes " +
		"may then go out partly unpatched). reason: stack_check_unrecognized (a stack check kloak does not decode), " +
		"function_unreadable (the function's code could not be read).",
}, []string{"reason"})

func init() {
	// Both series exist from the start, at 0, for increase() to see the
	// first fallback.
	goWriteEntryFallbacks.WithLabelValues(goWriteFallbackStackCheck)
	goWriteEntryFallbacks.WithLabelValues(goWriteFallbackUnreadable)
	ctrlmetrics.Registry.MustRegister(goWriteEntryFallbacks)
}

// countGoWriteEntryFallback counts a Go Write uprobe attached at the entry
// because goFuncBodyOffset returned err, and returns the reason.
func countGoWriteEntryFallback(err error) string {
	reason := goWriteFallbackUnreadable
	if errors.Is(err, errNoGoStackCheck) {
		reason = goWriteFallbackStackCheck
	}
	goWriteEntryFallbacks.WithLabelValues(reason).Inc()
	return reason
}
