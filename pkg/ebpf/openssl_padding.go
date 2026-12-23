package ebpf

import (
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/arch/arm64/arm64asm"
	"golang.org/x/arch/x86/x86asm"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
)

// The TLS 1.3 padding settings kloak checks (TLSOffsets.SSLToPaddingCb and
// the rest) are read in the SSL, past fields whose size a distro may change:
// Ubuntu's and Debian's OpenSSL 3.0 updates grow RECORD_LAYER by 16 bytes
// (Ubuntu 24.04's adds eivlen and taglen), which moves ssl_st's padding
// fields 16 bytes past upstream's. There, upstream's row reads
// max_early_data (16384 by default) as block_padding, and every TLS 1.3
// write would be refused. And a distro's debug package can lag its updates
// (Debian 12's was 3.0.20 under 3.0.22), so its DWARF cannot be relied on
// either. So the offsets are not taken from the row alone: the library's
// own accessor, SSL_get_record_padding_callback_arg, is one load of
// record_padding_arg, the field between record_padding_cb and block_padding
// (ssl_st in 3.0/3.1, SSL_CONNECTION.rlayer in 3.2+, declared together
// since 1.1.1), and its offset there says where this build keeps them
// (opensslPaddingOffsets).
const opensslPaddingGetter = "SSL_get_record_padding_callback_arg"

var (
	// errPaddingGetterMissing: the build has no SSL_get_record_padding_callback_arg.
	errPaddingGetterMissing = errors.New("no " + opensslPaddingGetter)
	// errPaddingGetterUnrecognized: its code is not the load the decoder knows.
	errPaddingGetterUnrecognized = errors.New(opensslPaddingGetter + " is not a load kloak decodes")
	// errPaddingGetterUnreadable: its code could not be read.
	errPaddingGetterUnreadable = errors.New(opensslPaddingGetter + " could not be read")
	// errPaddingGetterMismatch: it loads a field too far from the row's
	// record_padding_arg to be the same layout moved.
	errPaddingGetterMismatch = errors.New(opensslPaddingGetter + " disagrees with the offset table")
)

// paddingArgMaxShift bounds how far a build's record_padding_arg may sit
// from its release row's: a distro's added fields (Ubuntu: 16 bytes), not
// another struct.
const paddingArgMaxShift = 512

// decodePaddingArgLoad returns the offset of the field
// SSL_get_record_padding_callback_arg returns, from its machine code. At
// every return (a ret, or a jump to one), the value returned is that of the
// last instruction before it that wrote the return register (rax, x0); when
// that is a 64-bit load from a base register plus a positive displacement,
// the displacement is a field's offset. Every such return must load the same
// one, and at least one must: the other returns give NULL (a NULL or foreign
// SSL). In 3.0/3.1 the function is that load (`mov 0x1d68(%rdi),%rax`);
// from 3.2 it loads it from the SSL_CONNECTION, the SSL itself or a QUIC
// object's handshake layer (found by a call, or through a pointer the
// compiler inlined: `mov 0x40(%rdi),%rax; mov 0xc58(%rax),%rax`).
//
// The code is read in address order, which is how these short functions
// fall through to their returns. Two returns of different fields, an
// instruction the disassembler does not know, or a jump out of the function
// (a tail call returning something else) is an error, never a guess.
func decodePaddingArgLoad(machine elf.Machine, code []byte) (uint32, error) {
	var disps []int64
	pending := int64(-1) // the return register's last writer's field, or -1
	ret := func() {
		if pending >= 0 {
			disps = append(disps, pending)
		}
	}
	switch machine {
	case elf.EM_X86_64:
		for pc := 0; pc < len(code); {
			// ENDBR64 / ENDBR32 (CET's branch targets, at a function's
			// entry on -fcf-protection builds): no-ops x86asm does not know.
			if c := code[pc:]; len(c) >= 4 && c[0] == 0xf3 && c[1] == 0x0f && c[2] == 0x1e && (c[3] == 0xfa || c[3] == 0xfb) {
				pc += 4
				continue
			}
			inst, err := x86asm.Decode(code[pc:], 64)
			if err != nil {
				return 0, fmt.Errorf("%w: undecodable instruction at %#x: %v", errPaddingGetterUnrecognized, pc, err)
			}
			switch {
			case inst.Op == x86asm.RET:
				ret()
			case inst.Op == x86asm.JMP:
				rel, ok := inst.Args[0].(x86asm.Rel)
				if !ok {
					return 0, fmt.Errorf("%w: indirect jump at %#x", errPaddingGetterUnrecognized, pc)
				}
				if t := pc + inst.Len + int(rel); t < 0 || t >= len(code) {
					return 0, fmt.Errorf("%w: jump out of the function at %#x", errPaddingGetterUnrecognized, pc)
				}
				ret()
			case inst.Op == x86asm.CALL:
				pending = -1 // rax is the callee's
			case x86WritesRAX(&inst):
				pending = -1
				if m, ok := inst.Args[1].(x86asm.Mem); ok && inst.Op == x86asm.MOV && inst.Args[0] == x86asm.RAX &&
					m.Base != 0 && m.Base != x86asm.RIP && m.Index == 0 && m.Segment == 0 && m.Disp > 0 {
					pending = m.Disp
				}
			}
			pc += inst.Len
		}
	case elf.EM_AARCH64:
		for pc := 0; pc+4 <= len(code); pc += 4 {
			inst, err := arm64asm.Decode(code[pc : pc+4])
			if err != nil {
				return 0, fmt.Errorf("%w: undecodable instruction at %#x: %v", errPaddingGetterUnrecognized, pc, err)
			}
			ins := binary.LittleEndian.Uint32(code[pc:])
			switch inst.Op {
			case arm64asm.RET:
				ret()
			case arm64asm.BR, arm64asm.BLR:
				return 0, fmt.Errorf("%w: indirect branch at %#x", errPaddingGetterUnrecognized, pc)
			case arm64asm.BL:
				pending = -1 // x0 is the callee's
			case arm64asm.B, arm64asm.CBZ, arm64asm.CBNZ, arm64asm.TBZ, arm64asm.TBNZ:
				// The target (arm64asm.PCRel, relative to the instruction)
				// is the last argument.
				n := nArgs(&inst.Args)
				if rel, ok := inst.Args[n-1].(arm64asm.PCRel); ok {
					if t := pc + int(rel); t < 0 || t >= len(code) {
						return 0, fmt.Errorf("%w: branch out of the function at %#x", errPaddingGetterUnrecognized, pc)
					}
				}
				if inst.Op == arm64asm.B && n == 1 { // unconditional
					ret()
				}
			default:
				if arm64WritesX0(&inst) {
					pending = -1
					// LDR Xt, [Xn|SP, #imm12*8] into x0.
					if ins&0xffc00000 == 0xf9400000 && ins&0x1f == 0 && (ins>>10)&0xfff != 0 {
						pending = int64((ins>>10)&0xfff) * 8
					}
				}
			}
		}
	default:
		return 0, fmt.Errorf("%w: machine %v", errPaddingGetterUnrecognized, machine)
	}
	if len(disps) == 0 {
		return 0, fmt.Errorf("%w: no return of a loaded field", errPaddingGetterUnrecognized)
	}
	for _, d := range disps[1:] {
		if d != disps[0] {
			return 0, fmt.Errorf("%w: returns fields at %#x and %#x", errPaddingGetterUnrecognized, disps[0], d)
		}
	}
	if disps[0] >= 1<<20 {
		return 0, fmt.Errorf("%w: returns the field at %#x", errPaddingGetterUnrecognized, disps[0])
	}
	return uint32(disps[0]), nil
}

// x86WritesRAX reports whether inst may write rax: its destination (the
// first argument) is rax or a part of it (CMP, TEST, PUSH and BT only read
// theirs), or it writes rax implicitly. Over-reporting is safe: a return
// after an unknown writer is not taken for a load's.
func x86WritesRAX(inst *x86asm.Inst) bool {
	isRAX := func(a x86asm.Arg) bool {
		r, ok := a.(x86asm.Reg)
		return ok && (r == x86asm.RAX || r == x86asm.EAX || r == x86asm.AX || r == x86asm.AL || r == x86asm.AH)
	}
	switch inst.Op {
	case x86asm.CMP, x86asm.TEST, x86asm.PUSH, x86asm.BT:
		return false
	case x86asm.XCHG, x86asm.XADD, x86asm.CMPXCHG:
		return isRAX(inst.Args[0]) || isRAX(inst.Args[1]) || inst.Op == x86asm.CMPXCHG
	case x86asm.MUL, x86asm.IMUL, x86asm.DIV, x86asm.IDIV, x86asm.CPUID, x86asm.RDTSC, x86asm.RDTSCP,
		x86asm.CBW, x86asm.CWDE, x86asm.CDQE, x86asm.LODSB, x86asm.LODSW, x86asm.LODSD, x86asm.LODSQ,
		x86asm.IN, x86asm.SYSCALL, x86asm.XGETBV, x86asm.RDRAND:
		return true
	}
	return isRAX(inst.Args[0])
}

// arm64WritesX0 reports whether inst may write x0: its destination (the
// first argument, the second too for a load pair) is x0 or w0. Compares,
// tests and stores only read theirs. Over-reporting is safe, as for
// x86WritesRAX.
func arm64WritesX0(inst *arm64asm.Inst) bool {
	isX0 := func(a arm64asm.Arg) bool {
		switch r := a.(type) {
		case arm64asm.Reg:
			return r == arm64asm.X0 || r == arm64asm.W0
		case arm64asm.RegSP:
			return arm64asm.Reg(r) == arm64asm.X0 || arm64asm.Reg(r) == arm64asm.W0
		}
		return false
	}
	switch inst.Op {
	case arm64asm.CMP, arm64asm.CMN, arm64asm.TST, arm64asm.CCMP, arm64asm.CCMN,
		arm64asm.STR, arm64asm.STRB, arm64asm.STRH, arm64asm.STUR, arm64asm.STURB, arm64asm.STURH,
		arm64asm.STP, arm64asm.STNP, arm64asm.PRFM:
		return false
	case arm64asm.LDP, arm64asm.LDNP, arm64asm.LDPSW:
		return isX0(inst.Args[0]) || isX0(inst.Args[1])
	}
	return isX0(inst.Args[0])
}

// applyPaddingArg returns offsets with the SSL's padding fields placed for
// a build whose record_padding_arg is at arg: the row's, moved by arg's
// distance from the row's record_padding_arg (SSLToPaddingCb + 8, the field
// after it; TestOpenSSLPaddingLayout checks every row keeps them together).
// The write record layer's fields (WRLTo*) are another struct's, left as
// they are.
func applyPaddingArg(offsets TLSOffsets, arg uint32) (TLSOffsets, error) {
	if offsets.SSLToBlockPadding == 0 {
		return offsets, nil
	}
	shift := int64(arg) - int64(offsets.SSLToPaddingCb+8)
	if shift%8 != 0 || shift > paddingArgMaxShift || shift < -paddingArgMaxShift {
		return offsets, fmt.Errorf("%w: record_padding_arg at %d, the row's at %d",
			errPaddingGetterMismatch, arg, offsets.SSLToPaddingCb+8)
	}
	move := func(v *uint32) {
		if *v != 0 {
			*v = uint32(int64(*v) + shift)
		}
	}
	move(&offsets.SSLToPaddingCb)
	move(&offsets.SSLToBlockPadding)
	move(&offsets.SSLToHSPadding)
	return offsets, nil
}

// nArgs is the number of arguments of an arm64asm instruction (its Args
// array ends with nils).
func nArgs(args *arm64asm.Args) int {
	n := 0
	for n < len(args) && args[n] != nil {
		n++
	}
	return n
}

// paddingGetterCode returns the machine of the ELF file at path and the code
// of its SSL_get_record_padding_callback_arg (.dynsym, else .symtab).
func paddingGetterCode(path string) (elf.Machine, []byte, error) {
	f, err := elf.Open(path)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %v", errPaddingGetterUnreadable, err)
	}
	defer func() { _ = f.Close() }()
	var sym *elf.Symbol
	for _, typ := range []elf.SectionType{elf.SHT_DYNSYM, elf.SHT_SYMTAB} {
		err := scanELFSymbols(f, typ, []string{opensslPaddingGetter}, func(s elf.Symbol) {
			if sym == nil && elf.ST_TYPE(s.Info) == elf.STT_FUNC && s.Value != 0 {
				sym = &s
			}
		})
		if err != nil && !errors.Is(err, elf.ErrNoSymbols) {
			return 0, nil, fmt.Errorf("%w: %v", errPaddingGetterUnreadable, err)
		}
		if sym != nil {
			break
		}
	}
	if sym == nil {
		return f.Machine, nil, fmt.Errorf("%w in %s", errPaddingGetterMissing, path)
	}
	// An accessor is a few instructions: a larger one is not this function.
	code, err := elfFuncCode(f, sym, 4096)
	if err != nil {
		return f.Machine, nil, fmt.Errorf("%w: %v", errPaddingGetterUnreadable, err)
	}
	return f.Machine, code, nil
}

// elfFuncCode reads the code of function sym from the executable segment of
// f that maps it, refusing a size of 0 or above maxSize.
func elfFuncCode(f *elf.File, sym *elf.Symbol, maxSize uint64) ([]byte, error) {
	if sym.Size == 0 || sym.Size > maxSize {
		return nil, fmt.Errorf("function %s has size %d", sym.Name, sym.Size)
	}
	for _, prog := range f.Progs {
		if prog.Type != elf.PT_LOAD || prog.Flags&elf.PF_X == 0 ||
			sym.Value < prog.Vaddr || sym.Value+sym.Size > prog.Vaddr+prog.Filesz {
			continue
		}
		code := make([]byte, sym.Size)
		if _, err := prog.ReadAt(code, int64(sym.Value-prog.Vaddr)); err != nil {
			return nil, fmt.Errorf("reading %s: %w", sym.Name, err)
		}
		return code, nil
	}
	return nil, fmt.Errorf("no executable segment maps %s", sym.Name)
}

// paddingGetterPaths returns where to look for the SSL accessor of the
// OpenSSL whose version was read in versionPath (a host path): that file
// itself (a statically linked executable, or a libssl that carries the
// version), then the container's libssl in the same directory, then the
// others (host paths, as hostPathOf makes them).
func paddingGetterPaths(versionPath string, libs []string, hostPathOf func(string) string) []string {
	paths := []string{versionPath}
	dir := filepath.Dir(versionPath)
	var others []string
	for _, l := range libs {
		hp := hostPathOf(l)
		if hp == versionPath || !strings.HasPrefix(filepath.Base(l), "libssl") {
			continue
		}
		if filepath.Dir(hp) == dir {
			paths = append(paths, hp)
		} else {
			others = append(others, hp)
		}
	}
	return append(paths, others...)
}

// opensslPaddingOffsets places the padding fields of offsets (the row of the
// OpenSSL whose version was read in versionPath) for the build: from the
// record_padding_arg offset its SSL_get_record_padding_callback_arg loads,
// found in the first of paths that has it (paddingGetterPaths). A build it
// cannot read that from gets no padding check (the SSL's padding fields 0:
// ossl_write_pads checks nothing, as before kloak checked padding), and the
// error says why (paddingUncheckedReason).
func opensslPaddingOffsets(offsets TLSOffsets, paths []string) (TLSOffsets, string, error) {
	if offsets.SSLToBlockPadding == 0 {
		return offsets, "", nil
	}
	err := errPaddingGetterMissing
	for _, p := range paths {
		var machine elf.Machine
		var code []byte
		machine, code, err = paddingGetterCode(p)
		if errors.Is(err, errPaddingGetterMissing) {
			continue
		}
		var arg uint32
		if err == nil {
			arg, err = decodePaddingArgLoad(machine, code)
		}
		var placed TLSOffsets
		if err == nil {
			placed, err = applyPaddingArg(offsets, arg)
		}
		if err != nil {
			err = fmt.Errorf("%s: %w", p, err)
			break
		}
		return placed, p, nil
	}
	offsets.SSLToPaddingCb, offsets.SSLToBlockPadding, offsets.SSLToHSPadding = 0, 0, 0
	offsets.WRLToPaddingCb, offsets.WRLToBlockPadding, offsets.WRLToHSPadding = 0, 0, 0
	return offsets, "", err
}

// Reasons a build's TLS 1.3 padding is not checked
// (opensslPaddingUnchecked).
const (
	paddingUncheckedMissing      = "getter_missing"
	paddingUncheckedUnrecognized = "getter_unrecognized"
	paddingUncheckedUnreadable   = "getter_unreadable"
	paddingUncheckedMismatch     = "getter_mismatch"
)

// paddingUncheckedReason is the opensslPaddingUnchecked reason of an
// opensslPaddingOffsets error.
func paddingUncheckedReason(err error) string {
	switch {
	case errors.Is(err, errPaddingGetterUnrecognized):
		return paddingUncheckedUnrecognized
	case errors.Is(err, errPaddingGetterUnreadable):
		return paddingUncheckedUnreadable
	case errors.Is(err, errPaddingGetterMismatch):
		return paddingUncheckedMismatch
	default:
		return paddingUncheckedMissing
	}
}

// opensslPaddingUnchecked counts the OpenSSL offset pushes whose build's
// padding settings kloak could not place, by reason: their TLS 1.3 writes
// are rewritten without the padding check, as before kloak had one, so a
// write on a connection that pads its records is not refused at the
// uprobe. A counter, as
// kloak_go_write_uprobe_entry_fallbacks_total: the cause is the build, and
// the reason, which says what to fix, is known at the push.
var opensslPaddingUnchecked = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "kloak_openssl_padding_unchecked_total",
	Help: "OpenSSL offset pushes without the TLS 1.3 record padding check, because the build's " +
		opensslPaddingGetter + " could not place its padding settings. reason: getter_missing (no such " +
		"function), getter_unrecognized (code kloak does not decode), getter_unreadable (the code could not be " +
		"read), getter_mismatch (it reads a field too far from the offset table's).",
}, []string{"reason"})

func init() {
	for _, r := range []string{paddingUncheckedMissing, paddingUncheckedUnrecognized,
		paddingUncheckedUnreadable, paddingUncheckedMismatch} {
		opensslPaddingUnchecked.WithLabelValues(r)
	}
	ctrlmetrics.Registry.MustRegister(opensslPaddingUnchecked)
}
