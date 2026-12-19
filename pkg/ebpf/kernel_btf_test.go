//go:build linux

package ebpf

import (
	"os"
	"slices"
	"testing"

	"github.com/cilium/ebpf"
)

func TestModuleBTFNames(t *testing.T) {
	for _, tc := range []struct {
		name    string
		entries []string
		modules []string
		misread bool
	}{
		{"vmlinux only", []string{"vmlinux"}, nil, false},
		{"modules", []string{"vmlinux", "veth", "nf_conntrack", "bpf_testmod"}, []string{"bpf_testmod", "nf_conntrack", "veth"}, false},
		// Linux 7.4 with CONFIG_DEBUG_INFO_BTF_INLINE (cilium/ebpf#2152).
		{"vmlinux.inline", []string{"vmlinux", "vmlinux.inline", "veth"}, []string{"veth"}, true},
		{"vmlinux.inline alone", []string{"vmlinux", "vmlinux.inline"}, nil, true},
		{"empty", nil, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			modules, misread := moduleBTFNames(tc.entries)
			if !slices.Equal(modules, tc.modules) || misread != tc.misread {
				t.Errorf("moduleBTFNames(%q) = %q, %v; want %q, %v", tc.entries, modules, misread, tc.modules, tc.misread)
			}
		})
	}
}

// TestWithKernelBTF checks that the options are left alone on a kernel
// cilium/ebpf reads correctly, and that otherwise vmlinux's and the
// modules' BTF are set as the relocation targets, keeping the caller's.
func TestWithKernelBTF(t *testing.T) {
	targets, err := relocationTargets()
	if err != nil {
		t.Fatal(err)
	}
	in := &ebpf.CollectionOptions{}
	out, err := withKernelBTF(in)
	if err != nil {
		t.Fatal(err)
	}
	if targets == nil {
		if out != in {
			t.Errorf("options changed on a kernel cilium/ebpf reads correctly")
		}
		t.Skipf("%s has no entry cilium/ebpf misreads", kernelBTFDir)
	}
	if out.Programs.KernelTypes != targets.kernel || len(out.Programs.ExtraRelocationTargets) != len(targets.modules) {
		t.Errorf("relocation targets not set: %+v", out.Programs)
	}
	if in.Programs.KernelTypes != nil {
		t.Errorf("the caller's options were modified")
	}
}

// TestLoadWithExplicitBTF loads every object as the controller does on a
// kernel whose kernelBTFDir cilium/ebpf misreads (Linux 7.4's
// vmlinux.inline): this kernel's entries plus a vmlinux.inline, so that the
// relocations go through the explicit targets on any kernel.
func TestLoadWithExplicitBTF(t *testing.T) {
	entries, err := os.ReadDir(kernelBTFDir)
	if err != nil {
		t.Skipf("no kernel BTF: %v", err)
	}
	names := []string{"vmlinux.inline"}
	for _, e := range entries {
		names = append(names, e.Name())
	}
	targets, err := loadRelocTargets(names)
	if err != nil {
		t.Fatal(err)
	}
	if targets == nil {
		t.Fatal("no explicit targets for a directory with vmlinux.inline")
	}
	objs := &tlsuprobeObjects{}
	if err := loadTlsuprobeObjects(objs, targets.apply(nil)); err != nil {
		skipUnlessRejected(t, err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	dispatch := &dispatchObjects{}
	if err := loadDispatchObjects(dispatch, targets.apply(nil)); err != nil {
		skipUnlessRejected(t, err)
	}
	t.Cleanup(func() { _ = dispatch.Close() })
	if err := fillDispatch(dispatch, objs); err != nil {
		t.Errorf("the trampolines don't take the entry programs: %v", err)
	}
}
