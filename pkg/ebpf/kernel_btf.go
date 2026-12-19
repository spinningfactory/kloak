//go:build linux

package ebpf

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
)

// kernelBTFDir is where the kernel publishes its BTF: vmlinux's, and one
// file per module that has BTF.
const kernelBTFDir = "/sys/kernel/btf"

// moduleBTFNames returns the modules among the entries of kernelBTFDir, and
// whether cilium/ebpf would misread the directory.
//
// cilium/ebpf v0.22 (btf.Cache.Modules) takes every entry but vmlinux for a
// module, and its CO-RE relocation fails on a name that is not a module's
// ("invalid module name"). Linux 7.4's CONFIG_DEBUG_INFO_BTF_INLINE adds
// vmlinux.inline, so on such a kernel no program with a CO-RE relocation
// loads. A module name has no dot: an entry with one is not a module.
func moduleBTFNames(entries []string) (modules []string, misread bool) {
	for _, e := range entries {
		switch {
		case e == "vmlinux":
		case filepath.Ext(e) != "":
			misread = true
		default:
			modules = append(modules, e)
		}
	}
	slices.Sort(modules)
	return modules, misread
}

// relocationTargets is the BTF kloak's CO-RE relocations resolve against
// when cilium/ebpf would misread kernelBTFDir: vmlinux's, and each module's,
// which is what cilium/ebpf uses itself on any other kernel. Computed once:
// decoding module BTF is costly, and the objects are loaded more than once
// (the pipeline, the uprobe trampolines, every test).
var relocationTargets = sync.OnceValues(func() (*relocTargets, error) {
	entries, err := os.ReadDir(kernelBTFDir)
	if err != nil {
		// No BTF: cilium/ebpf reports it itself, as before.
		return nil, nil
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return loadRelocTargets(names)
})

// loadRelocTargets loads the relocation targets for the entries of
// kernelBTFDir, or returns nil when cilium/ebpf reads them correctly.
func loadRelocTargets(entries []string) (*relocTargets, error) {
	modules, misread := moduleBTFNames(entries)
	if !misread {
		return nil, nil
	}
	cache := btf.NewCache()
	kernel, err := cache.Kernel()
	if err != nil {
		return nil, fmt.Errorf("loading the kernel's BTF: %w", err)
	}
	t := &relocTargets{kernel: kernel}
	for _, m := range modules {
		spec, err := cache.Module(m)
		if err != nil {
			return nil, fmt.Errorf("loading the BTF of module %s: %w", m, err)
		}
		t.modules = append(t.modules, spec)
	}
	return t, nil
}

type relocTargets struct {
	kernel  *btf.Spec
	modules []*btf.Spec
}

// withKernelBTF returns opts (nil for the defaults) with the CO-RE
// relocation targets set explicitly when cilium/ebpf would misread
// kernelBTFDir (moduleBTFNames), and opts unchanged otherwise.
//
// TODO(kloak): drop this once a cilium/ebpf release skips the entries that
// are not modules (cilium/ebpf#2152, fix in cilium/ebpf#2161).
func withKernelBTF(opts *ebpf.CollectionOptions) (*ebpf.CollectionOptions, error) {
	t, err := relocationTargets()
	if err != nil || t == nil {
		return opts, err
	}
	return t.apply(opts), nil
}

// apply returns a copy of opts with t as the relocation targets, unless the
// caller chose its own kernel types.
func (t *relocTargets) apply(opts *ebpf.CollectionOptions) *ebpf.CollectionOptions {
	var o ebpf.CollectionOptions
	if opts != nil {
		o = *opts
	}
	if o.Programs.KernelTypes == nil {
		o.Programs.KernelTypes = t.kernel
		o.Programs.ExtraRelocationTargets = append(slices.Clone(t.modules), o.Programs.ExtraRelocationTargets...)
	}
	return &o
}
