//go:build linux

package ebpf

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
)

// programContext names the context a program runs in, by its section: the
// contexts that can interrupt (or, for preemptible ones, be scheduled in
// between) each other's programs on the same CPU.
func programContext(section string) string {
	switch {
	case strings.HasPrefix(section, "uprobe/"), strings.HasPrefix(section, "uretprobe/"):
		return "uprobe"
	case strings.HasPrefix(section, "kprobe/"):
		return "kprobe"
	case strings.HasPrefix(section, "tracepoint/"):
		return "tracepoint"
	case strings.HasPrefix(section, "cgroup/"):
		return "cgroup"
	case section == "tc":
		return "tc"
	}
	return section
}

// TestPerCPUScratchPerContext checks that every per-CPU map is used by the
// programs of one context only. tc runs in softirq, which can interrupt a
// uprobe or kprobe program on the same CPU, and a uprobe program can be
// preempted by a task whose kprobe then runs there: a per-CPU scratch shared
// across contexts can be overwritten in the middle of a program (bpf_xor_path
// staged its patches in tc's ghash_work until kloak#383 phase 0). The debug
// counters are exempt: they only take atomic adds. The programs' instructions
// include the functions they call and their bpf_loop callbacks (the ELF
// reader links them in), not their tail calls, which are programs of their
// own, in the same context.
func TestPerCPUScratchPerContext(t *testing.T) {
	spec, err := loadTlsuprobe()
	if err != nil {
		t.Fatal(err)
	}

	users := map[string]map[string][]string{} // map -> context -> programs
	for _, name := range slices.Sorted(maps.Keys(spec.Programs)) {
		prog := spec.Programs[name]
		ctx := programContext(prog.SectionName)
		for _, ins := range prog.Instructions {
			if !ins.IsLoadFromMap() {
				continue
			}
			m := spec.Maps[ins.Reference()]
			if m == nil {
				continue
			}
			switch m.Type {
			case ebpf.PerCPUArray, ebpf.PerCPUHash, ebpf.LRUCPUHash:
			default:
				continue
			}
			if users[m.Name] == nil {
				users[m.Name] = map[string][]string{}
			}
			if !slices.Contains(users[m.Name][ctx], name) {
				users[m.Name][ctx] = append(users[m.Name][ctx], name)
			}
		}
	}

	// The scratch maps this test is about, so that it cannot pass by
	// finding no map at all.
	for m, ctx := range map[string]string{
		"kprobe_stage":         "kprobe",
		"ghash_engine_scratch": "tc",
	} {
		if len(users[m][ctx]) == 0 {
			t.Errorf("no %s program uses %s", ctx, m)
		}
	}

	for _, m := range slices.Sorted(maps.Keys(users)) {
		if m == "debug_counters" {
			continue
		}
		if ctxs := users[m]; len(ctxs) > 1 {
			t.Errorf("per-CPU map %s is used from several contexts: %v", m, ctxs)
		}
		// A uprobe program runs migrate-disabled but preemptible
		// (bpf_prog_run_array_uprobe): another task's uprobe can run on
		// its CPU in the middle of it, in the same context, and overwrite
		// a per-CPU buffer it is still using (TestUprobeChainPerThread
		// caught the prescan's read buffer and the verification's state
		// shared that way). Its buffers are per thread (task storage).
		// kprobe and tc programs run with preemption disabled.
		if progs := users[m]["uprobe"]; len(progs) > 0 {
			t.Errorf("per-CPU map %s is used by uprobe programs %v: use task storage", m, progs)
		}
	}
}

// TestUprobeChainPerThread's static half: the state that a write's chain of
// uprobe programs hands from one program to the next (entry uprobe ->
// bpf_h_extract -> bpf_xor_path, through tail calls) is per thread
// (uprobe_chain, task storage), not per CPU: a uprobe program is
// preemptible, and a thread resuming on its CPU would find another thread's
// state there. So the programs after the first of the chain use no per-CPU
// map but the debug counters (atomic adds), and the chain's state map is
// task storage.
func TestUprobeChainStatePerThread(t *testing.T) {
	spec, err := loadTlsuprobe()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"uprobe_chain", "scratch", "verify_scratch"} {
		if m := spec.Maps[name]; m == nil || m.Type != ebpf.TaskStorage {
			t.Fatalf("%s: %v, want a task storage map", name, m)
		}
	}
	for _, name := range []string{"bpf_h_extract", "bpf_xor_path"} {
		prog := spec.Programs[name]
		if prog == nil {
			t.Fatalf("no program %s", name)
		}
		chain := false
		for _, ins := range prog.Instructions {
			if !ins.IsLoadFromMap() {
				continue
			}
			m := spec.Maps[ins.Reference()]
			if m == nil {
				continue
			}
			if m.Name == "uprobe_chain" {
				chain = true
			}
			switch m.Type {
			case ebpf.PerCPUArray, ebpf.PerCPUHash, ebpf.LRUCPUHash:
				if m.Name != "debug_counters" {
					t.Errorf("%s uses per-CPU map %s", name, m.Name)
				}
			}
		}
		if !chain {
			t.Errorf("%s does not use uprobe_chain", name)
		}
	}
}
