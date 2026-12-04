//go:build linux

package ebpf

import (
	"fmt"

	"github.com/cilium/ebpf"
)

// debugCounterMap reads debug_counters and ledger_counters (per-CPU arrays
// of u64): each dataplaneEvents entry's values, summed over the CPUs. A nil
// ledger map reads as zeros.
type debugCounterMap struct {
	m      *ebpf.Map // debug_counters
	ledger *ebpf.Map // ledger_counters
}

func (d debugCounterMap) readCounters() ([]uint64, error) {
	if d.m == nil {
		return nil, fmt.Errorf("no debug_counters map")
	}
	out := make([]uint64, len(dataplaneEvents))
	if err := sumPerCPU(d.m, "debug_counters", out[:len(debugEvents)]); err != nil {
		return nil, err
	}
	if d.ledger != nil {
		if err := sumPerCPU(d.ledger, "ledger_counters", out[len(debugEvents):]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// sumPerCPU sets out[i] to the sum over CPUs of m's index i.
func sumPerCPU(m *ebpf.Map, name string, out []uint64) error {
	var perCPU []uint64
	for i := range out {
		if err := m.Lookup(uint32(i), &perCPU); err != nil {
			return fmt.Errorf("reading %s[%d]: %w", name, i, err)
		}
		for _, v := range perCPU {
			out[i] += v
		}
	}
	return nil
}
