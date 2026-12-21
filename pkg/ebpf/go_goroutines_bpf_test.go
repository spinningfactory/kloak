//go:build linux

package ebpf

import (
	"bytes"
	"fmt"
	"sync"
	"testing"
)

// TestPipelineGoConcurrentWrites: goroutines writing to one crypto/tls Conn
// at once (kloak#383). Write's uprobe runs before Write takes the Conn's
// output lock, so another goroutine's write can be staged between a write's
// uprobe and its send: keyed by the socket alone, it replaced the first's
// references (lost), and the first's send published the second's on the
// first's records. Keyed by goroutine (xor_pending_key.g), each send takes
// its own write's. Every goroutine writes its own secret's placeholder in
// writes of one length, so the receiver's stream is a sequence of whole
// writes, in the order the lock took them: each must be one goroutine's,
// with the real value, every record's tag valid. A write is about 1 KiB, so
// a segment holds fewer records than tc decides per packet.
func TestPipelineGoConcurrentWrites(t *testing.T) {
	const (
		goroutines = 8
		perG       = 40
	)
	reals := make([]string, goroutines)
	for i := range reals {
		reals[i] = realOfLen(64)
	}
	f := newPipelineFixture(t, reals...)
	payloads := make([][]byte, goroutines)
	wants := map[string]int{}
	for i := range payloads {
		payloads[i] = bytes.Join([][]byte{[]byte(fmt.Sprintf("G%02d: ", i)),
			[]byte(f.secrets[i].Shadow), bytes.Repeat([]byte{'.'}, 900)}, nil)
		wants[string(f.realStream(payloads[i]))] = i
	}
	capture := startLoCapture(t)
	c := f.dial(t, true)
	clearPending(t, f.objs)
	before := f.counters(t, "ledger_publish", "xor_pending_replaced", "xor_conn_unbound")

	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, goroutines)
	for i := range goroutines {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for range perG {
				if _, err := c.Write(payloads[i]); err != nil {
					errs <- err
					return
				}
			}
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	const writes = goroutines * perG
	for name, want := range map[string]uint64{"ledger_publish": writes, "xor_pending_replaced": 0, "xor_conn_unbound": 0} {
		if d := debugCounter(t, f.objs, name) - before[name]; d != want {
			t.Errorf("%s +%d, want +%d", name, d, want)
		}
	}

	got := f.pipelineReceived(t, c, capture, writes)
	n := len(payloads[0])
	if len(got) != writes*n {
		t.Fatalf("receiver got %d bytes, want %d writes of %d", len(got), writes, n)
	}
	per := make([]int, goroutines)
	for w := range writes {
		i, ok := wants[string(got[w*n:(w+1)*n])]
		if !ok {
			t.Fatalf("write %d is no goroutine's write with its real value: %q", w, got[w*n:(w+1)*n])
		}
		per[i]++
	}
	for i, k := range per {
		if k != perG {
			t.Errorf("goroutine %d: %d writes received, want %d", i, k, perG)
		}
	}
}

// TestSweepXorPending: the lifecycle sweep deletes the staged writes no send
// took within xorPendingMaxAge (a Go write's entry is its goroutine's, so
// the Conn's next write does not replace a failed one's), and keeps the
// others.
func TestSweepXorPending(t *testing.T) {
	objs := loadTestObjects(t)
	now := uint64(1_000) * xorPendingMaxAge
	keys := []tlsuprobeXorPendingKey{
		{Tgid: 1 << 30, Sk: 1, G: 1}, // staged just past the age: swept
		{Tgid: 1 << 30, Sk: 1, G: 2}, // staged at the age: kept
		{Tgid: 1 << 30, Sk: 2},       // staged now: kept
	}
	ages := []uint64{xorPendingMaxAge + 1, xorPendingMaxAge, 0}
	for i := range keys {
		v := tlsuprobeXorPendingVal{Tgid: keys[i].Tgid, Active: 1, CreatedAt: now - ages[i]}
		if err := objs.XorPending.Update(&keys[i], &v, 0); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := sweepXorPending(objs.XorPending, now); err != nil || n != 1 {
		t.Fatalf("swept %d, %v; want 1", n, err)
	}
	var v tlsuprobeXorPendingVal
	for i := range keys {
		err := objs.XorPending.Lookup(&keys[i], &v)
		if kept := err == nil; kept != (i > 0) {
			t.Errorf("entry %d (age %d): kept %v, want %v", i, ages[i], kept, i > 0)
		}
	}
}
