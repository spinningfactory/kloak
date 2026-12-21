//go:build linux

package ebpf

import (
	"bytes"
	"encoding/hex"
	"io"
	"os"
	"syscall"
	"testing"
)

// The writes a send drops before ledger_publish poison their connection
// when they cut a placeholder (ledger_poison_drop, kloak#383): the rest of
// it, in a later write, is not published either (ledger_pending_cont), so
// the peer gets that placeholder whole as written, never part real, part
// placeholder. The write after it is published again, and clears the
// poison.

// TestPoisonSocketNoH: a socket write (Go) whose H the kprobe cannot find
// is dropped, and the placeholder it cut poisons the connection
// (ledger_poison_no_h). A write with no H that cuts nothing poisons
// nothing.
func TestPoisonSocketNoH(t *testing.T) {
	f := newInboxFixture(t, shadowSnapshot(t, realOfLen(3000), realOfLen(64)))
	a, b := []byte(f.secrets[0].Shadow), []byte(f.secrets[1].Shadow)
	c := f.dial(t, true)
	var st syscall.Stat_t
	if err := syscall.Stat("/proc/self/exe", &st); err != nil {
		t.Fatal(err)
	}
	key := tlsuprobeTlsBinaryKey{CgroupId: f.cgroupID, ExeInode: st.Ino}
	var good tlsuprobeGoTlsOffsets
	if err := f.objs.GoTlsOffsetConfig.Lookup(&key, &good); err != nil {
		t.Fatal(err)
	}
	noH := func(write func()) {
		t.Helper()
		bad := good
		bad.ConnToCipher = 1 << 30 // read faults: no H
		if err := f.objs.GoTlsOffsetConfig.Update(&key, &bad, 0); err != nil {
			t.Fatal(err)
		}
		write()
		if err := f.objs.GoTlsOffsetConfig.Update(&key, &good, 0); err != nil {
			t.Fatal(err)
		}
	}

	names := []string{"ledger_publish", "kprobe_bridge_h_fail", "ledger_poison_no_h", "ledger_pending_cont",
		"ledger_poison_fail"}
	before := f.counters(t, names...)
	noH(func() { c.write(t, append([]byte("k: "), b...)) })
	f.checkDeltas(t, before, map[string]uint64{"ledger_publish": 0, "kprobe_bridge_h_fail": 1,
		"ledger_poison_no_h": 0})

	before = f.counters(t, names...)
	cut := 1000
	noH(func() { c.write(t, append(bytes.Repeat([]byte{'-'}, 200), a[:cut]...)) })
	c.write(t, append(append([]byte{}, a[cut:]...), "\r\n"...))
	c.write(t, append([]byte("k: "), b...))
	f.checkDeltas(t, before, map[string]uint64{"ledger_publish": 1, "kprobe_bridge_h_fail": 1,
		"ledger_poison_no_h": 1, "ledger_pending_cont": 1, "ledger_poison_fail": 0})
	in, ok := f.inbox(t, c)
	if !ok || in.NextSeq != 2 {
		t.Fatalf("inbox: %v, next_seq %d: want the third write only, as seq 1", ok, in.NextSeq)
	}
	if got, want := slotRefs(&in, 1), []ref{f.wantRef(t, b, 3)}; !slicesEqual(got, want) {
		t.Errorf("refs %+v, want %+v", got, want)
	}
	if in.Poison.Gen != 0 {
		t.Errorf("poison %+v left after a write that does not continue it", in.Poison)
	}
}

// TestPoisonSocketReplaced: a socket write that cuts a placeholder and that
// no send takes (here the kprobe is detached) is replaced by the
// connection's next write: the rest of the placeholder there is dropped at
// the uprobe (ledger_poison_replaced), and the next write with nothing left
// is not staged.
func TestPoisonSocketReplaced(t *testing.T) {
	f := newInboxFixture(t, shadowSnapshot(t, realOfLen(3000), realOfLen(64)))
	a, b := []byte(f.secrets[0].Shadow), []byte(f.secrets[1].Shadow)
	c := f.dial(t, true)
	clearPending(t, f.objs)
	names := []string{"ledger_publish", "xor_pending_replaced", "ledger_poison_replaced", "xor_cont_match"}
	before := f.counters(t, names...)
	cut := 1000
	resume := f.pauseKprobe(t)
	if _, err := c.Write(append(bytes.Repeat([]byte{'-'}, 200), a[:cut]...)); err != nil {
		t.Fatal(err)
	}
	resume()
	if _, err := c.Write(append(append([]byte{}, a[cut:]...), "\r\n"...)); err != nil {
		t.Fatal(err)
	}
	if n := len(pendingOf(f.objs, os.Getpid())); n != 0 {
		t.Errorf("%d writes left staged, want none (the replaced one is not left for the next send)", n)
	}
	c.write(t, append([]byte("k: "), b...))
	f.checkDeltas(t, before, map[string]uint64{"ledger_publish": 1, "xor_pending_replaced": 1,
		"ledger_poison_replaced": 1, "xor_cont_match": 1})
	in, ok := f.inbox(t, c)
	if !ok || in.NextSeq != 2 {
		t.Fatalf("inbox: %v, next_seq %d: want the third write only, as seq 1", ok, in.NextSeq)
	}
	if got, want := slotRefs(&in, 1), []ref{f.wantRef(t, b, 3)}; !slicesEqual(got, want) {
		t.Errorf("refs %+v, want %+v", got, want)
	}
}

// TestPoisonMemoryBIO: a memory-BIO write (Python SSLObject) that cuts a
// placeholder, dropped by the send for each reason the kprobe drops one
// for (its entry altered while it waits in its queue), poisons the
// connection: the next write, with the placeholder's rest, sent with it,
// is not published; the one after it is.
func TestPoisonMemoryBIO(t *testing.T) {
	for _, tc := range []struct {
		name, drop, poison string
		drops              uint64 // the drop counter's delta
		alter              func(v *tlsuprobeXorPendingVal)
	}{
		{"expired", "xor_pending_expired", "ledger_poison_expired", 1,
			func(v *tlsuprobeXorPendingVal) { v.CreatedAt -= 3_000_000_000 }}, // XOR_PENDING_TTL_NS 2 s
		{"no-h", "kprobe_bridge_h_fail", "ledger_poison_no_h", 2,
			// No H carried by the libcrypto hook, and none to walk from
			// its SSL (the send's H is its first write's: counted for the
			// send's walk, membio_send_h, and for the write).
			func(v *tlsuprobeXorPendingVal) { v.H_valid = 0; v.SslPtr = 0x1000 }},
		{"unplaced", "membio_anchor_sent", "ledger_poison_unplaced", 1,
			// Placed at its ClientHello: before the send.
			func(v *tlsuprobeXorPendingVal) { v.BioWritten = 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newInboxFixture(t, shadowSnapshot(t, realOfLen(40), realOfLen(300)))
			s0, s1 := []byte(f.secrets[0].Shadow), []byte(f.secrets[1].Shadow)
			const cut = 100
			dash := func(n int) []byte { return bytes.Repeat([]byte{'-'}, n) }
			first := append(dash(500), s1[:cut]...)
			rest := append(append([]byte{}, s1[cut:]...), dash(100)...)
			after := append(dash(7), s0...)
			py := startMembioPy(t, f, membioStepPy, 1, hex.EncodeToString(first), "pause",
				hex.EncodeToString(rest), hex.EncodeToString(after), "send")
			names := []string{"ledger_publish", tc.drop, tc.poison, "ledger_pending_cont", "ledger_poison_fail",
				"xor_cont_match", "membio_cont_evicted"}
			before := f.counters(t, names...)
			if _, err := io.WriteString(py.stdin, "go\n"); err != nil {
				t.Fatal(err)
			}
			if l := py.readLine(); l != "paused" {
				t.Fatalf("python: %q", l)
			}
			var (
				k     tlsuprobeXorPendingKey
				v     tlsuprobeXorPendingVal
				found []tlsuprobeXorPendingKey
			)
			for it := f.objs.XorPending.Iterate(); it.Next(&k, &v); {
				if k.Conn != 0 {
					found = append(found, k)
				}
			}
			if len(found) != 1 {
				t.Fatalf("%d memory-BIO writes staged, want the first", len(found))
			}
			if err := f.objs.XorPending.Lookup(&found[0], &v); err != nil {
				t.Fatal(err)
			}
			tc.alter(&v)
			if err := f.objs.XorPending.Update(&found[0], &v, 0); err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(py.stdin, "\n"); err != nil {
				t.Fatal(err)
			}
			if l := py.readLine(); l != "done" {
				t.Fatalf("python: %q", l)
			}
			f.checkDeltas(t, before, map[string]uint64{"ledger_publish": 1, tc.drop: tc.drops, tc.poison: 1,
				"ledger_pending_cont": 1, "ledger_poison_fail": 0, "xor_cont_match": 1, "membio_cont_evicted": 0})
			in, ok := readPending(t, f.objs, py.keys[0])
			if !ok || in.NextSeq != 2 {
				t.Fatalf("entry %v, %d writes published, want the last one only", ok, in.NextSeq-1)
			}
			if refs := slotRefs(&in, 1); len(refs) != 1 || refs[0] != f.wantRef(t, s0, 7) {
				t.Errorf("published refs %v, want %v", refs, f.wantRef(t, s0, 7))
			}
			if in.Poison.Gen != 0 {
				t.Errorf("poison %+v left after a write that does not continue it", in.Poison)
			}
		})
	}
}
