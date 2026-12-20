//go:build linux

package ebpf

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"math/rand/v2"
	"testing"
	"time"

	ciliumebpf "github.com/cilium/ebpf"

	"github.com/spinningfactory/kloak/pkg/secrets"
)

// Tests of the pending writes (kloak#383, notes/ledger-design.md §1.2): a
// connection's writes published by the tcp_sendmsg kprobe, any number of
// them, before tc sees their segments. A socket holds back as many writes as
// its congestion window and send buffer keep from leaving (Go's HTTP/1.1
// client writes a long header 4 KiB at a time): every one must still be
// patched, and a write the node's pool cannot take must leave whole as
// written, its placeholder's rest included.

// queuedWrites is a connection's n writes of writeLen bytes, each one
// record, carrying one placeholder from byte 100 of the first write to 100
// bytes before the end of the last (a continuation reference in each).
type queuedWrites struct {
	c     *tcConn
	e     *stageEntry
	recs  []tcRecord
	want  [][]byte
	slots []tlsuprobeLedgerSlot
}

func newQueuedWrites(t *testing.T, f *ledgerFixture, rng *rand.Rand, vers uint16, id, n, writeLen int) *queuedWrites {
	t.Helper()
	q := &queuedWrites{c: newTCConn(t, f.objs, f.cgroupID, vers, 16, id)}
	total := n*writeLen - 200
	q.e = newStageEntry(rng, byte(id), 1, total)
	q.e.put(t, f.objs)
	t.Cleanup(func() {
		for idx := 0; idx*secretChunkLenForTest < total; idx++ {
			k := tlsuprobeSecretChunkKey{Key: q.e.key, Gen: q.e.gen, Idx: uint32(idx)}
			_ = f.objs.SecretChunks.Delete(&k)
		}
	})
	deltaOff := 0
	for k := 0; k < n; k++ {
		pt := randBytes(rng, writeLen)
		r := q.c.seal(pt)
		off, end := 0, writeLen
		if k == 0 {
			off = 100
		}
		if k == n-1 {
			end = writeLen - 100
		}
		want := bytes.Clone(pt)
		for i := off; i < end; i++ {
			want[i] ^= q.e.delta[deltaOff+i-off]
		}
		sl := tlsuprobeLedgerSlot{CreatedAt: monotonicNow(t), H: q.c.h, WriteSeq: r.seq, WriteLen: uint32(writeLen),
			Version: vers, NonceLen: uint8(q.c.explicitNonceLen()), N_refs: 1}
		sl.Refs[0] = tlsuprobeXorRef{Key: q.e.key, Gen: q.e.gen, WriteOff: uint32(off), DeltaOff: uint32(deltaOff),
			Len: uint32(end - off), First: uint32(end - off)}
		deltaOff += end - off
		q.recs = append(q.recs, r)
		q.want = append(q.want, want)
		q.slots = append(q.slots, sl)
	}
	return q
}

// publish publishes writes [from, to).
func (q *queuedWrites) publish(t *testing.T, from, to int) {
	t.Helper()
	for k := from; k < to; k++ {
		publishPending(t, q.c.objs, q.c.ledgerKey(), 0, q.slots[k])
	}
}

// frames cuts records [from, to) into frames of at most seg bytes.
func (q *queuedWrites) frames(from, to, seg int) [][]byte {
	stream := concatRecords(q.recs[from:to]...)
	return q.c.segments(stream, q.recs[from].seq, mssCuts(len(stream), seg)...)
}

// TestTCLedgerQueuedWrites: 8, 64 and 256 writes published before tc sees
// the first segment (a new connection's window, a busy one), one
// placeholder across all of them, sent in GSO-like frames of several
// records each, so that a frame runs past the writes the ledger had
// adopted at its start. Every record is patched; the pool keeps nothing.
// Interleaved: half published, a quarter sent, the rest published.
func TestTCLedgerQueuedWrites(t *testing.T) {
	f := newLedgerFixture(t)
	rng := rand.New(rand.NewPCG(383, 41))
	id := 600
	for _, n := range []int{8, 64, 256} {
		for _, vers := range []uint16{tls.VersionTLS13, tls.VersionTLS12} {
			for _, interleaved := range []bool{false, true} {
				id++
				name := fmt.Sprintf("%d writes, TLS %x, interleaved %v", n, vers, interleaved)
				t.Run(name, func(t *testing.T) {
					q := newQueuedWrites(t, f, rng, vers, id, n, 512)
					adopted, lost := ledgerCounter(t, f.objs, "ledger_adopted"), ledgerCounter(t, f.objs, "ledger_slot_lost")
					var out []byte
					if interleaved {
						q.publish(t, 0, n/2)
						out = q.c.send(t, q.frames(0, n/4, 2900)...)
						q.publish(t, n/2, n)
						out = append(out, q.c.send(t, q.frames(n/4, n, 2900)...)...)
					} else {
						q.publish(t, 0, n)
						out = q.c.send(t, q.frames(0, n, 2900)...)
					}
					if v := q.c.judge(t, out, q.recs, q.want); !v.patched() {
						t.Fatalf("not every record patched: %s", v)
					}
					if d := ledgerCounter(t, f.objs, "ledger_adopted") - adopted; d != uint64(n) {
						t.Errorf("ledger_adopted +%d, want +%d", d, n)
					}
					if d := ledgerCounter(t, f.objs, "ledger_slot_lost") - lost; d != 0 {
						t.Errorf("ledger_slot_lost +%d", d)
					}
					in, _ := readPending(t, f.objs, q.c.ledgerKey())
					for s := range in.Slot {
						if in.Slot[s].Seq != 0 {
							t.Errorf("seq %d still in ledger_pending after tc adopted it", s)
						}
					}
				})
			}
		}
	}
}

// TestTCLedgerSlotPublishedAfterNow: a write published by another CPU after
// tc read the time for the packet it adopts it in (the middle of a GSO
// packet: its writes ran out) has a created_at later than tc's now. It is
// new, not 584 years old: adopted and patched, not ledger_slot_expired.
func TestTCLedgerSlotPublishedAfterNow(t *testing.T) {
	f := newLedgerFixture(t)
	rng := rand.New(rand.NewPCG(383, 44))
	q := newQueuedWrites(t, f, rng, tls.VersionTLS13, 650, 3, 512)
	for k := range q.slots {
		q.slots[k].CreatedAt = monotonicNow(t) + uint64(2*time.Second)
	}
	expired := ledgerCounter(t, f.objs, "ledger_slot_expired")
	q.publish(t, 0, 3)
	out := q.c.send(t, q.frames(0, 3, 2900)...)
	if v := q.c.judge(t, out, q.recs, q.want); !v.patched() {
		t.Fatalf("not every record patched: %s", v)
	}
	if d := ledgerCounter(t, f.objs, "ledger_slot_expired") - expired; d != 0 {
		t.Errorf("ledger_slot_expired +%d", d)
	}
}

// TestTCLedgerRenewed: writes a socket held back past LEDGER_SLOT_TTL_NS (a
// slow or lossy path) are adopted and patched while every generation they
// reference is still current in secret_map (ledger_renewed), and expire,
// as written, once it is not (the secret changed: its old generation is
// only kept for the store's grace period).
func TestTCLedgerRenewed(t *testing.T) {
	f := newLedgerFixture(t)
	rng := rand.New(rand.NewPCG(383, 45))
	for _, current := range []bool{true, false} {
		t.Run(fmt.Sprintf("generation current %v", current), func(t *testing.T) {
			q := newQueuedWrites(t, f, rng, tls.VersionTLS12, 660+len(fmt.Sprint(current)), 3, 512)
			gen := q.e.gen
			if !current {
				gen++ // secret_map points at a newer generation
			}
			if err := f.objs.SecretMap.Update(&q.e.key, &secretValue{Len: uint32(len(q.e.delta)), Gen: gen},
				ciliumebpf.UpdateAny); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = f.objs.SecretMap.Delete(&q.e.key) })
			for k := range q.slots {
				q.slots[k].CreatedAt = monotonicNow(t) - uint64(11*time.Second)
			}
			names := []string{"ledger_renewed", "ledger_slot_expired"}
			before := map[string]uint64{}
			for _, n := range names {
				before[n] = ledgerCounter(t, f.objs, n)
			}
			q.publish(t, 0, 3)
			out := q.c.send(t, q.frames(0, 3, 2900)...)
			v := q.c.judge(t, out, q.recs, q.want)
			renewed := ledgerCounter(t, f.objs, "ledger_renewed") - before["ledger_renewed"]
			expired := ledgerCounter(t, f.objs, "ledger_slot_expired") - before["ledger_slot_expired"]
			if current {
				if !v.patched() || renewed != 3 || expired != 0 {
					t.Fatalf("%s; renewed +%d, expired +%d: want every write renewed and patched", v, renewed, expired)
				}
			} else if !v.is(recOriginal, recOriginal, recOriginal) || renewed != 0 || expired != 3 {
				t.Fatalf("%s; renewed +%d, expired +%d: want every write expired, as written", v, renewed, expired)
			}
		})
	}
}

// TestTCLedgerPendingMissing: a slot the inbox counts but tc cannot find
// (not visible on this CPU yet, or deleted by the sweep: its connection sent
// nothing for 20 s) is waited for LEDGER_MISS_NS, the segments that may
// carry it held back (ledger_pending_wait_drop), then given up
// (ledger_slot_lost): its write goes out as written, and the writes after
// it are adopted and patched.
func TestTCLedgerPendingMissing(t *testing.T) {
	f := newLedgerFixture(t)
	rng := rand.New(rand.NewPCG(383, 42))
	c := newTCConn(t, f.objs, f.cgroupID, tls.VersionTLS13, 16, 700)
	var recs []tcRecord
	var want [][]byte
	for k := 0; k < 3; k++ {
		x := newTCPatch(rng, 50, 200)
		w := tcWrite(rng, 600, x)
		recs = append(recs, c.seal(w))
		c.stage(t, recs[k].seq, false, len(w), x)
		want = append(want, tcPatched(w, x))
	}
	in, _ := readPending(t, f.objs, c.ledgerKey())
	pk := tlsuprobeLedgerPendingKey{Conn: c.ledgerKey(), Epoch: in.Epoch, Seq: 2}
	if err := f.objs.LedgerPending.Delete(&pk); err != nil {
		t.Fatal(err)
	}
	want[1] = recs[1].plaintext // goes out as written
	lost := ledgerCounter(t, f.objs, "ledger_slot_lost")
	held := ledgerCounter(t, f.objs, "ledger_pending_wait_drop")
	out := c.send(t, c.segments(recs[0].wire, recs[0].seq)...)
	for _, fr := range c.segments(recs[1].wire, recs[1].seq) {
		ret, err := c.objs.TcEgressPatch.Run(&ciliumebpf.RunOptions{Data: fr, DataOut: make([]byte, len(fr))})
		if err != nil {
			t.Fatal(err)
		}
		if ret != tcShot {
			t.Fatalf("write 2's segment: verdict %d, want it held back while its slot is awaited", int32(ret))
		}
	}
	if d := ledgerCounter(t, f.objs, "ledger_pending_wait_drop") - held; d != 1 {
		t.Errorf("ledger_pending_wait_drop +%d, want +1", d)
	}
	time.Sleep(15 * time.Millisecond)                                         // LEDGER_MISS_NS
	out = append(out, c.send(t, c.segments(recs[1].wire, recs[1].seq)...)...) // TCP sends it again
	out = append(out, c.send(t, c.segments(recs[2].wire, recs[2].seq)...)...)
	if v := c.judge(t, out, recs, want); !v.is(recPatched, recOriginal, recPatched) {
		t.Fatalf("want write 1 patched, 2 as written, 3 patched: %s", v)
	}
	if d := ledgerCounter(t, f.objs, "ledger_slot_lost") - lost; d != 1 {
		t.Errorf("ledger_slot_lost +%d, want +1", d)
	}
}

// TestTCLedgerPendingNewEpoch: the inbox starts over (evicted from the LRU,
// or another socket behind the same key) while a write of the old epoch is
// in the pool: tc adopts the new epoch's writes from seq 1 and never the
// old one's, which the lifecycle sweep deletes once past its TTL.
func TestTCLedgerPendingNewEpoch(t *testing.T) {
	f := newLedgerFixture(t)
	rng := rand.New(rand.NewPCG(383, 43))
	c := newTCConn(t, f.objs, f.cgroupID, tls.VersionTLS12, 32, 701)
	key := c.ledgerKey()
	var recs []tcRecord
	var want [][]byte
	var patches []tcPatch
	for k := 0; k < 3; k++ {
		x := newTCPatch(rng, 10, 100)
		w := tcWrite(rng, 400, x)
		recs = append(recs, c.seal(w))
		want = append(want, tcPatched(w, x))
		patches = append(patches, x)
	}
	c.stage(t, recs[0].seq, false, 400, patches[0])
	out := c.send(t, c.segments(recs[0].wire, recs[0].seq)...)
	c.stage(t, recs[1].seq, false, 400, patches[1])
	old, _ := readPending(t, f.objs, key)
	newIn := tlsuprobeLedgerInbox{Epoch: 0x385, NextSeq: 1}
	storeInbox(t, f.objs, key, &newIn)
	c.stage(t, recs[2].seq, false, 400, patches[2])
	want[1] = recs[1].plaintext
	out = append(out, c.send(t, c.segments(recs[1].wire, recs[1].seq)...)...)
	out = append(out, c.send(t, c.segments(recs[2].wire, recs[2].seq)...)...)
	if v := c.judge(t, out, recs, want); !v.is(recPatched, recOriginal, recPatched) {
		t.Fatalf("want write 1 patched, 2 (the old epoch's) as written, 3 patched: %s", v)
	}

	// The old epoch's write: in the pool until the sweep finds it past its
	// TTL; the sweep leaves younger slots alone.
	oldKey := tlsuprobeLedgerPendingKey{Conn: key, Epoch: old.Epoch, Seq: 2}
	var sl tlsuprobeLedgerSlot
	if err := f.objs.LedgerPending.Lookup(&oldKey, &sl); err != nil {
		t.Fatalf("the old epoch's write: %v", err)
	}
	if _, err := sweepLedgerPending(f.objs.LedgerPending, f.objs.LedgerInbox, monotonicNow(t)); err != nil {
		t.Fatal(err)
	}
	if err := f.objs.LedgerPending.Lookup(&oldKey, &sl); err != nil {
		t.Fatalf("swept before its time: %v", err)
	}
	n, err := sweepLedgerPending(f.objs.LedgerPending, f.objs.LedgerInbox, sl.CreatedAt+ledgerPendingOrphanAge+1)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.objs.LedgerPending.Lookup(&oldKey, &sl); !errors.Is(err, ciliumebpf.ErrKeyNotExist) || n < 1 {
		t.Fatalf("swept %d, the old epoch's write: %v", n, err)
	}

	// A write of the inbox's epoch waits as long as its socket holds it
	// back: past the orphan age it stays, past the cap it goes.
	live := tlsuprobeLedgerSlot{CreatedAt: monotonicNow(t), Seq: 9}
	liveKey := tlsuprobeLedgerPendingKey{Conn: key, Epoch: newIn.Epoch, Seq: 9}
	if err := f.objs.LedgerPending.Update(&liveKey, &live, ciliumebpf.UpdateNoExist); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.objs.LedgerPending.Delete(&liveKey) })
	if _, err := sweepLedgerPending(f.objs.LedgerPending, f.objs.LedgerInbox, live.CreatedAt+ledgerPendingOrphanAge+1); err != nil {
		t.Fatal(err)
	}
	if err := f.objs.LedgerPending.Lookup(&liveKey, &sl); err != nil {
		t.Fatalf("its connection's write swept: %v", err)
	}
	if _, err := sweepLedgerPending(f.objs.LedgerPending, f.objs.LedgerInbox, live.CreatedAt+ledgerPendingMaxAge+1); err != nil {
		t.Fatal(err)
	}
	if err := f.objs.LedgerPending.Lookup(&liveKey, &sl); !errors.Is(err, ciliumebpf.ErrKeyNotExist) {
		t.Fatalf("a write past ledgerPendingMaxAge kept: %v", err)
	}
}

// TestPipelineQueuedWrites: Go's crypto/tls behind a 4 KiB bufio.Writer,
// as net/http's HTTP/1.1 client writes a long header: 8, 64 and 256
// writes on one connection, all published before tc runs (it runs on the
// captured stream afterwards), every one carrying a part of one placeholder.
func TestPipelineQueuedWrites(t *testing.T) {
	for _, n := range []int{8, 64, 256} {
		t.Run(fmt.Sprintf("%d writes", n), func(t *testing.T) {
			f := newPipelineFixture(t, realOfLen(n*4096-200))
			// The fixture's store takes up to the default 64 KiB: a longer
			// secret, up to the 1 MiB limit.
			if len(f.secrets[0].Real) > secrets.DefaultMaxLen {
				store := newSecretStore(f.objs.SecretMap, f.objs.SecretChunks, secrets.MaxLenLimit, testLog())
				if _, err := store.apply(f.secrets, time.Now()); err != nil {
					t.Fatal(err)
				}
			}
			payload := bytes.Join([][]byte{bytes.Repeat([]byte{'.'}, 100), []byte(f.secrets[0].Shadow),
				bytes.Repeat([]byte{'.'}, 100)}, nil)
			capture := startLoCapture(t)
			c := f.dial(t, true)
			// WriteString, as net/http writes a header: through the buffer, 4
			// KiB at a time (a tls.Conn is no io.StringWriter to bypass it).
			w := bufio.NewWriterSize(c.Conn, 4096)
			if _, err := w.WriteString(string(payload)); err != nil {
				t.Fatal(err)
			}
			if err := w.Flush(); err != nil {
				t.Fatal(err)
			}
			f.checkPipeline(t, c, capture, n, f.realStream(payload))
		})
	}
}

// TestKprobePendingFull: a write that finds the node's pool full is not
// published (ledger_pending_full), and neither is the rest of the
// placeholder it cut, in the connection's next write (ledger_pending_cont),
// even once the pool has room: the peer gets that placeholder whole as
// written. The write after that is published again.
func TestKprobePendingFull(t *testing.T) {
	f := newInboxFixture(t, shadowSnapshot(t, realOfLen(3000), realOfLen(64)))
	a, b := []byte(f.secrets[0].Shadow), []byte(f.secrets[1].Shadow)
	c := f.dial(t, true)

	// Fill the pool with slots of a connection that does not exist.
	var filler []tlsuprobeLedgerPendingKey
	for i := uint64(1); ; i++ {
		pk := tlsuprobeLedgerPendingKey{Conn: tlsuprobeLedgerKey{SrcPort: 1, CgroupId: 0x383}, Epoch: 1, Seq: i}
		if err := f.objs.LedgerPending.Update(&pk, &tlsuprobeLedgerSlot{Seq: i}, ciliumebpf.UpdateNoExist); err != nil {
			if i <= DefaultLedgerPendingWrites {
				t.Fatalf("ledger_pending full after %d slots: %v", i-1, err)
			}
			break
		}
		filler = append(filler, pk)
	}
	empty := func() {
		for i := range filler {
			_ = f.objs.LedgerPending.Delete(&filler[i])
		}
	}
	t.Cleanup(empty)

	names := []string{"ledger_publish", "ledger_pending_full", "ledger_pending_cont", "xor_cont_match"}
	before := f.counters(t, names...)
	cut := 1000
	c.write(t, append(bytes.Repeat([]byte{'-'}, 200), a[:cut]...))
	empty()
	c.write(t, append(append([]byte{}, a[cut:]...), "\r\n"...))
	c.write(t, append([]byte("k: "), b...))
	f.checkDeltas(t, before, map[string]uint64{"ledger_publish": 1, "ledger_pending_full": 1,
		"ledger_pending_cont": 1, "xor_cont_match": 1})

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

// TestKprobePendingFullFramed: as TestKprobePendingFull, for a placeholder a
// chunked body cuts: the write the pool refused ends with its first piece,
// and the next one continues it behind the chunk-size line (its reference at
// write_off > 0). That rest is not published either.
func TestKprobePendingFullFramed(t *testing.T) {
	f := newInboxFixture(t, shadowSnapshot(t, realOfLen(3000), realOfLen(64)))
	a, b := []byte(f.secrets[0].Shadow), []byte(f.secrets[1].Shadow)
	c := f.dial(t, true)

	var filler []tlsuprobeLedgerPendingKey
	for i := uint64(1); ; i++ {
		pk := tlsuprobeLedgerPendingKey{Conn: tlsuprobeLedgerKey{SrcPort: 1, CgroupId: 0x383}, Epoch: 1, Seq: i}
		if err := f.objs.LedgerPending.Update(&pk, &tlsuprobeLedgerSlot{Seq: i}, ciliumebpf.UpdateNoExist); err != nil {
			break
		}
		filler = append(filler, pk)
	}
	empty := func() {
		for i := range filler {
			_ = f.objs.LedgerPending.Delete(&filler[i])
		}
	}
	t.Cleanup(empty)

	names := []string{"ledger_publish", "ledger_pending_full", "ledger_pending_cont", "xor_framed_chunked"}
	before := f.counters(t, names...)
	cut := 1000
	rest := a[cut:]
	c.write(t, append([]byte(fmt.Sprintf("%x\r\n", cut)), a[:cut]...))
	empty()
	c.write(t, append([]byte(fmt.Sprintf("\r\n%x\r\n", len(rest))), append(append([]byte{}, rest...), "\r\n"...)...))
	c.write(t, append([]byte("k: "), b...))
	f.checkDeltas(t, before, map[string]uint64{"ledger_publish": 1, "ledger_pending_full": 1,
		"ledger_pending_cont": 1, "xor_framed_chunked": 1})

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

// TestXorPendingFull: a write that finds xor_pending full (sized by
// --ledger-pending-writes) is not staged (xor_pending_full) and goes out as
// written; once there is room, the next write is staged and published.
func TestXorPendingFull(t *testing.T) {
	f := newInboxFixture(t, shadowSnapshot(t, realOfLen(64)))
	s := []byte(f.secrets[0].Shadow)
	c := f.dial(t, true)

	// Fill it with the writes of a process that does not exist.
	var filler []tlsuprobeXorPendingKey
	for i := uint64(1); ; i++ {
		k := tlsuprobeXorPendingKey{Tgid: 0x383, Sk: i}
		if err := f.objs.XorPending.Update(&k, &tlsuprobeXorPendingVal{}, ciliumebpf.UpdateNoExist); err != nil {
			if i <= uint64(f.objs.XorPending.MaxEntries()) {
				t.Fatalf("xor_pending full after %d entries: %v", i-1, err)
			}
			break
		}
		filler = append(filler, k)
	}
	empty := func() {
		for i := range filler {
			_ = f.objs.XorPending.Delete(&filler[i])
		}
	}
	t.Cleanup(empty)

	names := []string{"ledger_publish", "xor_pending_full", "xor_pending_fail"}
	before := f.counters(t, names...)
	c.write(t, append([]byte("k: "), s...))
	f.checkDeltas(t, before, map[string]uint64{"xor_pending_full": 1, "xor_pending_fail": 0, "ledger_publish": 0})
	empty()
	before = f.counters(t, names...)
	c.write(t, append([]byte("k: "), s...))
	f.checkDeltas(t, before, map[string]uint64{"ledger_publish": 1})
}
