//go:build linux

package ebpf

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"testing"
	"time"

	ciliumebpf "github.com/cilium/ebpf"
)

// tc_ghash_stage, the tc ledger's GHASH stage (PLAN.md, Contracts, "GHASH
// stage"; spinningfactory/kloak#383): jobs of store-backed spans, run with
// BPF_PROG_TEST_RUN, against Go's GCM.

// The job statuses (tls_uprobe.c, GHASH_JOB_*).
const (
	ghashJobPending       = 0
	ghashJobOK            = 1
	ghashJobRefusedRange  = 2
	ghashJobRefusedGen    = 3
	ghashJobRefusedChunk  = 4
	ghashJobRefusedKey    = 5
	ghashJobMaxSpans      = 4
	secretChunkLenForTest = 256
	// A status no run writes, to find the CPU the program ran on in the
	// per-CPU job.
	ghashJobUnrun = 0xEEEE
	// tc_prog_array's slots: the GHASH stage (TC_PROG_GHASH_STAGE) and the
	// tc ledger's resume stage (TC_PROG_LEDGER_RESUME, empty in these tests).
	tcProgGhashStage   = 1
	tcProgLedgerResume = 2
	tcActShot          = 2
)

// The addresses of the frames the stage runs on (it reads nothing of them).
var (
	ghashSrc = netip.MustParseAddr("10.42.0.7")
	ghashDst = netip.MustParseAddr("10.43.0.30")
)

func randBytes(rng *rand.Rand, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(rng.Uint32())
	}
	return b
}

// stageEntry is a secret store entry: its key, generation and delta.
type stageEntry struct {
	key   tlsuprobeSecretKey
	gen   uint32
	delta []byte
}

// put writes the entry's chunks to secret_chunks, as sync does: the delta
// chunk by chunk, 0 past its end.
func (e *stageEntry) put(t testing.TB, objs *tlsuprobeObjects) {
	t.Helper()
	for idx := 0; idx*secretChunkLenForTest < len(e.delta); idx++ {
		var v tlsuprobeSecretChunk
		copy(v.Delta[:], e.delta[idx*secretChunkLenForTest:])
		k := tlsuprobeSecretChunkKey{Key: e.key, Gen: e.gen, Idx: uint32(idx)}
		if err := objs.SecretChunks.Update(&k, &v, ciliumebpf.UpdateAny); err != nil {
			t.Fatal(err)
		}
	}
}

func (e *stageEntry) deleteChunk(t testing.TB, objs *tlsuprobeObjects, idx int) {
	t.Helper()
	k := tlsuprobeSecretChunkKey{Key: e.key, Gen: e.gen, Idx: uint32(idx)}
	if err := objs.SecretChunks.Delete(&k); err != nil {
		t.Fatal(err)
	}
}

func newStageEntry(rng *rand.Rand, id byte, gen uint32, n int) *stageEntry {
	e := &stageEntry{gen: gen, delta: randBytes(rng, n)}
	for i, c := range []byte("kl::st") {
		e.key.Prefix[i] = int8(c)
	}
	e.key.Prefix[6], e.key.Prefix[7] = int8(id), int8(gen)
	return e
}

// stageSpan is a job span: bytes [deltaOff, deltaOff + n) of entry e at
// ciphertext offset ctOff.
type stageSpan struct {
	e               *stageEntry
	deltaOff, n, ct int
}

// stageFixture is one loaded copy of the objects.
type stageFixture struct {
	objs *tlsuprobeObjects
	rng  *rand.Rand
	cpus int
}

func loadStageFixture(t testing.TB) *stageFixture {
	t.Helper()
	var objs *tlsuprobeObjects
	if tt, ok := t.(*testing.T); ok {
		objs = loadTestObjects(tt)
	} else {
		objs = &tlsuprobeObjects{}
		if err := loadTlsuprobeObjects(objs, testLoadOptions(t, nil)); err != nil {
			t.Skipf("eBPF objects not available: %v", err)
		}
		t.Cleanup(func() { _ = objs.Close() })
	}
	cpus, err := ciliumebpf.PossibleCPU()
	if err != nil {
		t.Fatal(err)
	}
	return &stageFixture{objs: objs, rng: rand.New(rand.NewPCG(383, 9)), cpus: cpus}
}

// gcmKey returns an AEAD and its H.
func (f *stageFixture) gcmKey(t testing.TB) (cipher.AEAD, [16]byte) {
	t.Helper()
	block, err := aes.NewCipher(randBytes(f.rng, 16+16*f.rng.IntN(2)))
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	var h [16]byte
	block.Encrypt(h[:], make([]byte, 16))
	return aead, h
}

// run stores the job on every CPU, runs tc_ghash_stage, and returns the job
// as the CPU it ran on left it. next_prog is the ledger's resume slot, empty
// here: the stage's tail call fails, and it drops the packet.
func (f *stageFixture) run(t testing.TB, job tlsuprobeGhashJob) (tlsuprobeGhashJob, time.Duration) {
	t.Helper()
	job.Status = ghashJobUnrun
	job.NextProg = tcProgLedgerResume
	in := make([]tlsuprobeGhashJob, f.cpus)
	for i := range in {
		in[i] = job
	}
	if err := f.objs.GhashJob.Update(uint32(0), in, ciliumebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
	frame := tcpFrame(ghashSrc, ghashDst, 44000, 443, 1000, []byte("x"))
	ret, d, err := f.objs.TcGhashStage.Benchmark(frame, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if ret != tcActShot {
		t.Fatalf("tc_ghash_stage returned %d, want TC_ACT_SHOT (its result could not be handed back)", int32(ret))
	}
	var out []tlsuprobeGhashJob
	if err := f.objs.GhashJob.Lookup(uint32(0), &out); err != nil {
		t.Fatal(err)
	}
	for _, j := range out {
		if j.Status != ghashJobUnrun {
			return j, d
		}
	}
	t.Fatal("tc_ghash_stage left the job as it was")
	return tlsuprobeGhashJob{}, 0
}

// job builds the job of spans in a record of ctLen ciphertext bytes under H.
func stageJob(h [16]byte, ctLen int, spans []stageSpan) tlsuprobeGhashJob {
	job := tlsuprobeGhashJob{H: h, CtLen: uint32(ctLen), Nspans: uint32(len(spans))}
	for i, s := range spans {
		job.Spans[i].Key = s.e.key
		job.Spans[i].Gen = s.e.gen
		job.Spans[i].DeltaOff = uint32(s.deltaOff)
		job.Spans[i].Len = uint32(s.n)
		job.Spans[i].CtOff = uint32(s.ct)
	}
	return job
}

// wantTag returns the tag delta of XORing the spans' deltas into a record of
// ctLen ciphertext bytes, by Go's GCM: Seal(P) ^ Seal(P ^ deltas).
func (f *stageFixture) wantTag(aead cipher.AEAD, ctLen int, spans []stageSpan) [16]byte {
	pt, aad, nonce := randBytes(f.rng, ctLen), randBytes(f.rng, 13), randBytes(f.rng, 12)
	sealed := aead.Seal(nil, nonce, pt, aad)
	for _, s := range spans {
		for i := range s.n {
			pt[s.ct+i] ^= s.e.delta[s.deltaOff+i]
		}
	}
	resealed := aead.Seal(nil, nonce, pt, aad)
	var tag [16]byte
	for i := range tag {
		tag[i] = sealed[ctLen+i] ^ resealed[ctLen+i]
	}
	return tag
}

func (f *stageFixture) check(t *testing.T, ctLen int, spans []stageSpan) {
	t.Helper()
	aead, h := f.gcmKey(t)
	want := f.wantTag(aead, ctLen, spans)
	got, _ := f.run(t, stageJob(h, ctLen, spans))
	if got.Status != ghashJobOK {
		t.Fatalf("ct %d, spans %s: status %d (span %d)", ctLen, fmtSpans(spans), got.Status, got.RefusedSpan)
	}
	if got.TagDelta != want {
		t.Fatalf("ct %d, spans %s: tag delta %x, want %x", ctLen, fmtSpans(spans), got.TagDelta, want)
	}
}

func fmtSpans(spans []stageSpan) string {
	s := ""
	for _, sp := range spans {
		s += fmt.Sprintf("{%d bytes at ct %d, delta %d} ", sp.n, sp.ct, sp.deltaOff)
	}
	return s
}

const (
	stageCT13 = 16384 + 256           // largest TLS 1.3 ciphertext
	stageCT12 = 16384 + 2048 - 8 - 16 // largest TLS 1.2 one
)

// TestTCGhashStageSpans: one span, of 1 byte up to a whole record, at every
// alignment, from delta offsets around chunk boundaries (a placeholder that
// an earlier record or write began), in records up to the largest.
func TestTCGhashStageSpans(t *testing.T) {
	f := loadStageFixture(t)
	e := newStageEntry(f.rng, 1, 7, stageCT12+1024)
	e.put(t, f.objs)
	for _, n := range []int{1, 15, 16, 17, 24, 255, 256, 257, 1000, 4096, 16384, stageCT13} {
		for _, doff := range []int{0, 1, 255, 256, 300, 1000} {
			for a := range 16 {
				if a%5 != 0 && n > 1000 {
					continue // long spans: alignments 0, 5, 10, 15
				}
				for _, ctLen := range []int{a + n, a + n + 17, stageCT13, stageCT12} {
					if a+n <= ctLen {
						f.check(t, ctLen, []stageSpan{{e, doff, n, a}})
					}
				}
				if n <= stageCT12-a {
					f.check(t, stageCT12, []stageSpan{{e, doff, n, stageCT12 - n - a}})
				}
			}
		}
	}
}

// TestTCGhashStageMultipleSpans: up to four spans in one record, from
// several secrets and generations, some sharing blocks.
func TestTCGhashStageMultipleSpans(t *testing.T) {
	f := loadStageFixture(t)
	entries := []*stageEntry{
		newStageEntry(f.rng, 2, 1, 20000),
		newStageEntry(f.rng, 3, 9, 600),
		newStageEntry(f.rng, 3, 10, 600), // the same secret's next generation
		newStageEntry(f.rng, 4, 2, 5000),
	}
	for _, e := range entries {
		e.put(t, f.objs)
	}
	f.check(t, 3000, []stageSpan{{entries[0], 0, 8, 0}, {entries[1], 8, 8, 8}}) // two halves of block 0
	f.check(t, 3000, []stageSpan{{entries[1], 0, 5, 3}, {entries[2], 5, 4, 9}, {entries[3], 255, 30, 14}})
	f.check(t, stageCT13, []stageSpan{{entries[0], 300, 10000, 7}, {entries[1], 0, 600, 10010},
		{entries[2], 1, 599, 10610}, {entries[3], 4000, 1000, stageCT13 - 1000}})
	for range 100 {
		ctLen := 100 + f.rng.IntN(stageCT12-100)
		var spans []stageSpan
		at := f.rng.IntN(64)
		for len(spans) < ghashJobMaxSpans {
			e := entries[f.rng.IntN(len(entries))]
			doff := f.rng.IntN(len(e.delta))
			n := 1 + f.rng.IntN(min(len(e.delta)-doff, 2000))
			if at+n > ctLen {
				break
			}
			spans = append(spans, stageSpan{e, doff, n, at})
			at += n + f.rng.IntN(300) // 0: adjacent, often in one block
		}
		if len(spans) > 0 {
			f.check(t, ctLen, spans)
		}
	}
}

// TestTCGhashStageKeyCache checks the cached H state: built once per H (its
// table and powers are H's), so a connection whose H changes (a TLS 1.3
// KeyUpdate, or an SSL object reused by a new connection) gets the new H's.
func TestTCGhashStageKeyCache(t *testing.T) {
	f := loadStageFixture(t)
	e := newStageEntry(f.rng, 1, 1, 200)
	e.put(t, f.objs)
	elem := func(hi, lo uint64) [16]byte {
		var b [16]byte
		binary.BigEndian.PutUint64(b[:8], hi)
		binary.BigEndian.PutUint64(b[8:], lo)
		return b
	}
	for range 3 {
		aead, h := f.gcmKey(t) // a new H
		// The second job runs from the cache the first one built.
		for _, spans := range [][]stageSpan{{{e: e, n: 24, ct: 3}}, {{e: e, deltaOff: 50, n: 128, ct: 100}}} {
			want := f.wantTag(aead, 500, spans)
			got, _ := f.run(t, stageJob(h, 500, spans))
			if got.Status != ghashJobOK || got.TagDelta != want {
				t.Fatalf("spans %s: status %d, tag delta %x, want %x", fmtSpans(spans), got.Status, got.TagDelta, want)
			}
		}
		var ks tlsuprobeGhashKeyState
		hi, lo := binary.BigEndian.Uint64(h[:8]), binary.BigEndian.Uint64(h[8:])
		if err := f.objs.GhashKeyCache.Lookup(&tlsuprobeGf128{Hi: hi, Lo: lo}, &ks); err != nil {
			t.Fatal(err)
		}
		if ks.H.Hi != hi || ks.H.Lo != lo {
			t.Fatalf("cached H %016x%016x, want %x", ks.H.Hi, ks.H.Lo, h)
		}
		for i, p := range ks.Pow {
			if got, want := elem(p.Hi, p.Lo), GF128HPower(h, 1<<i); got != want {
				t.Errorf("pow[%d] = %x, want H^%d = %x", i, got, 1<<i, want)
			}
		}
		for n, m := range ks.Ht.M {
			var x [16]byte
			x[0] = byte(n << 4)
			if got, want := elem(m.Hi, m.Lo), GF128Mul(x, h); got != want {
				t.Errorf("table[%d] = %x, want %x", n, got, want)
			}
		}
	}
}

// TestTCGhashStageRefuses: jobs the stage must refuse, with the status and
// span saying why, and no tag delta.
func TestTCGhashStageRefuses(t *testing.T) {
	f := loadStageFixture(t)
	_, h := f.gcmKey(t)
	e := newStageEntry(f.rng, 5, 3, 3000)
	e.put(t, f.objs)
	other := newStageEntry(f.rng, 6, 4, 3000)
	other.put(t, f.objs)
	missing := newStageEntry(f.rng, 7, 5, 3000)
	missing.put(t, f.objs)
	missing.deleteChunk(t, f.objs, 5) // bytes 1280 .. 1535
	wrongGen := *e
	wrongGen.gen = e.gen + 1 // the reference's generation is not the store's
	genZero := *e
	genZero.gen = 0

	ok := stageSpan{other, 0, 100, 0}
	for _, c := range []struct {
		name   string
		ctLen  int
		spans  []stageSpan
		status uint32
		span   uint32
	}{
		{"no spans", 1000, nil, ghashJobRefusedRange, 0},
		{"empty record", 0, []stageSpan{ok}, ghashJobRefusedRange, 0},
		{"record longer than any", 2047*16 + 1, []stageSpan{ok}, ghashJobRefusedRange, 0},
		{"empty span", 1000, []stageSpan{ok, {e, 0, 0, 200}}, ghashJobRefusedRange, 1},
		{"span past the ciphertext", 1000, []stageSpan{ok, {e, 0, 101, 900}}, ghashJobRefusedRange, 1},
		{"span offset past the ciphertext", 1000, []stageSpan{{e, 0, 1, 1000}}, ghashJobRefusedRange, 0},
		{"generation 0", 1000, []stageSpan{ok, {&genZero, 0, 10, 200}}, ghashJobRefusedGen, 1},
		{"another generation", 1000, []stageSpan{{&wrongGen, 0, 10, 200}}, ghashJobRefusedChunk, 0},
		{"missing chunk", 3000, []stageSpan{ok, {e, 0, 10, 200}, {missing, 1000, 300, 500}}, ghashJobRefusedChunk, 2},
		{"missing chunk at the span's end", 3000, []stageSpan{{missing, 1200, 81, 0}}, ghashJobRefusedChunk, 0},
		{"past the entry's chunks", 3000, []stageSpan{{e, 2900, 200, 0}}, ghashJobRefusedChunk, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			job := stageJob(h, c.ctLen, c.spans)
			got, _ := f.run(t, job)
			if got.Status != c.status || got.RefusedSpan != c.span {
				t.Errorf("status %d span %d, want %d span %d", got.Status, got.RefusedSpan, c.status, c.span)
			}
			if got.TagDelta != [16]byte{} {
				t.Errorf("tag delta %x on a refusal", got.TagDelta)
			}
		})
	}
	// Too many spans.
	job := stageJob(h, 1000, []stageSpan{ok, ok, ok, ok})
	job.Nspans = ghashJobMaxSpans + 1
	if got, _ := f.run(t, job); got.Status != ghashJobRefusedRange {
		t.Errorf("%d spans: status %d", job.Nspans, got.Status)
	}
	// A zero H: every span would hash to 0 and leave the record under its
	// old tag. Refused before any span is hashed.
	job = stageJob([16]byte{}, 1000, []stageSpan{ok})
	if got, _ := f.run(t, job); got.Status != ghashJobRefusedKey || got.TagDelta != [16]byte{} {
		t.Errorf("zero H: status %d, tag delta %x", got.Status, got.TagDelta)
	}
	// The missing chunk is outside a span that ends before it: no refusal.
	f.check(t, 3000, []stageSpan{{missing, 0, 1280, 0}, {missing, 1536, 1000, 1280}})
}

// BenchmarkTCGhashStage reports tc_ghash_stage's kernel run time
// (BPF_PROG_TEST_RUN) for one record, H cached: a placeholder of 24 bytes,
// four of 128, and spans over a whole 16 KiB record. Run as root:
//
//	go test -exec "sudo -E" -run '^$' -bench TCGhashStage ./pkg/ebpf/
func BenchmarkTCGhashStage(b *testing.B) {
	f := loadStageFixture(b)
	e := newStageEntry(f.rng, 8, 1, stageCT13+512)
	e.put(b, f.objs)
	_, h := f.gcmKey(b)
	for _, c := range []struct {
		name  string
		ctLen int
		spans []stageSpan
	}{
		{"24B-in-1000B", 1000, []stageSpan{{e, 0, 24, 2}}},
		{"4x128B-in-3000B", 3000, []stageSpan{{e, 0, 128, 0}, {e, 128, 128, 500}, {e, 256, 128, 1000}, {e, 384, 128, 2800}}},
		{"16KiB-span-in-16KiB-record", stageCT13, []stageSpan{{e, 100, stageCT13, 0}}},
		{"4x4KiB-in-16KiB-record", stageCT13, []stageSpan{{e, 0, 4096, 0}, {e, 4096, 4096, 4096}, {e, 8192, 4096, 8192}, {e, 12288, 4096, 12288}}},
	} {
		job := stageJob(h, c.ctLen, c.spans)
		b.Run(c.name, func(b *testing.B) {
			if got, _ := f.run(b, job); got.Status != ghashJobOK { // and H cached
				b.Fatalf("status %d", got.Status)
			}
			var total time.Duration
			for range b.N {
				_, d := f.run(b, job)
				total += d
			}
			b.ReportMetric(float64(total.Nanoseconds())/float64(b.N), "kernel-ns/op")
		})
	}
}
