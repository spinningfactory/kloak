//go:build linux

package ebpf

import (
	"bytes"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	ciliumebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/net/http2/hpack"

	"github.com/spinningfactory/kloak/pkg/secrets"
)

// Tests of the uprobe's whole-placeholder verification (kloak#383): a
// placeholder gets a reference (struct xor_ref) only when every one of its
// bytes in the write is its store entry's shadow.

// verifyFixture is the Go crypto/tls Write uprobe attached to this process,
// with bpf_xor_path in its tail-call slot, the secrets of reals loaded into
// the store (any length up to 64 KiB) and bound to this process's cgroup, and
// a TLS server to write to (see prescanWrite).
type verifyFixture struct {
	objs    *tlsuprobeObjects
	addr    string
	secrets []secrets.Secret
}

func newVerifyFixture(t *testing.T, reals ...string) *verifyFixture {
	t.Helper()
	return newVerifyFixtureWith(t, shadowSnapshot(t, reals...))
}

// shadowSnapshot is a secret of each of reals, with its shadow.
func shadowSnapshot(t *testing.T, reals ...string) []secrets.Secret {
	t.Helper()
	gen := secrets.NewShadowGenerator(nil, testLog())
	var snapshot []secrets.Secret
	for i, real := range reals {
		owner := fmt.Sprintf("ns/verify-%d", i)
		shadow, err := gen.Generate(len(real), secrets.HuffmanBits(real), owner, 20)
		if err != nil {
			t.Fatal(err)
		}
		gen.Record(shadow, owner)
		snapshot = append(snapshot, secrets.Secret{OwnerID: owner, Key: "value", Real: real, Shadow: shadow})
	}
	return snapshot
}

// newVerifyFixtureWith is newVerifyFixture with the secrets given, shadows
// and all.
func newVerifyFixtureWith(t *testing.T, snapshot []secrets.Secret) *verifyFixture {
	t.Helper()
	return newVerifyFixtureObjs(t, loadTestObjects(t), snapshot)
}

// newVerifyFixtureObjs is newVerifyFixtureWith on objects already loaded.
func newVerifyFixtureObjs(t *testing.T, objs *tlsuprobeObjects, snapshot []secrets.Secret) *verifyFixture {
	t.Helper()
	cgroupID := selfCgroupID(t)
	if err := objs.ProgArray.Put(uint32(1), uint32(objs.BpfXorPath.FD())); err != nil {
		t.Fatal(err)
	}
	if err := objs.ProgArray.Put(uint32(3), uint32(objs.BpfKprobeMembioPublish.FD())); err != nil {
		t.Fatal(err)
	}
	var refs []secrets.Ref
	for _, s := range snapshot {
		refs = append(refs, secrets.Ref{OwnerID: s.OwnerID})
	}
	if _, err := newSecretStore(objs.SecretMap, objs.SecretChunks, 64<<10, testLog()).apply(snapshot, time.Now()); err != nil {
		t.Fatal(err)
	}
	bindings := map[string]podBinding{"uid": {pod: "ns/client", cgroupIDs: []uint64{cgroupID}, refs: refs}}
	if err := syncSecretACL(objs.SecretAcl, snapshot, bindings, true, testLog()); err != nil {
		t.Fatal(err)
	}

	exe, offset := goTLSWriteOffset(t)
	ex, err := link.OpenExecutable(exe)
	if err != nil {
		t.Fatal(err)
	}
	up, err := ex.Uprobe("", objs.BpfUprobeGoTlsWrite, &link.UprobeOptions{Address: offset, PID: os.Getpid()})
	if err != nil {
		t.Skipf("cannot attach the Go TLS uprobe: %v", err)
	}
	t.Cleanup(func() { _ = up.Close() })
	return &verifyFixture{objs: objs, addr: startTLSServer(t), secrets: snapshot}
}

// ref is a reference the uprobe staged.
type ref struct {
	key                     string
	gen, writeOff, deltaOff uint32
	len                     uint32
	// A reference cut by HTTP framing (struct xor_ref): its first piece's
	// bytes, every later piece's, and the framing between them. A plain one
	// has first == len, period and gap 0.
	first, period uint32
	gap           uint16
}

// plainRef is a reference with no gap.
func plainRef(key string, gen, writeOff, deltaOff, n uint32) ref {
	return ref{key, gen, writeOff, deltaOff, n, n, 0, 0}
}

// refOf is the reference x of placeholder key.
func refOf(key string, x tlsuprobeXorRef) ref {
	return ref{key, x.Gen, x.WriteOff, x.DeltaOff, x.Len, x.First, x.Period, x.Gap}
}

// write sends payload in one crypto/tls Write and returns the references
// the uprobe staged for it (none: nil), as prescanWrite reads them too.
func (f *verifyFixture) write(t *testing.T, payload []byte) (refs []ref, patches []prescanPatch) {
	t.Helper()
	patches = prescanWrite(t, f.objs, f.addr, payload)
	v, ok := lookupPending(t, f.objs)
	if !ok {
		return nil, patches
	}
	for i := 0; i < int(v.RefCount) && i < len(v.Refs); i++ {
		r := v.Refs[i]
		var k [secrets.ShadowPrefixLen]byte
		for j, b := range r.Key.Prefix {
			k[j] = byte(b)
		}
		refs = append(refs, refOf(string(k[:]), r))
	}
	return refs, patches
}

// entry returns key's secret_map entry.
func (f *verifyFixture) entry(t *testing.T, key []byte) (secretKey, secretValue) {
	t.Helper()
	var k secretKey
	copy(k.Prefix[:], key)
	var v secretValue
	if err := f.objs.SecretMap.Lookup(&k, &v); err != nil {
		t.Fatalf("no secret_map entry for %q: %v", key, err)
	}
	return k, v
}

// wantRef is the reference of the placeholder wire (its bytes as written:
// the shadow, or its Huffman code) at offset off.
func (f *verifyFixture) wantRef(t *testing.T, wire []byte, off int) ref {
	t.Helper()
	_, v := f.entry(t, wire[:secrets.ShadowPrefixLen])
	return plainRef(string(wire[:secrets.ShadowPrefixLen]), v.Gen, uint32(off), 0, uint32(len(wire)))
}

// counters reads the named debug counters.
func (f *verifyFixture) counters(t *testing.T, names ...string) map[string]uint64 {
	t.Helper()
	c := make(map[string]uint64, len(names))
	for _, n := range names {
		c[n] = debugCounter(t, f.objs, n)
	}
	return c
}

var verifyCounters = []string{
	"xor_prescan_match", "xor_verify_mismatch", "xor_verify_no_chunk",
	"xor_verify_gen0", "xor_verify_busy", "xor_shadow_read_fail",
}

// checkCounters checks how much each of verifyCounters moved since before:
// by want's, 0 for the others.
func (f *verifyFixture) checkCounters(t *testing.T, before map[string]uint64, want map[string]uint64) {
	t.Helper()
	now := f.counters(t, verifyCounters...)
	for _, n := range verifyCounters {
		if d := now[n] - before[n]; d != want[n] {
			t.Errorf("%s +%d, want +%d", n, d, want[n])
		}
	}
}

// realOfLen is a secret value of n bytes.
func realOfLen(n int) string {
	return strings.Repeat("R", n-1) + "z"
}

// TestXorPathVerifiesPlaceholders checks that a placeholder of any length
// (one chunk of the store or many, starting anywhere in the write) gets a
// reference when all its bytes are the stored shadow, and none when one byte
// differs, wherever that byte is.
func TestXorPathVerifiesPlaceholders(t *testing.T) {
	lens := []int{8, 9, 20, 128, 129, 255, 256, 257, 1000, 4096, 65536}
	var reals []string
	for _, n := range lens {
		reals = append(reals, realOfLen(n))
	}
	f := newVerifyFixture(t, reals...)

	for _, s := range f.secrets {
		n := len(s.Shadow)
		shadow := []byte(s.Shadow)
		prefix := []byte("POST / HTTP/1.1\r\nX-Secret: ")
		off := len(prefix)
		payload := append(append(bytes.Clone(prefix), shadow...), "\r\n\r\n"...)

		t.Run(fmt.Sprintf("%d bytes", n), func(t *testing.T) {
			before := f.counters(t, verifyCounters...)
			refs, patches := f.write(t, payload)
			if want := []ref{f.wantRef(t, shadow, off)}; !slices.Equal(refs, want) {
				t.Errorf("refs %+v, want %+v", refs, want)
			}
			if len(patches) != 1 || patches[0].offset != uint32(off) {
				t.Errorf("staged %v, want one at %d", patches, off)
			}
			f.checkCounters(t, before, map[string]uint64{"xor_prescan_match": 1})
		})

		// One byte off, past the key: anywhere in the first chunk, on
		// either side of a chunk boundary, in the last chunk, the last byte.
		// A byte of the key changes the key: not a candidate for this entry.
		flips := map[int]bool{}
		for _, b := range []int{secrets.ShadowPrefixLen, n / 2, 255, 256, 511, 512, n - 1} {
			if b >= secrets.ShadowPrefixLen && b < n {
				flips[b] = true
			}
		}
		for _, at := range slices.Sorted(maps.Keys(flips)) {
			t.Run(fmt.Sprintf("%d bytes, byte %d differs", n, at), func(t *testing.T) {
				p := bytes.Clone(payload)
				p[off+at] ^= 0x01
				before := f.counters(t, verifyCounters...)
				if refs, patches := f.write(t, p); refs != nil || patches != nil {
					t.Errorf("refs %+v, patches %v for a placeholder that does not verify", refs, patches)
				}
				f.checkCounters(t, before, map[string]uint64{"xor_verify_mismatch": 1})
			})
		}
	}

	t.Run("two placeholders", func(t *testing.T) {
		a, b := []byte(f.secrets[2].Shadow), []byte(f.secrets[8].Shadow)
		p := append(append(append([]byte("A: "), a...), "\r\nB: "...), b...)
		refs, _ := f.write(t, p)
		want := []ref{f.wantRef(t, a, 3), f.wantRef(t, b, 3+len(a)+5)}
		if !slices.Equal(refs, want) {
			t.Errorf("refs %+v, want %+v", refs, want)
		}
	})
}

// TestXorPathVerifiesHuffmanPlaceholder checks the HPACK-Huffman form of a
// placeholder (HTTP/2 header values): its last byte's pad bits are the first
// bits of what follows it in the same string, not the stored code's EOS
// padding, and are left out of the comparison; its other bits are not.
func TestXorPathVerifiesHuffmanPlaceholder(t *testing.T) {
	// A value whose Huffman code does not end on a byte boundary.
	var real string
	for n := 20; ; n++ {
		real = realOfLen(n)
		if secrets.HuffmanBits(real)%8 != 0 {
			break
		}
	}
	f := newVerifyFixture(t, real)
	s := f.secrets[0]
	code := hpack.AppendHuffmanString(nil, s.Shadow)
	_, v := f.entry(t, code[:secrets.ShadowPrefixLen])
	if v.PadBits == 0 {
		t.Fatalf("the placeholder's code ends on a byte boundary")
	}

	// The string holds the placeholder, then more: the code's last byte
	// carries the next character's first bits, 0s where the stored code has
	// its EOS padding's 1s ('0' is 00000).
	str := hpack.AppendHuffmanString(nil, s.Shadow+"00")
	if bytes.Equal(str[:len(code)], code) {
		t.Fatalf("the next character did not change the code's last byte")
	}
	const off = 9 // after an HTTP/2 frame header, say
	// More of the header block after the string: a placeholder whose bytes
	// stop matching within a frame header's reach of the write's end is
	// taken as cut there by framing (its matching bytes referenced, the
	// rest left to the next write, as for any cut placeholder).
	payload := append(append(bytes.Repeat([]byte{0}, off), str...), bytes.Repeat([]byte{'x'}, 16)...)

	before := f.counters(t, verifyCounters...)
	refs, patches := f.write(t, payload)
	if want := []ref{plainRef(string(code[:secrets.ShadowPrefixLen]), v.Gen, off, 0, uint32(len(code)))}; !slices.Equal(refs, want) {
		t.Errorf("refs %+v, want %+v", refs, want)
	}
	if len(patches) != 1 {
		t.Errorf("staged %v, want 1", patches)
	}
	f.checkCounters(t, before, map[string]uint64{"xor_prescan_match": 1})

	// One of the placeholder's own bits of the last byte differs.
	p := bytes.Clone(payload)
	p[off+len(code)-1] ^= 0x80
	before = f.counters(t, verifyCounters...)
	if refs, _ := f.write(t, p); refs != nil {
		t.Errorf("refs %+v for a code whose last byte differs", refs)
	}
	// A differing byte that can start framing (a frame header's top length
	// byte, a chunk's CR) is counted as framing that does not parse.
	want := map[string]uint64{"xor_verify_mismatch": 1}
	if c := p[off+len(code)-1]; c == 0 || c == '\r' {
		want = nil
	}
	f.checkCounters(t, before, want)
}

// TestXorPathVerifyRefusesMissingStore checks that a placeholder whose
// entry has no generation (gen 0), or one of whose chunks is missing, gets
// no reference: the uprobe never falls back to another generation.
func TestXorPathVerifyRefusesMissingStore(t *testing.T) {
	f := newVerifyFixture(t, realOfLen(600), realOfLen(40))
	long, short := []byte(f.secrets[0].Shadow), []byte(f.secrets[1].Shadow)
	payload := func(shadow []byte) []byte { return append([]byte("X-Secret: "), shadow...) }

	t.Run("missing chunk", func(t *testing.T) {
		k, v := f.entry(t, long[:secrets.ShadowPrefixLen])
		ck := secretChunkKey{Key: k, Gen: v.Gen, Idx: 1}
		var c secretChunk
		if err := f.objs.SecretChunks.Lookup(&ck, &c); err != nil {
			t.Fatal(err)
		}
		if err := f.objs.SecretChunks.Delete(&ck); err != nil {
			t.Fatal(err)
		}
		before := f.counters(t, verifyCounters...)
		if refs, _ := f.write(t, payload(long)); refs != nil {
			t.Errorf("refs %+v with chunk 1 missing", refs)
		}
		f.checkCounters(t, before, map[string]uint64{"xor_verify_no_chunk": 1})
		if err := f.objs.SecretChunks.Update(&ck, &c, ciliumebpf.UpdateNoExist); err != nil {
			t.Fatal(err)
		}
		if refs, _ := f.write(t, payload(long)); len(refs) != 1 {
			t.Errorf("refs %+v with the chunk back, want 1", refs)
		}
	})

	t.Run("gen 0", func(t *testing.T) {
		k, v := f.entry(t, short[:secrets.ShadowPrefixLen])
		gen := v.Gen
		v.Gen = 0
		if err := f.objs.SecretMap.Update(&k, &v, ciliumebpf.UpdateExist); err != nil {
			t.Fatal(err)
		}
		before := f.counters(t, verifyCounters...)
		if refs, _ := f.write(t, payload(short)); refs != nil {
			t.Errorf("refs %+v for an entry with gen 0", refs)
		}
		f.checkCounters(t, before, map[string]uint64{"xor_verify_gen0": 1})
		v.Gen = gen
		if err := f.objs.SecretMap.Update(&k, &v, ciliumebpf.UpdateExist); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("another generation's chunks", func(t *testing.T) {
		// The entry points at a generation with no chunks (the old one's
		// are still there): refused, not verified against them.
		k, v := f.entry(t, short[:secrets.ShadowPrefixLen])
		gen := v.Gen
		v.Gen = gen + 1000
		if err := f.objs.SecretMap.Update(&k, &v, ciliumebpf.UpdateExist); err != nil {
			t.Fatal(err)
		}
		before := f.counters(t, verifyCounters...)
		if refs, _ := f.write(t, payload(short)); refs != nil {
			t.Errorf("refs %+v for a generation without chunks", refs)
		}
		f.checkCounters(t, before, map[string]uint64{"xor_verify_no_chunk": 1})
		v.Gen = gen
		if err := f.objs.SecretMap.Update(&k, &v, ciliumebpf.UpdateExist); err != nil {
			t.Fatal(err)
		}
	})
}

// TestPrescanSkipsInsideVerifiedPlaceholder checks that the prescan resumes
// after the end of a placeholder that verified: another secret's placeholder
// inside it (a shadow minted before the generator avoided nested
// candidates), or one formed by its tail and the text after it, takes no
// slot and gets no reference overlapping the first one. Inside a candidate
// that does not verify, it is still found.
func TestPrescanSkipsInsideVerifiedPlaceholder(t *testing.T) {
	gen := secrets.NewShadowGenerator(nil, testLog())
	inner, err := gen.Generate(20, secrets.HuffmanBits(realOfLen(20)), "ns/inner", 20)
	if err != nil {
		t.Fatal(err)
	}
	// outer holds inner whole; tail ends with inner's first 4 bytes ("kl::").
	outer := "kl::outr" + inner + "-padding-"
	tail := "kl::tail-padding-" + inner[:4]
	snapshot := []secrets.Secret{
		{OwnerID: "ns/inner", Key: "value", Real: realOfLen(len(inner)), Shadow: inner},
		{OwnerID: "ns/outer", Key: "value", Real: realOfLen(len(outer)), Shadow: outer},
		{OwnerID: "ns/tail", Key: "value", Real: realOfLen(len(tail)), Shadow: tail},
	}
	f := newVerifyFixtureWith(t, snapshot)

	for _, c := range []struct {
		name    string
		payload []byte
		want    func() []ref
	}{
		{"inner placeholder inside a verified one", []byte("X: " + outer + "\r\n"),
			func() []ref { return []ref{f.wantRef(t, []byte(outer), 3)} }},
		{"one straddling a verified one's end", []byte("X: " + tail + inner[4:] + "\r\n"),
			func() []ref { return []ref{f.wantRef(t, []byte(tail), 3)} }},
		{"inner placeholder inside one that does not verify", []byte("X: kl::outr" + inner + "-PADDING-\r\n"),
			func() []ref { return []ref{f.wantRef(t, []byte(inner), 3+8)} }},
	} {
		t.Run(c.name, func(t *testing.T) {
			if refs, _ := f.write(t, c.payload); !slices.Equal(refs, c.want()) {
				t.Errorf("refs %+v, want %+v", refs, c.want())
			}
		})
	}
}
