//go:build linux

package ebpf

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"testing"
	"time"

	"github.com/spinningfactory/kloak/pkg/secrets"
)

// Placeholders across writes (kloak#383, prescan_continue): a buffered
// writer cuts a placeholder wherever its buffer fills. The write that has
// its first bytes (its key among them) gets a reference for those, and the
// connection's next writes one each for the bytes they carry, as long as
// they continue the shadow.

// xorContTTL is the continuation's TTL these tests load (xor_cont_ttl_ns),
// below XOR_CONT_TTL_NS (30 s) so that "continued too late" waits it out.
const xorContTTL = 2 * time.Second

// refRecorder is a connection's writer that records the references the
// uprobe staged for each write (none: nil).
type refRecorder struct {
	t    *testing.T
	f    *verifyFixture
	conn *tls.Conn
	refs [][]ref
}

func (r *refRecorder) Write(p []byte) (int, error) {
	clearPending(r.t, r.f.objs)
	n, err := r.conn.Write(p)
	var refs []ref
	if v, ok := lookupPending(r.t, r.f.objs); ok {
		for i := 0; i < int(v.RefCount) && i < len(v.Refs); i++ {
			x := v.Refs[i]
			var k [secrets.ShadowPrefixLen]byte
			for j, b := range x.Key.Prefix {
				k[j] = byte(b)
			}
			refs = append(refs, ref{string(k[:]), x.Gen, x.WriteOff, x.DeltaOff, x.Len})
		}
	}
	r.refs = append(r.refs, refs)
	return n, err
}

// bufferedWrites sends payloads on one connection through a 4 KiB
// bufio.Writer, written into it 100 bytes at a time and flushed after each
// payload, with pause between payloads. Returns the references of each
// write the connection got.
func (f *verifyFixture) bufferedWrites(t *testing.T, pause time.Duration, payloads ...[]byte) [][]ref {
	t.Helper()
	conn, err := tls.Dial("tcp", f.addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	rec := &refRecorder{t: t, f: f, conn: conn}
	w := bufio.NewWriterSize(rec, 4096)
	for i, p := range payloads {
		if i > 0 {
			time.Sleep(pause)
		}
		for len(p) > 0 {
			n := min(100, len(p))
			if _, err := w.Write(p[:n]); err != nil {
				t.Fatal(err)
			}
			p = p[n:]
		}
		if err := w.Flush(); err != nil {
			t.Fatal(err)
		}
	}
	return rec.refs
}

func (f *verifyFixture) piece(t *testing.T, wire []byte, writeOff, deltaOff, n int) ref {
	t.Helper()
	r := f.wantRef(t, wire, writeOff)
	r.deltaOff, r.len = uint32(deltaOff), uint32(n)
	return r
}

func TestPlaceholderContinuation(t *testing.T) {
	objs := loadTestObjectsVars(t, map[string]any{"xor_cont_ttl_ns": uint64(xorContTTL)})
	f := newVerifyFixtureObjs(t, objs, shadowSnapshot(t, realOfLen(300), realOfLen(5000), realOfLen(40)))
	f.addr = startQuietTLSServer(t)
	a, b, c := []byte(f.secrets[0].Shadow), []byte(f.secrets[1].Shadow), []byte(f.secrets[2].Shadow)
	pad := func(n int) []byte { return bytes.Repeat([]byte{'.'}, n) }
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

	for _, tc := range []struct {
		name    string
		pause   time.Duration
		payload [][]byte
		want    func() [][]ref
		deltas  map[string]uint64
	}{{
		name:    "2 writes",
		payload: [][]byte{cat(pad(4000), a, pad(200))},
		want: func() [][]ref {
			return [][]ref{{f.piece(t, a, 4000, 0, 96)}, {f.piece(t, a, 0, 96, 204)}}
		},
		deltas: map[string]uint64{"xor_placeholder_cut": 1, "xor_cont_match": 1},
	}, {
		name:    "3 writes, then a placeholder after it",
		payload: [][]byte{cat(pad(4000), b, pad(10), c, pad(30))},
		want: func() [][]ref {
			return [][]ref{
				{f.piece(t, b, 4000, 0, 96)},
				{f.piece(t, b, 0, 96, 4096)},
				{f.piece(t, b, 0, 4192, 808), f.wantRef(t, c, 818)},
			}
		},
		deltas: map[string]uint64{"xor_placeholder_cut": 1, "xor_cont_match": 2},
	}, {
		// The flush after a[:150] makes a write of a[96:150]; the next is
		// not the rest: nothing for it, and a placeholder in it is found.
		name:    "not continued",
		payload: [][]byte{cat(pad(4000), a[:150]), cat(pad(3), c, pad(5))},
		want: func() [][]ref {
			return [][]ref{{f.piece(t, a, 4000, 0, 96)}, {f.piece(t, a, 0, 96, 54)}, {f.wantRef(t, c, 3)}}
		},
		deltas: map[string]uint64{"xor_placeholder_cut": 1, "xor_cont_match": 1, "xor_cont_mismatch": 1},
	}, {
		name:    "continued too late",
		pause:   xorContTTL + 200*time.Millisecond,
		payload: [][]byte{cat(pad(4000), a[:150]), a[150:]},
		want: func() [][]ref {
			return [][]ref{{f.piece(t, a, 4000, 0, 96)}, {f.piece(t, a, 0, 96, 54)}, nil}
		},
		deltas: map[string]uint64{"xor_placeholder_cut": 1, "xor_cont_match": 1, "xor_cont_expired": 1},
	}} {
		t.Run(tc.name, func(t *testing.T) {
			before := map[string]uint64{}
			for n := range tc.deltas {
				before[n] = debugCounter(t, f.objs, n)
			}
			got := f.bufferedWrites(t, tc.pause, tc.payload...)
			want := tc.want()
			if len(got) != len(want) {
				t.Fatalf("%d writes: %+v, want %d: %+v", len(got), got, len(want), want)
			}
			for i := range want {
				if !slicesEqual(got[i], want[i]) {
					t.Errorf("write %d: refs %+v, want %+v", i+1, got[i], want[i])
				}
			}
			for n, w := range tc.deltas {
				if d := debugCounter(t, f.objs, n) - before[n]; d != w {
					t.Errorf("%s +%d, want +%d", n, d, w)
				}
			}
		})
	}
}
