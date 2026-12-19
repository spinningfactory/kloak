//go:build linux

package ebpf

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"testing"

	"golang.org/x/net/http2/hpack"

	"github.com/spinningfactory/kloak/pkg/secrets"
)

// Placeholders cut by HTTP framing (kloak#383, notes/framing-design.md): an
// HTTP/2 client cuts a long header block into HEADERS + CONTINUATION frames
// and a body into DATA frames, an HTTP/1.1 client a chunked body into
// chunks. The uprobe verifies the placeholder's pieces around each frame
// header or chunk-size line, and references them (a strided struct xor_ref
// when the pieces are evenly spaced), or refuses the whole placeholder.

const (
	h2Data         = 0x0
	h2Headers      = 0x1
	h2RSTStream    = 0x3
	h2Settings     = 0x4
	h2Ping         = 0x6
	h2WindowUpdate = 0x8
	h2Continuation = 0x9

	h2EndStream  = 0x1
	h2Ack        = 0x1
	h2EndHeaders = 0x4
	h2Padded     = 0x8
)

// h2Frame is an HTTP/2 frame (RFC 9113 §4.1).
func h2Frame(typ, flags byte, sid uint32, payload []byte) []byte {
	b := []byte{byte(len(payload) >> 16), byte(len(payload) >> 8), byte(len(payload)), typ, flags, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(b[5:], sid)
	return append(b, payload...)
}

// h2DataFrames cuts body into DATA frames of stream sid with at most max
// data bytes each, padded with pad zero bytes when pad > 0, the last one
// END_STREAM.
func h2DataFrames(body []byte, max, pad int, sid uint32) []byte {
	var out []byte
	for len(body) > 0 {
		n := min(max, len(body))
		var flags byte
		if n == len(body) {
			flags |= h2EndStream
		}
		p := body[:n]
		if pad > 0 {
			flags |= h2Padded
			p = append(append([]byte{byte(pad)}, p...), make([]byte, pad)...)
		}
		out = append(out, h2Frame(h2Data, flags, sid, p)...)
		body = body[n:]
	}
	return out
}

// chunked cuts body into HTTP/1.1 chunks of at most max bytes, each size
// line with ext after the size, and ends it with the last chunk.
func chunked(body []byte, max int, ext string) []byte {
	var out []byte
	for len(body) > 0 {
		n := min(max, len(body))
		out = fmt.Appendf(out, "%x%s\r\n", n, ext)
		out = append(append(out, body[:n]...), "\r\n"...)
		body = body[n:]
	}
	return append(out, "0\r\n\r\n"...)
}

// framedRef is the reference of the placeholder wire at write offset off
// whose bytes come as a first piece of `first` bytes, then pieces of period
// bytes (the last one shorter), gap bytes apart.
func (f *verifyFixture) framedRef(t *testing.T, wire []byte, off, first, period, gap int) ref {
	t.Helper()
	r := f.wantRef(t, wire, off)
	r.first, r.period, r.gap = uint32(first), uint32(period), uint16(gap)
	return r
}

// writes sends parts on one connection, one crypto/tls Write each, and
// returns the references each one got.
func (f *verifyFixture) writes(t *testing.T, parts ...[]byte) [][]ref {
	t.Helper()
	conn, err := tls.Dial("tcp", f.addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	rec := &refRecorder{t: t, f: f, conn: conn}
	for _, p := range parts {
		if _, err := rec.Write(p); err != nil {
			t.Fatal(err)
		}
	}
	return rec.refs
}

var framingCounters = []string{
	"xor_prescan_match", "xor_verify_mismatch", "xor_cont_match", "xor_cont_mismatch",
	"xor_placeholder_cut", "xor_framed_h2", "xor_framed_chunked",
	"xor_gap_bad", "xor_gap_stream", "xor_gap_interleaved", "xor_gap_long",
	"xor_gap_end", "xor_gap_refs", "xor_gap_dense", "xor_gap_steps",
}

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func dots(n int) []byte { return bytes.Repeat([]byte{'.'}, n) }

// unevenFrames cuts body into DATA frames of stream 1 of first, first+step,
// first+2*step... bytes.
func unevenFrames(body []byte, first, step int) []byte {
	var out []byte
	for n := first; len(body) > 0; n += step {
		n = min(n, len(body))
		var flags byte
		if n == len(body) {
			flags = h2EndStream
		}
		out = append(out, h2Frame(h2Data, flags, 1, body[:n])...)
		body = body[n:]
	}
	return out
}

func TestFramedPlaceholders(t *testing.T) {
	f := newVerifyFixture(t, realOfLen(300), realOfLen(65536), realOfLen(45000), realOfLen(1200), realOfLen(2000))
	f.addr = startQuietTLSServer(t)
	a, big, mid := []byte(f.secrets[0].Shadow), []byte(f.secrets[1].Shadow), []byte(f.secrets[2].Shadow)
	small, b := []byte(f.secrets[3].Shadow), []byte(f.secrets[4].Shadow)
	s := func(x string) []byte { return []byte(x) }
	settingsAck := h2Frame(h2Settings, h2Ack, 0, nil)
	ping := h2Frame(h2Ping, 0, 0, make([]byte, 8))

	for _, tc := range []struct {
		name   string
		writes [][]byte
		want   func() [][]ref
		deltas map[string]uint64
	}{{
		name: "h2 DATA, 2 frames",
		writes: [][]byte{cat(
			h2Frame(h2Data, 0, 1, cat(s("v="), a[:100])),
			h2Frame(h2Data, h2EndStream, 1, cat(a[100:], s("&w=1"))))},
		want:   func() [][]ref { return [][]ref{{f.framedRef(t, a, 11, 100, 204, 9)}} },
		deltas: map[string]uint64{"xor_prescan_match": 1, "xor_framed_h2": 1},
	}, {
		// Five padded frames of a 64 KiB value: the first frame's padding
		// (not known when its first gap is found) and every later one's.
		name:   "h2 DATA, many padded frames",
		writes: [][]byte{h2DataFrames(cat(s("v="), big, s("&")), 16000, 5, 3)},
		want: func() [][]ref {
			return [][]ref{{f.framedRef(t, big, 9+1+2, 15998, 16000, 5+9+1)}}
		},
		deltas: map[string]uint64{"xor_prescan_match": 1, "xor_framed_h2": 1},
	}, {
		// A SETTINGS ACK and a PING between two DATA frames (stream 0
		// control frames, as clients send them inside a body).
		name: "h2 DATA, control frames in the gap",
		writes: [][]byte{cat(
			h2Frame(h2Data, 0, 1, cat(s("v="), a[:10])), settingsAck, ping,
			h2Frame(h2Data, h2EndStream, 1, a[10:]))},
		want:   func() [][]ref { return [][]ref{{f.framedRef(t, a, 11, 10, 290, 9+17+9)}} },
		deltas: map[string]uint64{"xor_prescan_match": 1, "xor_framed_h2": 1},
	}, {
		name: "h2 HEADERS + CONTINUATION, raw",
		writes: [][]byte{cat(
			h2Frame(h2Headers, 0, 5, cat(s("\x00\x05x-key\x7f\x81\x02"), a[:200])),
			h2Frame(h2Continuation, h2EndHeaders, 5, a[200:]))},
		want:   func() [][]ref { return [][]ref{{f.framedRef(t, a, 9+10, 200, 100, 9)}} },
		deltas: map[string]uint64{"xor_prescan_match": 1, "xor_framed_h2": 1},
	}, {
		name:   "chunked, 2 chunks with an extension",
		writes: [][]byte{cat(s("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"), chunked(cat(s("v="), a, s("&"), dots(20)), 150, ";x=\"a b\""))},
		want: func() [][]ref {
			// 150-byte chunks (each size line 2 hex digits): v= and
			// a[:148], a[148:298], a[298:] and the rest.
			return [][]ref{{f.framedRef(t, a, 47+12+2, 148, 150, 2+12)}}
		},
		deltas: map[string]uint64{"xor_prescan_match": 1, "xor_framed_chunked": 1},
	}, {
		name:   "chunked, many chunks",
		writes: [][]byte{cat(s("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"), chunked(cat(s("v="), mid, dots(100)), 8192, ""))},
		want:   func() [][]ref { return [][]ref{{f.framedRef(t, mid, 47+6+2, 8190, 8192, 2+6)}} },
		deltas: map[string]uint64{"xor_prescan_match": 1, "xor_framed_chunked": 1},
	}, {
		// Go writes each HTTP/2 frame on its own: the gap is at the start
		// of the next write, and the write is cut in it here too.
		name: "h2 DATA, gap across two writes",
		writes: [][]byte{
			cat(h2Frame(h2Data, 0, 1, cat(s("v="), a[:100])), h2Frame(h2Data, h2EndStream, 1, a[100:])[:4]),
			h2Frame(h2Data, h2EndStream, 1, a[100:])[4:],
		},
		want: func() [][]ref {
			return [][]ref{{f.piece(t, a, 11, 0, 100)}, {f.piece(t, a, 5, 100, 200)}}
		},
		deltas: map[string]uint64{"xor_prescan_match": 1, "xor_placeholder_cut": 1, "xor_cont_match": 1, "xor_framed_h2": 1},
	}, {
		// Go's chunked writer: the chunk's CRLF on its own, then the next
		// size line and data.
		name: "chunked, CRLF on its own",
		writes: [][]byte{
			s("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"),
			cat(s("66\r\nv="), a[:100]),
			s("\r\n"),
			cat(s("c8\r\n"), a[100:]),
			s("\r\n0\r\n\r\n"),
		},
		want: func() [][]ref {
			return [][]ref{nil, {f.piece(t, a, 6, 0, 100)}, nil, {f.piece(t, a, 4, 100, 200)}, nil}
		},
		deltas: map[string]uint64{"xor_prescan_match": 1, "xor_placeholder_cut": 1, "xor_cont_match": 1, "xor_framed_chunked": 1},
	}, {
		// The third frame is longer than the second: a reference of its own.
		name: "h2 DATA, uneven frames",
		writes: [][]byte{cat(
			h2Frame(h2Data, 0, 1, cat(s("v="), b[:300])),
			h2Frame(h2Data, 0, 1, b[300:900]),
			h2Frame(h2Data, h2EndStream, 1, b[900:]))},
		want: func() [][]ref {
			r := f.framedRef(t, b, 11, 300, 600, 9)
			r.len = 900
			return [][]ref{{r, f.piece(t, b, 11+300+9+600+9, 900, 1100)}}
		},
		deltas: map[string]uint64{"xor_prescan_match": 1, "xor_framed_h2": 1},
	}, {
		name: "refused: another stream",
		writes: [][]byte{cat(
			h2Frame(h2Data, 0, 1, cat(s("v="), b[:100])),
			h2Frame(h2Data, 0, 1, b[100:200]),
			h2Frame(h2Data, h2EndStream, 3, b[200:]))},
		want:   func() [][]ref { return [][]ref{nil} },
		deltas: map[string]uint64{"xor_gap_stream": 1},
	}, {
		name: "refused: HEADERS between DATA frames",
		writes: [][]byte{cat(
			h2Frame(h2Data, 0, 1, cat(s("v="), a[:100])),
			h2Frame(h2Headers, h2EndHeaders, 3, s("\x82")),
			h2Frame(h2Data, h2EndStream, 1, a[100:]))},
		want:   func() [][]ref { return [][]ref{nil} },
		deltas: map[string]uint64{"xor_gap_interleaved": 1},
	}, {
		name: "refused: RST_STREAM",
		writes: [][]byte{cat(
			h2Frame(h2Data, 0, 1, cat(s("v="), a[:100])),
			h2Frame(h2RSTStream, 0, 1, make([]byte, 4)))},
		want:   func() [][]ref { return [][]ref{nil} },
		deltas: map[string]uint64{"xor_gap_interleaved": 1},
	}, {
		name: "refused: CONTINUATION in a body",
		writes: [][]byte{cat(
			h2Frame(h2Data, 0, 1, cat(s("v="), a[:100])),
			h2Frame(h2Data, 0, 1, a[100:150]),
			h2Frame(h2Continuation, h2EndHeaders, 1, a[150:]))},
		want:   func() [][]ref { return [][]ref{nil} },
		deltas: map[string]uint64{"xor_gap_bad": 1},
	}, {
		name:   "refused: malformed chunk-size line",
		writes: [][]byte{cat(s("66\r\nv="), a[:100], s("\r\nzz\r\n"), a[100:], s("\r\n0\r\n\r\n"))},
		want:   func() [][]ref { return [][]ref{nil} },
		deltas: map[string]uint64{"xor_gap_bad": 1},
	}, {
		name:   "refused: the last chunk",
		writes: [][]byte{cat(s("66\r\nv="), a[:100], s("\r\n0\r\n\r\n"), a[100:])},
		want:   func() [][]ref { return [][]ref{nil} },
		deltas: map[string]uint64{"xor_gap_end": 1},
	}, {
		name: "refused: END_STREAM before its end",
		writes: [][]byte{cat(
			h2Frame(h2Data, 0, 1, cat(s("v="), a[:100])),
			h2Frame(h2Data, h2EndStream, 1, a[100:200]), a[200:])},
		want:   func() [][]ref { return [][]ref{nil} },
		deltas: map[string]uint64{"xor_gap_end": 1},
	}, {
		name: "refused: 4 control frames",
		writes: [][]byte{cat(
			h2Frame(h2Data, 0, 1, cat(s("v="), a[:100])), settingsAck, settingsAck, settingsAck, settingsAck,
			h2Frame(h2Data, h2EndStream, 1, a[100:]))},
		want:   func() [][]ref { return [][]ref{nil} },
		deltas: map[string]uint64{"xor_gap_long": 1},
	}, {
		// 100-byte frames: 12 pieces in a TLS record, more than the GHASH
		// stage patches in one.
		name:   "refused: too many pieces in a record",
		writes: [][]byte{h2DataFrames(cat(s("v="), small), 100, 0, 1)},
		want:   func() [][]ref { return [][]ref{nil} },
		deltas: map[string]uint64{"xor_gap_dense": 1},
	}, {
		// Every frame of another size: a reference per two pieces, more
		// than a write holds.
		name:   "refused: too many references",
		writes: [][]byte{unevenFrames(cat(s("v="), b), 50, 10)},
		want:   func() [][]ref { return [][]ref{nil} },
		deltas: map[string]uint64{"xor_gap_refs": 1},
	}, {
		// A byte of the shadow changed: not framing.
		name:   "refused: not the shadow",
		writes: [][]byte{cat(s("v="), a[:100], s("?"), a[101:])},
		want:   func() [][]ref { return [][]ref{nil} },
		deltas: map[string]uint64{"xor_verify_mismatch": 1},
	}} {
		t.Run(tc.name, func(t *testing.T) {
			before := f.counters(t, framingCounters...)
			got := f.writes(t, tc.writes...)
			want := tc.want()
			if len(got) != len(want) {
				t.Fatalf("%d writes: %+v, want %d: %+v", len(got), got, len(want), want)
			}
			for i := range want {
				if !slicesEqual(got[i], want[i]) {
					t.Errorf("write %d: refs %+v, want %+v", i+1, got[i], want[i])
				}
			}
			now := f.counters(t, framingCounters...)
			for _, n := range framingCounters {
				if d := now[n] - before[n]; d != tc.deltas[n] {
					t.Errorf("%s +%d, want +%d", n, d, tc.deltas[n])
				}
			}
		})
	}
}

// TestFramedHuffmanContinuation: an HPACK Huffman placeholder cut by a
// CONTINUATION frame header, at every byte of it (a frame header's bytes
// may equal the code's: the first gap is tried up to 8 bytes before the
// first difference).
func TestFramedHuffmanContinuation(t *testing.T) {
	snap := shadowSnapshot(t, realOfLen(400))
	f := newVerifyFixtureWith(t, snap)
	f.addr = startQuietTLSServer(t)
	code := hpack.AppendHuffmanString(nil, snap[0].Shadow)
	lit := []byte("\x00\x05x-key\xff") // literal, new name; value length follows
	for _, cut := range []int{secrets.ShadowPrefixLen, 9, 100, len(code) / 2, len(code) - 1} {
		t.Run(fmt.Sprint(cut), func(t *testing.T) {
			before := f.counters(t, framingCounters...)
			w := cat(
				h2Frame(h2Headers, 0, 7, cat(lit, code[:cut])),
				h2Frame(h2Continuation, h2EndHeaders, 7, cat(code[cut:], []byte("\x82"))))
			got := f.writes(t, w)
			want := f.framedRef(t, code, 9+len(lit), cut, len(code)-cut+1, 9)
			if len(got) != 1 || !slicesEqual(got[0], []ref{want}) {
				t.Errorf("refs %+v, want %+v", got, want)
			}
			now := f.counters(t, framingCounters...)
			for n, w := range map[string]uint64{"xor_prescan_match": 1, "xor_framed_h2": 1} {
				if d := now[n] - before[n]; d != w {
					t.Errorf("%s +%d, want +%d", n, d, w)
				}
			}
		})
	}
}
