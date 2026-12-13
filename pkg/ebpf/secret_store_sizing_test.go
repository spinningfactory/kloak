//go:build linux

package ebpf

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"

	"github.com/spinningfactory/kloak/pkg/secrets"
)

// The sizing formula of the README ("Sizing"): a secret of L bytes takes
// ceil(L/256) chunks for its placeholder and ceil(H/256) for its
// HPACK-Huffman form, H being that form's bytes (when it has an 8-byte key);
// each chunk takes secretChunkEntryBytes of kernel memory.
func sizingChunks(real string) int {
	n := chunkCount(len(real))
	if h := (secrets.HuffmanBits(real) + 7) / 8; h >= secrets.ShadowPrefixLen {
		n += chunkCount(h)
	}
	return n
}

// sizingValue returns n random bytes of a secret of a common kind.
func sizingValue(t *testing.T, kind string, n int) string {
	t.Helper()
	raw := make([]byte, n)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	var s string
	switch kind {
	case "base64url": // API tokens, JWTs (dots aside)
		s = base64.RawURLEncoding.EncodeToString(raw)
	case "hex":
		s = hex.EncodeToString(raw)
	case "pem": // a key or certificate: base64 lines of 64
		b := base64.StdEncoding.EncodeToString(raw)
		var sb strings.Builder
		for len(b) > 64 {
			sb.WriteString(b[:64] + "\n")
			b = b[64:]
		}
		s = sb.String() + b
	default:
		t.Fatalf("kind %q", kind)
	}
	return s[:n]
}

func secretStoreUsedChunks(t *testing.T) int {
	t.Helper()
	var m dto.Metric
	if err := secretStoreUsed.Write(&m); err != nil {
		t.Fatal(err)
	}
	return int(m.GetGauge().GetValue())
}

// TestSecretStoreSizing checks the README's sizing formula against what the
// store really takes (kloak_secret_store_used_chunks), for its worked
// examples on the default budget (16 MiB): 100 secrets of 1 KiB, 10 of
// 64 KiB, 2 of 1 MiB; that its rule of thumb for H holds (about 0.8 L for
// tokens, base64 or hex; 0.85 L for PEM, whose newlines take 30 bits each);
// and what rotating them all at once needs (their previous generations stay
// for the grace period): two 1 MiB secrets don't fit the default.
func TestSecretStoreSizing(t *testing.T) {
	cases := []struct {
		count, len int
		kind       string
	}{
		{100, 1 << 10, "base64url"},
		{10, 64 << 10, "hex"},
		{2, 1 << 20, "base64url"},
		{2, 1 << 20, "pem"},
	}
	for _, c := range cases {
		t.Run(fmt.Sprintf("%dx%d-%s", c.count, c.len, c.kind), func(t *testing.T) {
			cfg := SecretStoreConfig{MaxSecretLen: secrets.MaxLenLimit}
			st := newSizedTestStore(t, cfg.chunkEntries(), cfg.maxLen())
			gen := secrets.NewShadowGenerator(nil, nil)
			snapshot := make([]secrets.Secret, c.count)
			want := 0
			for i := range snapshot {
				real := sizingValue(t, c.kind, c.len)
				shadow, err := gen.Generate(len(real), secrets.HuffmanBits(real), "ns/s"+strconv.Itoa(i), 10)
				if err != nil {
					t.Fatal(err)
				}
				snapshot[i] = secrets.Secret{OwnerID: "ns/s" + strconv.Itoa(i), Key: "k", Real: real, Shadow: shadow}
				want += sizingChunks(real)

				// The README's rule of thumb, and its bound for text:
				// at most 2 chunks per 256 bytes.
				h := float64(secrets.HuffmanBits(real)) / 8 / float64(len(real))
				limit := 0.82
				if c.kind == "pem" {
					limit = 0.87
				}
				if h > limit {
					t.Errorf("%s: H is %.3f L, the README says about %.2f", c.kind, h, limit)
				}
				if n := sizingChunks(real); n > 2*chunkCount(len(real)) {
					t.Errorf("%s: %d chunks for %d bytes, past the README's bound", c.kind, n, len(real))
				}
			}
			now := time.Now()
			if _, err := st.apply(snapshot, now); err != nil {
				t.Fatal(err)
			}
			if got := secretStoreUsedChunks(t); got != want || st.refusedFull != 0 {
				t.Errorf("kloak_secret_store_used_chunks %d (refused %d), the formula says %d", got, st.refusedFull, want)
			}
			t.Logf("%d chunks of %d (%.1f MiB of the default %d MiB)", want, st.capacity,
				float64(want*secretChunkEntryBytes)/(1<<20), DefaultSecretStoreBytes>>20)

			// Every secret rotated at once: the new generations must fit
			// next to the previous ones, which the store keeps for the
			// grace period.
			for i := range snapshot {
				snapshot[i].Real = sizingValue(t, c.kind, c.len)
				shadow, err := gen.Generate(c.len, secrets.HuffmanBits(snapshot[i].Real), snapshot[i].OwnerID, 10)
				if err != nil {
					t.Fatal(err)
				}
				snapshot[i].Shadow = shadow
			}
			if _, err := st.apply(snapshot, now.Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			fits := 2*want <= st.capacity
			if (st.refusedFull == 0) != fits {
				t.Errorf("rotation of all: %d chunks needed, %d held, refused %d", 2*want, st.capacity, st.refusedFull)
			}
			t.Logf("rotating all at once needs %d chunks: fits the default: %v", 2*want, fits)
		})
	}
}

// TestSecretStoreChunkMemory checks secretChunkEntryBytes, which turns the
// byte budget into chunks, against the kernel's own account of
// secret_chunks' memory (fdinfo's memlock): the budget is about what the
// node gives the store.
func TestSecretStoreChunkMemory(t *testing.T) {
	cfg := SecretStoreConfig{}
	st := newSizedTestStore(t, cfg.chunkEntries(), cfg.maxLen())
	f, err := os.Open(fmt.Sprintf("/proc/self/fdinfo/%d", st.chunks.FD()))
	if err != nil {
		t.Skipf("fdinfo: %v", err)
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		v, ok := strings.CutPrefix(sc.Text(), "memlock:")
		if !ok {
			continue
		}
		memlock, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		budget := cfg.bytes()
		t.Logf("secret_chunks of %d entries: memlock %d bytes, budget %d (%d per chunk)", st.capacity, memlock, budget, memlock/int64(st.capacity))
		// Kernels before 6.4 estimate a hash map's memory without its
		// element headers; later ones count them, and the buckets.
		if r := float64(memlock) / float64(budget); r < 0.75 || r > 1.1 {
			t.Errorf("secret_chunks takes %d bytes for a %d-byte budget (%.2f): secretChunkEntryBytes is off", memlock, budget, r)
		}
		return
	}
	t.Skip("fdinfo has no memlock")
}
