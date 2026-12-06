package ebpf

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExtractMajorMinor(t *testing.T) {
	tests := []struct {
		input, want string
	}{
		{"3.2.1", "3.2"},
		{"3.0.13", "3.0"},
		{"1.1.1w", "1.1"},
		{"3", "3"},
		{"3.4", "3.4"},
	}
	for _, tt := range tests {
		got := extractMajorMinor(tt.input)
		if got != tt.want {
			t.Errorf("extractMajorMinor(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestOpensslOffsetTable_SSLToWBIO(t *testing.T) {
	// Every entry in the table must carry a non-zero SSLToWBIO — a zero
	// is the BPF data plane's sentinel for "fall back to the hardcoded
	// 88", which silently regresses 3.0/3.1 callers. The specific values
	// here were verified empirically (3.0.13: SSL_set_bio + pointer scan
	// returned wbio at offset 24; 3.2+: ssl_connection_st.wbio = 88) and
	// must not drift without re-verification.
	cases := []struct {
		majMin string
		want   uint32
	}{
		// 3-hop chain — bare ssl_st, wbio is the second BIO field after rbio.
		{"3.0", 24},
		{"3.1", 24},
		// 4-hop chain — ssl_connection_st wrapper relocated wbio to 88.
		{"3.2", 88},
		{"3.3", 88},
		{"3.4", 88},
		{"3.5", 88},
	}
	for _, c := range cases {
		got, _, ok := lookupOpenSSLOffsets(c.majMin + ".0")
		if !ok {
			t.Fatalf("opensslOffsetTable has no release of %q", c.majMin)
		}
		if got.SSLToWBIO != c.want {
			t.Errorf("opensslOffsetTable[%q].SSLToWBIO = %d, want %d "+
				"(if this is intentional, update the test and confirm via pahole or "+
				"SSL_set_bio + pointer scan against a real libssl of this version)",
				c.majMin, got.SSLToWBIO, c.want)
		}
	}

	// Defensive: any future entry added to the table must also include a
	// non-zero SSLToWBIO. A zero would trip the BPF fallback to 88 and
	// silently break workloads on that version.
	for k, v := range opensslOffsetTable {
		if v.SSLToWBIO == 0 {
			t.Errorf("opensslOffsetTable[%q] has SSLToWBIO=0 — verify and set explicitly", k)
		}
	}
}

// opensslReferenceJSON mirrors the kloak_config section emitted by
// tools/openssl-offsets/extract_offsets.sh for a single (version, arch) cell.
// Pointer types distinguish null (extraction failed) from 0 (valid zero offset).
type opensslReferenceJSON struct {
	OpenSSLVersion string `json:"openssl_version"`
	Arch           string `json:"arch"`
	// VAESHKey1Status is "ok", "not_applicable" (no AVX-512 GCM path) or
	// "unrecognized" (asm layout changed — HashKey_1 recovery disabled).
	VAESHKey1Status string `json:"vaes_hkey1_status"`
	// VAESHKey1Reason names the discovery check that failed; set only when
	// VAESHKey1Status is "unrecognized".
	VAESHKey1Reason string `json:"vaes_hkey1_reason"`
	KloakConfig     struct {
		SSLToWRL          *uint32 `json:"SSLToWRL"`
		WRLToEncCtx       *uint32 `json:"WRLToEncCtx"`
		EncCtxToAlgctx    *uint32 `json:"EncCtxToAlgctx"`
		AlgctxToH         *uint32 `json:"AlgctxToH"`
		SSLToVersion      *uint32 `json:"SSLToVersion"`
		SSLToWBIO         *uint32 `json:"SSLToWBIO"`
		AlgctxToGCMKey    *uint32 `json:"AlgctxToGCMKey"`
		AlgctxToKeySched  *uint32 `json:"AlgctxToKeySched"`
		AlgctxToVAESHKey1 *uint32 `json:"AlgctxToVAESHKey1"`
		EncCtxToEncrypt   *uint32 `json:"EncCtxToEncrypt"`
		SSLToClientRandom *uint32 `json:"SSLToClientRandom"`
		BIOToNumWrite     *uint32 `json:"BIOToNumWrite"`
	} `json:"kloak_config"`
}

// readOpenSSLReferenceJSON parses one discovery result.
func readOpenSSLReferenceJSON(t *testing.T, path string) opensslReferenceJSON {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var ref opensslReferenceJSON
	if err := json.Unmarshal(data, &ref); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	return ref
}

// checkOpenSSLRow fails t where a table row differs from a discovery result,
// or the result cannot make a working row. Shared by the committed results'
// test and the nightly's check of fresh discoveries against the row kloak
// would use.
func checkOpenSSLRow(t *testing.T, entry TLSOffsets, ref opensslReferenceJSON, base, version string) {
	t.Helper()
	k := ref.KloakConfig
	if k.SSLToWRL == nil || k.WRLToEncCtx == nil || k.EncCtxToAlgctx == nil || k.AlgctxToH == nil ||
		k.SSLToVersion == nil || k.SSLToWBIO == nil || k.AlgctxToGCMKey == nil ||
		k.AlgctxToKeySched == nil || k.AlgctxToVAESHKey1 == nil || k.EncCtxToEncrypt == nil ||
		k.SSLToClientRandom == nil || k.BIOToNumWrite == nil {
		t.Fatalf("one or more offsets are null/missing in %s — re-run discovery", base)
	}

	// The data plane inverts HashKey_1 only for the AVX-512 GCM layout
	// discovery verified; anything else must keep recovery disabled.
	switch ref.VAESHKey1Status {
	case "ok":
		if *k.AlgctxToVAESHKey1 == 0 {
			t.Errorf("vaes_hkey1_status=ok but AlgctxToVAESHKey1=0 in %s", base)
		}
	case "not_applicable":
		if *k.AlgctxToVAESHKey1 != 0 {
			t.Errorf("vaes_hkey1_status=not_applicable but AlgctxToVAESHKey1=%d in %s", *k.AlgctxToVAESHKey1, base)
		}
	case "unrecognized":
		t.Errorf("%s: OpenSSL's AVX-512 GCM layout was not recognised by discovery (%s), so "+
			"HashKey_1 recovery is disabled and OpenSSL %s cannot be rewritten on AVX-512+VAES CPUs. "+
			"If upstream only moved code, update the checks in tools/openssl-offsets/extract_offsets.sh; "+
			"if the HashKey_1 precompute changed, review crypto/modes/asm/aes-gcm-avx512.pl against "+
			"gf128_halve_to_h", base, ref.VAESHKey1Reason, version)
	default:
		t.Errorf("unexpected vaes_hkey1_status %q in %s — re-run discovery", ref.VAESHKey1Status, base)
	}

	for _, f := range []struct {
		name       string
		table, ref uint32
	}{
		{"SSLToWRL", entry.SSLToWRL, *k.SSLToWRL},
		{"WRLToEncCtx", entry.WRLToEncCtx, *k.WRLToEncCtx},
		{"EncCtxToAlgctx", entry.EncCtxToAlgctx, *k.EncCtxToAlgctx},
		{"AlgctxToH", entry.AlgctxToH, *k.AlgctxToH},
		{"SSLToVersion", entry.SSLToVersion, *k.SSLToVersion},
		{"SSLToWBIO", entry.SSLToWBIO, *k.SSLToWBIO},
		{"AlgctxToGCMKey", entry.AlgctxToGCMKey, *k.AlgctxToGCMKey},
		{"AlgctxToKeySched", entry.AlgctxToKeySched, *k.AlgctxToKeySched},
		{"AlgctxToVAESHKey1", entry.AlgctxToVAESHKey1, *k.AlgctxToVAESHKey1},
		{"EncCtxToEncrypt", entry.EncCtxToEncrypt, *k.EncCtxToEncrypt},
		{"SSLToClientRandom", entry.SSLToClientRandom, *k.SSLToClientRandom},
		{"BIOToNumWrite", entry.BIOToNumWrite, *k.BIOToNumWrite},
	} {
		if f.table != f.ref {
			t.Errorf("%s mismatch: table=%d discovered=%d", f.name, f.table, f.ref)
		}
	}
}

// parseOpenSSLFixtureFilename extracts (version, arch) from an
// openssl-<version>-<arch>.json filename.
func parseOpenSSLFixtureFilename(base string) (version, arch string, ok bool) {
	stripped := strings.TrimSuffix(base, ".json")
	stripped = strings.TrimPrefix(stripped, "openssl-")
	idx := strings.LastIndex(stripped, "-")
	if idx < 0 {
		return "", "", false
	}
	return stripped[:idx], stripped[idx+1:], true
}

// TestOpenSSLOffsets_AgainstReferenceJSON is the primary CI check for OpenSSL
// offsets: every committed reference JSON in tools/openssl-offsets/results/
// has its own opensslOffsetTable row (rows are per release: a patch release
// can move a field, as 4.1.1 did) and agrees with it, and every row has its
// reference JSONs for both arches.
//
// Runs as a plain Go test — no Docker, no network. Subtests are named
// <version>-<arch> so failures pinpoint the exact cell that drifted.
func TestOpenSSLOffsets_AgainstReferenceJSON(t *testing.T) {
	pattern := filepath.Join("..", "..", "tools", "openssl-offsets", "results", "openssl-*.json")
	paths, err := filepath.Glob(pattern)
	if err != nil {
		t.Fatalf("glob %q: %v", pattern, err)
	}
	if len(paths) == 0 {
		t.Fatalf("no reference JSONs at %s", pattern)
	}

	arches := map[string]map[string]bool{}
	for _, p := range paths {
		base := filepath.Base(p)
		version, arch, ok := parseOpenSSLFixtureFilename(base)
		if !ok {
			t.Errorf("unparseable result filename: %s", base)
			continue
		}
		if arches[version] == nil {
			arches[version] = map[string]bool{}
		}
		arches[version][arch] = true
		t.Run(fmt.Sprintf("%s-%s", version, arch), func(t *testing.T) {
			ref := readOpenSSLReferenceJSON(t, p)
			if !strings.HasPrefix(ref.OpenSSLVersion, "OpenSSL "+version+" ") {
				t.Errorf("%s holds %q, not OpenSSL %s", base, ref.OpenSSLVersion, version)
			}
			entry, ok := opensslOffsetTable[version]
			if !ok {
				t.Fatalf("opensslOffsetTable has no row for OpenSSL %s — add it from %s "+
					"(tools/openssl-offsets/apply-new-versions.sh %s)", version, base, version)
			}
			checkOpenSSLRow(t, entry, ref, base, version)
		})
	}
	for v := range opensslOffsetTable {
		if !arches[v]["amd64"] || !arches[v]["arm64"] {
			t.Errorf("opensslOffsetTable row %s has no reference JSON for both arches "+
				"(tools/openssl-offsets/results/openssl-%s-{amd64,arm64}.json)", v, v)
		}
	}
}

// TestOpenSSLOffsets_Discovered checks fresh discovery results (the nightly's,
// in $KLOAK_OPENSSL_DISCOVERED) against the row kloak would use for each
// version: its own, or for a release without one, its nearest release's
// (lookupOpenSSLOffsets). A release whose layout differs from that row fails
// here, the night it comes out, instead of breaking its users' rewrites
// behind the direction gate until someone notices. Skipped without the
// variable.
func TestOpenSSLOffsets_Discovered(t *testing.T) {
	dir := os.Getenv("KLOAK_OPENSSL_DISCOVERED")
	if dir == "" {
		t.Skip("KLOAK_OPENSSL_DISCOVERED not set (the OpenSSL nightly sets it to its discovery results)")
	}
	paths, err := filepath.Glob(filepath.Join(dir, "openssl-*.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) == 0 {
		t.Fatalf("no openssl-*.json in %s", dir)
	}
	for _, p := range paths {
		base := filepath.Base(p)
		version, arch, ok := parseOpenSSLFixtureFilename(base)
		if !ok {
			t.Errorf("unparseable result filename: %s", base)
			continue
		}
		t.Run(fmt.Sprintf("%s-%s", version, arch), func(t *testing.T) {
			ref := readOpenSSLReferenceJSON(t, p)
			entry, row, ok := lookupOpenSSLOffsets(version)
			if !ok {
				t.Fatalf("OpenSSL %s is not supported: no release of its minor in opensslOffsetTable", version)
			}
			if row != version {
				t.Logf("OpenSSL %s has no row of its own: kloak uses %s's", version, row)
			}
			checkOpenSSLRow(t, entry, ref, base, version)
			if t.Failed() && row != version {
				t.Errorf("OpenSSL %s's layout differs from the row kloak uses for it (%s): add its "+
					"results and row (the nightly's watcher opens that PR; by hand: "+
					"tools/openssl-offsets/apply-new-versions.sh %s)", version, row, version)
			}
		})
	}
}

// TestLookupOpenSSLOffsets pins the rows releases get: their own, else the
// nearest release of their minor, preferring the newest one before them.
func TestLookupOpenSSLOffsets(t *testing.T) {
	for _, tt := range []struct {
		version, row string
	}{
		{"4.1.1", "4.1.1"},
		{"4.1.0", "4.1.0"},
		{"4.1.2", "4.1.1"},     // unknown patch: newest release before it
		{"4.1.2-dev", "4.1.1"}, // a suffix does not make it 4.1.2's own
		{"3.0.22", "3.0.16"},   // newer than every row of its minor
		{"3.0.13", "3.0.16"},   // older than every row (Ubuntu 24.04): the oldest after it
		{"3.5.5", "3.5.0"},     // statically linked into Node.js
		{"4.0.4", "4.0.1"},
		{"3.7.0", ""}, // a minor without rows is unsupported
		{"1.1.1w", ""},
		{"4.1", ""}, // not a release
	} {
		off, row, ok := lookupOpenSSLOffsets(tt.version)
		if ok != (tt.row != "") || row != tt.row {
			t.Errorf("lookupOpenSSLOffsets(%q) = row %q ok %v, want row %q", tt.version, row, ok, tt.row)
			continue
		}
		if ok && off != opensslOffsetTable[tt.row] {
			t.Errorf("lookupOpenSSLOffsets(%q) offsets are not row %s's", tt.version, tt.row)
		}
	}
}

// TestOpensslOffsetTable_DirectionGate checks that every row calibrates the
// data plane's direction gate (ossl_enc_ctx_encrypts, which fails closed on
// 0): EVP_CIPHER_CTX.encrypt sits after the cipher pointer (and 3.x's engine
// pointer), before algctx.
func TestOpensslOffsetTable_DirectionGate(t *testing.T) {
	for v, o := range opensslOffsetTable {
		if o.EncCtxToEncrypt == 0 {
			t.Errorf("%s: EncCtxToEncrypt not calibrated: the data plane refuses every write", v)
		}
		want := map[string]uint32{
			"3": 16, // const EVP_CIPHER *cipher; ENGINE *engine; int encrypt;
			"4": 8,  // 4.0 removed ENGINE: const EVP_CIPHER *cipher; int encrypt;
		}[strings.SplitN(v, ".", 2)[0]]
		if want != 0 && o.EncCtxToEncrypt != want {
			t.Errorf("%s: EncCtxToEncrypt = %d, want %d", v, o.EncCtxToEncrypt, want)
		}
		if o.EncCtxToEncrypt >= o.EncCtxToAlgctx {
			t.Errorf("%s: EncCtxToEncrypt %d is not before EncCtxToAlgctx %d", v, o.EncCtxToEncrypt, o.EncCtxToAlgctx)
		}
	}
}

// TestOpensslOffsetTable_GCMGate checks the invariants ossl_read_gcm_h relies
// on: every row is gated (so garbage at AlgctxToH in a non-GCM context is never
// taken for H), and HashKey_1 recovery is only enabled behind that gate.
func TestOpensslOffsetTable_GCMGate(t *testing.T) {
	for v, o := range opensslOffsetTable {
		if o.AlgctxToGCMKey == 0 || o.AlgctxToKeySched == 0 {
			t.Errorf("%s: GCM gate offsets not calibrated (AlgctxToGCMKey=%d AlgctxToKeySched=%d)",
				v, o.AlgctxToGCMKey, o.AlgctxToKeySched)
		}
		if o.AlgctxToGCMKey == o.AlgctxToH || o.AlgctxToVAESHKey1 == o.AlgctxToH {
			t.Errorf("%s: gate/HashKey_1 offset aliases the raw H field (%d)", v, o.AlgctxToH)
		}
	}
}

func TestFindVersionInData(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want string
	}{
		{
			name: "standard format",
			data: []byte("some data\x00OpenSSL 3.2.1 14 Jan 2025\x00more"),
			want: "3.2.1",
		},
		{
			name: "null terminated",
			data: []byte("OpenSSL 3.0.13\x00"),
			want: "3.0.13",
		},
		{
			name: "not present",
			data: []byte("BoringSSL something"),
			want: "",
		},
		{
			name: "partial match",
			data: []byte("OpenSSL "),
			want: "",
		},
		{
			name: "old format",
			data: []byte("OpenSSL 1.1.1w  11 Sep 2023\x00"),
			want: "1.1.1w",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := findVersionInData(tt.data)
			if got != tt.want {
				t.Errorf("findVersionInData() = %q, want %q", got, tt.want)
			}
		})
	}
}
