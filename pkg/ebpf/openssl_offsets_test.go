package ebpf

import (
	"debug/elf"
	"encoding/hex"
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
		SSLToPaddingCb    *uint32 `json:"SSLToPaddingCb"`
		SSLToBlockPadding *uint32 `json:"SSLToBlockPadding"`
		SSLToHSPadding    *uint32 `json:"SSLToHSPadding"`
		WRLToPaddingCb    *uint32 `json:"WRLToPaddingCb"`
		WRLToBlockPadding *uint32 `json:"WRLToBlockPadding"`
		WRLToHSPadding    *uint32 `json:"WRLToHSPadding"`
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
		k.SSLToClientRandom == nil || k.BIOToNumWrite == nil || k.SSLToPaddingCb == nil ||
		k.SSLToBlockPadding == nil || k.SSLToHSPadding == nil || k.WRLToPaddingCb == nil ||
		k.WRLToBlockPadding == nil || k.WRLToHSPadding == nil {
		t.Fatalf("one or more offsets are null/missing in %s — re-run discovery", base)
	}
	checkOpenSSLPaddingOffsets(t, k.SSLToPaddingCb, k.SSLToBlockPadding, k.SSLToHSPadding,
		k.WRLToPaddingCb, k.WRLToBlockPadding, k.WRLToHSPadding, *k.WRLToEncCtx, version, base)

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
		{"SSLToPaddingCb", entry.SSLToPaddingCb, *k.SSLToPaddingCb},
		{"SSLToBlockPadding", entry.SSLToBlockPadding, *k.SSLToBlockPadding},
		{"SSLToHSPadding", entry.SSLToHSPadding, *k.SSLToHSPadding},
		{"WRLToPaddingCb", entry.WRLToPaddingCb, *k.WRLToPaddingCb},
		{"WRLToBlockPadding", entry.WRLToBlockPadding, *k.WRLToBlockPadding},
		{"WRLToHSPadding", entry.WRLToHSPadding, *k.WRLToHSPadding},
	} {
		if f.table != f.ref {
			t.Errorf("%s mismatch: table=%d discovered=%d", f.name, f.table, f.ref)
		}
	}
}

// checkOpenSSLPaddingOffsets fails t unless a discovery result's TLS 1.3
// padding offsets (ossl_write_pads) cover every setting the release has: the
// SSL's callback and block padding always; hs_padding from 3.4 on
// (SSL_CTX_set_block_padding_ex), 0 (no such field) before; the write record
// layer's in the 4-hop chain (3.2+), 0 in the 3-hop one (3.0/3.1 pad from
// ssl_st). A 0 where the release has the field would leave it unchecked.
func checkOpenSSLPaddingOffsets(t *testing.T, sslCb, sslBlock, sslHS, wrlCb, wrlBlock, wrlHS *uint32,
	wrlToEncCtx uint32, version, base string) {
	t.Helper()
	maj, minor, _, ok := parseOpenSSLVersion(version)
	if !ok {
		t.Fatalf("%s: unparseable version %q", base, version)
	}
	hs := maj > 3 || minor >= 4
	if *sslCb == 0 || *sslBlock == 0 || hs != (*sslHS != 0) {
		t.Errorf("%s: SSL padding offsets cb %d, block %d, hs %d: want the callback and block padding, "+
			"and hs_padding exactly from 3.4 on", base, *sslCb, *sslBlock, *sslHS)
	}
	if wrlToEncCtx == 0 {
		if *wrlCb != 0 || *wrlBlock != 0 || *wrlHS != 0 {
			t.Errorf("%s: 3-hop chain with record layer padding offsets %d/%d/%d", base, *wrlCb, *wrlBlock, *wrlHS)
		}
		return
	}
	if *wrlCb == 0 || *wrlBlock == 0 || hs != (*wrlHS != 0) {
		t.Errorf("%s: record layer padding offsets cb %d, block %d, hs %d: want the callback and block "+
			"padding, and hs_padding exactly from 3.4 on", base, *wrlCb, *wrlBlock, *wrlHS)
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
			_, row, ok := lookupOpenSSLOffsets(version)
			if !ok {
				t.Fatalf("OpenSSL %s is not supported: no release of its minor in opensslOffsetTable", version)
			}
			if row != version {
				t.Logf("OpenSSL %s has no row of its own: kloak uses %s's", version, row)
			}
			// The discovery builds upstream OpenSSL: compare the upstream
			// row, not lookupOpenSSLOffsets' result, which merges in the
			// minor's distro layout (opensslDistroLayouts: e.g. Ubuntu's
			// 3.0.13 adds AlgctxToVAESHKey1 584, which upstream 3.0 lacks).
			checkOpenSSLRow(t, opensslOffsetTable[row], ref, base, version)
			if t.Failed() && row != version {
				t.Errorf("OpenSSL %s's layout differs from the row kloak uses for it (%s): add its "+
					"results and row (the nightly's watcher opens that PR; by hand: "+
					"tools/openssl-offsets/apply-new-versions.sh %s)", version, row, version)
			}
		})
	}
}

// newestOpenSSLRow is the newest row of maj.minor in opensslOffsetTable.
func newestOpenSSLRow(t *testing.T, maj, minor int) string {
	t.Helper()
	best := -1
	for v := range opensslOffsetTable {
		if rmaj, rmin, rpatch, ok := parseOpenSSLVersion(v); ok && rmaj == maj && rmin == minor && rpatch > best {
			best = rpatch
		}
	}
	if best < 0 {
		t.Fatalf("no row of OpenSSL %d.%d", maj, minor)
	}
	return fmt.Sprintf("%d.%d.%d", maj, minor, best)
}

// TestLookupOpenSSLOffsets pins the rows releases get: their own, else the
// nearest release of their minor, preferring the newest one before them.
// The nightly (openssl-offsets.yml) adds each new release's row, so a
// release "newer than every row" is a patch that never ships (.99), whose
// row is the newest of its minor, whatever that is by then.
func TestLookupOpenSSLOffsets(t *testing.T) {
	for _, tt := range []struct {
		version, row string
	}{
		{"4.1.1", "4.1.1"},
		{"4.1.0", "4.1.0"},
		{"4.1.1-dev", "4.1.1"}, // a suffix: its release's row
		{"3.0.16", "3.0.16"},
		{"3.0.99", newestOpenSSLRow(t, 3, 0)}, // newer than every row of its minor
		{"4.0.99", newestOpenSSLRow(t, 4, 0)},
		{"4.1.99", newestOpenSSLRow(t, 4, 1)},
		{"3.0.13", "3.0.16"}, // older than every row (Ubuntu 24.04): the oldest after it
		{"3.5.5", "3.5.0"},   // statically linked into Node.js: the newest row before it
		{"4.0.1", "4.0.1"},
		{"3.7.0", ""}, // a minor without rows is unsupported
		{"1.1.1w", ""},
		{"4.1", ""}, // not a release
	} {
		off, row, ok := lookupOpenSSLOffsets(tt.version)
		if ok != (tt.row != "") || row != tt.row {
			t.Errorf("lookupOpenSSLOffsets(%q) = row %q ok %v, want row %q", tt.version, row, ok, tt.row)
			continue
		}
		maj, minor, _, _ := parseOpenSSLVersion(tt.row)
		want := withDistroLayout(opensslOffsetTable[tt.row], maj, minor)
		if ok && off != want {
			t.Errorf("lookupOpenSSLOffsets(%q) offsets are not row %s's", tt.version, tt.row)
		}
	}

	// Distro layouts are merged into the minor's rows, never into another
	// minor's, and never replace an upstream value.
	if o, _, _ := lookupOpenSSLOffsets("3.0.13"); o.AlgctxToKeySched != 704 || o.AlgctxToKeySchedAlt != 696 ||
		o.AlgctxToVAESHKey1 != 584 {
		t.Errorf("3.0.13 (Ubuntu 24.04): ks %d alt %d hkey1 %d, want 704, 696, 584",
			o.AlgctxToKeySched, o.AlgctxToKeySchedAlt, o.AlgctxToVAESHKey1)
	}
	if o, _, _ := lookupOpenSSLOffsets("3.5.5"); o.AlgctxToKeySchedAlt != 0 {
		t.Errorf("3.5.5: AlgctxToKeySchedAlt %d, want 0 (no distro layout of 3.5)", o.AlgctxToKeySchedAlt)
	}
	for v, o := range opensslOffsetTable {
		if o.AlgctxToKeySchedAlt != 0 {
			t.Errorf("opensslOffsetTable[%q] sets AlgctxToKeySchedAlt: upstream rows hold upstream layouts "+
				"(distro ones go in opensslDistroLayouts)", v)
		}
	}
}

// osslWRLCbargSlack mirrors OSSL_WRL_CBARG_SLACK (tls_uprobe.c).
const osslWRLCbargSlack = 24

// opensslDistroResult is a distro build's discovery result
// (tools/openssl-offsets/distro/query.sh): the kloak_config of
// opensslReferenceJSON, read from the distro's own debug info.
type opensslDistroResult struct {
	opensslReferenceJSON
	Image    string            `json:"image"`
	Packages []string          `json:"packages"`
	BuildIDs map[string]string `json:"build_ids"`
	// DebugMatches says, per library, whether the debug info read is the
	// library's own build's (a distro's debug archive can lag its updates).
	DebugMatches map[string]bool `json:"debug_matches"`
	// PaddingGetter is the build's SSL_get_record_padding_callback_arg
	// (hex), and the offset of the field it returns from its DWARF.
	PaddingGetter struct {
		Code             *string `json:"code"`
		RecordPaddingArg *uint32 `json:"record_padding_arg"`
	} `json:"padding_getter"`
}

// checkOpenSSLDistroResult fails t unless the offsets kloak looks up for a
// distro build's version work on that build: every offset the data plane
// walks or reads is the build's, its key schedule is one the GCM gate accepts,
// and on a build with the AVX-512 GCM path HashKey_1 is where it reads it.
func checkOpenSSLDistroResult(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var res opensslDistroResult
	if err := json.Unmarshal(data, &res); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	fields := strings.Fields(res.OpenSSLVersion)
	if len(fields) < 2 || fields[0] != "OpenSSL" {
		t.Fatalf("%s: no OpenSSL version (%q)", path, res.OpenSSLVersion)
	}
	version := fields[1]
	off, row, ok := lookupOpenSSLOffsets(version)
	if !ok {
		t.Fatalf("%s (%s): OpenSSL %s is not supported: no release of its minor in opensslOffsetTable",
			filepath.Base(path), res.Image, version)
	}
	k := res.KloakConfig
	if k.SSLToWRL == nil || k.WRLToEncCtx == nil || k.EncCtxToAlgctx == nil || k.AlgctxToH == nil ||
		k.SSLToVersion == nil || k.SSLToWBIO == nil || k.AlgctxToGCMKey == nil ||
		k.AlgctxToKeySched == nil || k.AlgctxToVAESHKey1 == nil || k.EncCtxToEncrypt == nil ||
		k.SSLToPaddingCb == nil || k.SSLToBlockPadding == nil || k.SSLToHSPadding == nil ||
		k.WRLToPaddingCb == nil || k.WRLToBlockPadding == nil || k.WRLToHSPadding == nil {
		t.Fatalf("%s: one or more offsets are null — re-run tools/openssl-offsets/distro/discover.sh", path)
	}
	// The padding fields where the controller places them for this build:
	// from the field its SSL_get_record_padding_callback_arg loads, which
	// must be the one its DWARF says (opensslPaddingOffsets).
	g := res.PaddingGetter
	if g.Code == nil || g.RecordPaddingArg == nil {
		t.Fatalf("%s: no SSL_get_record_padding_callback_arg code or record_padding_arg offset — re-run "+
			"tools/openssl-offsets/distro/discover.sh", path)
	}
	machine := map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64}[res.Arch]
	code, err := hex.DecodeString(*g.Code)
	if err != nil {
		t.Fatalf("%s: padding getter code: %v", path, err)
	}
	arg, err := decodePaddingArgLoad(machine, code)
	if err != nil {
		t.Fatalf("%s (%s, OpenSSL %s): %v: kloak would not check this build's TLS 1.3 padding",
			filepath.Base(path), res.Image, version, err)
	}
	placed, err := applyPaddingArg(off, arg)
	if err != nil {
		t.Fatalf("%s (%s, OpenSSL %s): %v", filepath.Base(path), res.Image, version, err)
	}
	// The DWARF is checked against the code only when it is this build's:
	// a lagging debug package describes another revision, which may keep
	// the fields elsewhere (Debian 12's 3.0.22 and Ubuntu 22.04's 3.0.2
	// moved them 16 bytes past their published debug info's), and the code
	// is what runs. TODO(kloak#383): fetch the shipped revision's debug info
	// (snapshot.debian.org, Launchpad's ddebs) so every field is checked.
	ownDWARF := res.DebugMatches["libssl.so.3"]
	if !ownDWARF {
		t.Logf("%s (%s, OpenSSL %s): the debug info is another build's (%v): padding fields from the code only "+
			"(record_padding_arg at %d; the debug info's %d)", filepath.Base(path), res.Image, version,
			res.Packages, arg, *g.RecordPaddingArg)
		placed.SSLToPaddingCb, placed.SSLToBlockPadding, placed.SSLToHSPadding =
			*k.SSLToPaddingCb, *k.SSLToBlockPadding, *k.SSLToHSPadding
	} else if arg != *g.RecordPaddingArg {
		t.Fatalf("%s (%s, OpenSSL %s): the padding getter decodes to %d, record_padding_arg is at %d",
			filepath.Base(path), res.Image, version, arg, *g.RecordPaddingArg)
	}
	// The data plane places the write record layer's padding callback by
	// its cbarg, within OSSL_WRL_CBARG_SLACK bytes of the row's place
	// (ossl_wrl_padding_at): a release without a row of its own may sit
	// that far from its neighbour's.
	wrl := off
	if d := int64(*k.WRLToPaddingCb) - int64(off.WRLToPaddingCb); off.WRLToPaddingCb != 0 && d != 0 {
		if d%8 != 0 || d < -osslWRLCbargSlack || d > osslWRLCbargSlack {
			t.Errorf("%s (%s, OpenSSL %s, row %s): the write record layer's padding callback is at %d, %d bytes "+
				"from the row's: beyond what the data plane looks", filepath.Base(path), res.Image, version, row,
				*k.WRLToPaddingCb, d)
		}
		wrl.WRLToPaddingCb = *k.WRLToPaddingCb
	}
	for _, f := range []struct {
		name       string
		kloak, ref uint32
	}{
		{"SSLToWRL", off.SSLToWRL, *k.SSLToWRL},
		{"WRLToEncCtx", off.WRLToEncCtx, *k.WRLToEncCtx},
		{"EncCtxToAlgctx", off.EncCtxToAlgctx, *k.EncCtxToAlgctx},
		{"AlgctxToH", off.AlgctxToH, *k.AlgctxToH},
		{"SSLToVersion", off.SSLToVersion, *k.SSLToVersion},
		{"SSLToWBIO", off.SSLToWBIO, *k.SSLToWBIO},
		{"AlgctxToGCMKey", off.AlgctxToGCMKey, *k.AlgctxToGCMKey},
		{"EncCtxToEncrypt", off.EncCtxToEncrypt, *k.EncCtxToEncrypt},
		{"SSLToPaddingCb", placed.SSLToPaddingCb, *k.SSLToPaddingCb},
		{"SSLToBlockPadding", placed.SSLToBlockPadding, *k.SSLToBlockPadding},
		{"SSLToHSPadding", placed.SSLToHSPadding, *k.SSLToHSPadding},
		{"WRLToPaddingCb", wrl.WRLToPaddingCb, *k.WRLToPaddingCb},
		{"WRLToBlockPadding", wrl.WRLToBlockPadding, *k.WRLToBlockPadding},
		{"WRLToHSPadding", wrl.WRLToHSPadding, *k.WRLToHSPadding},
	} {
		if f.kloak != f.ref {
			t.Errorf("%s (%s, OpenSSL %s, row %s): %s is %d in the build, kloak uses %d. A distro build "+
				"that moves a chain offset or H needs rows of its own, keyed by build ID (see opensslDistroLayouts)",
				filepath.Base(path), res.Image, version, row, f.name, f.ref, f.kloak)
		}
	}
	if ks := *k.AlgctxToKeySched; ks != off.AlgctxToKeySched && ks != off.AlgctxToKeySchedAlt {
		t.Errorf("%s (%s, OpenSSL %s): the build's key schedule is at %d, the GCM gate accepts %d and %d: "+
			"add it to opensslDistroLayouts[%q]", filepath.Base(path), res.Image, version, ks,
			off.AlgctxToKeySched, off.AlgctxToKeySchedAlt, extractMajorMinor(version))
	}
	switch res.VAESHKey1Status {
	case "ok":
		if *k.AlgctxToVAESHKey1 != off.AlgctxToVAESHKey1 {
			t.Errorf("%s (%s, OpenSSL %s): the build's AVX-512 HashKey_1 is at %d, kloak reads %d: "+
				"its rewrites fail on AVX-512 + VAES CPUs", filepath.Base(path), res.Image, version,
				*k.AlgctxToVAESHKey1, off.AlgctxToVAESHKey1)
		}
	case "not_applicable":
	default:
		t.Errorf("%s: unexpected vaes_hkey1_status %q", path, res.VAESHKey1Status)
	}
}

// TestOpenSSLDistroResults checks the committed distro results
// (tools/openssl-offsets/results/distro/, from tools/openssl-offsets/distro/)
// against the offsets kloak looks up for their versions, and that every
// opensslDistroLayouts entry is one of those builds' layouts.
func TestOpenSSLDistroResults(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("..", "..", "tools", "openssl-offsets", "results", "distro", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) == 0 {
		t.Fatal("no distro results in tools/openssl-offsets/results/distro")
	}
	usedKS, usedHKey1 := map[string]bool{}, map[string]bool{}
	for _, p := range paths {
		t.Run(strings.TrimSuffix(filepath.Base(p), ".json"), func(t *testing.T) {
			checkOpenSSLDistroResult(t, p)
			res := readOpenSSLReferenceJSON(t, p)
			mm := extractMajorMinor(strings.Fields(res.OpenSSLVersion)[1])
			if d, ok := opensslDistroLayouts[mm]; ok {
				usedKS[mm] = usedKS[mm] || *res.KloakConfig.AlgctxToKeySched == d.AlgctxToKeySchedAlt
				usedHKey1[mm] = usedHKey1[mm] || *res.KloakConfig.AlgctxToVAESHKey1 == d.AlgctxToVAESHKey1
			}
		})
	}
	for mm, d := range opensslDistroLayouts {
		if d.AlgctxToKeySchedAlt != 0 && !usedKS[mm] {
			t.Errorf("opensslDistroLayouts[%q].AlgctxToKeySchedAlt %d is no committed distro build's", mm, d.AlgctxToKeySchedAlt)
		}
		if d.AlgctxToVAESHKey1 != 0 && !usedHKey1[mm] {
			t.Errorf("opensslDistroLayouts[%q].AlgctxToVAESHKey1 %d is no committed distro build's", mm, d.AlgctxToVAESHKey1)
		}
	}
}

// TestOpenSSLOffsets_DistroDiscovered checks fresh distro results (the
// nightly's, in $KLOAK_OPENSSL_DISTRO_DISCOVERED) the same way: a distro
// update that moves a field fails the night it ships. Skipped without it.
func TestOpenSSLOffsets_DistroDiscovered(t *testing.T) {
	dir := os.Getenv("KLOAK_OPENSSL_DISTRO_DISCOVERED")
	if dir == "" {
		t.Skip("KLOAK_OPENSSL_DISTRO_DISCOVERED not set (the OpenSSL nightly sets it to its distro results)")
	}
	paths, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) == 0 {
		t.Fatalf("no distro results in %s", dir)
	}
	for _, p := range paths {
		t.Run(strings.TrimSuffix(filepath.Base(p), ".json"), func(t *testing.T) {
			checkOpenSSLDistroResult(t, p)
		})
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
