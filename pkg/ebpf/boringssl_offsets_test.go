package ebpf

import (
	"debug/elf"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// boringSSLReferenceJSON mirrors the kloak_config section emitted by
// tools/boringssl-offsets/extract_offsets.sh for a single (tag, arch) cell.
// Pointer types distinguish null (extraction failed) from 0 (valid zero offset).
type boringSSLReferenceJSON struct {
	Version     string `json:"version"`
	Arch        string `json:"arch"`
	KloakConfig struct {
		SSLToS3              *uint32 `json:"SSLToS3"`
		S3ToAEAD             *uint32 `json:"S3ToAEAD"`
		S3ToVersion          *uint32 `json:"S3ToVersion"`
		AEADToAESKey         *uint32 `json:"AEADToAESKey"`
		SSLToWBIO            *uint32 `json:"SSLToWBIO"`
		BIOToNum             *uint32 `json:"BIOToNum"`
		S3ToClientRandom     *uint32 `json:"S3ToClientRandom"`
		SSLToMaxSendFragment *uint32 `json:"SSLToMaxSendFragment"`
		S3ToWriteSequence    *uint32 `json:"S3ToWriteSequence"`
		S3ToUnreportedBytes  *uint32 `json:"S3ToUnreportedBytes"`
		S3ToPendingWrite     *uint32 `json:"S3ToPendingWrite"`
		AEADToFixedNonce     *uint32 `json:"AEADToFixedNonce"`
		SSLToServerBit       *uint32 `json:"SSLToServerBit"`
	} `json:"kloak_config"`
}

// parseBoringSSLFixtureFilename extracts (tag, arch) from a
// boringssl-<tag>-<arch>.json filename. The tag itself contains dots
// (0.YYYYMMDD.0) but no dashes, so splitting on the last dash is safe.
func parseBoringSSLFixtureFilename(base string) (tag, arch string, ok bool) {
	stripped := strings.TrimSuffix(base, ".json")
	stripped = strings.TrimPrefix(stripped, "boringssl-")
	idx := strings.LastIndex(stripped, "-")
	if idx < 0 {
		return "", "", false
	}
	return stripped[:idx], stripped[idx+1:], true
}

// TestBoringSSLOffsets_AgainstReferenceJSON is the primary CI check for
// BoringSSL offsets: every committed reference JSON in
// tools/boringssl-offsets/results/ must agree with the single "default" row in
// boringsslOffsetTable. Because BoringSSL embeds no resolvable version, kloak
// keys every build to "default"; this test therefore also enforces that the
// struct layout is stable across all tracked release tags — if a new tag
// drifts, the auto-PR that commits its JSON turns this test red, which is the
// intended drift signal.
//
// Runs as a plain Go test — no Docker, no network. Self-skips when no results
// are committed yet (e.g. before the first nightly discovery run).
func TestBoringSSLOffsets_AgainstReferenceJSON(t *testing.T) {
	pattern := filepath.Join("..", "..", "tools", "boringssl-offsets", "results", "boringssl-*.json")
	paths, err := filepath.Glob(pattern)
	if err != nil {
		t.Fatalf("glob %q: %v", pattern, err)
	}
	if len(paths) == 0 {
		t.Skipf("no reference JSONs at %s — run the boringssl-offsets workflow and commit results", pattern)
	}

	def, ok := boringsslOffsetTable["default"]
	if !ok {
		t.Fatalf("boringsslOffsetTable has no \"default\" row")
	}

	for _, p := range paths {
		base := filepath.Base(p)
		tag, arch, ok := parseBoringSSLFixtureFilename(base)
		if !ok {
			t.Errorf("unparseable result filename: %s", base)
			continue
		}
		t.Run(fmt.Sprintf("%s-%s", tag, arch), func(t *testing.T) {
			data, err := os.ReadFile(p)
			if err != nil {
				t.Fatalf("read %s: %v", p, err)
			}
			var ref boringSSLReferenceJSON
			if err := json.Unmarshal(data, &ref); err != nil {
				t.Fatalf("parse %s: %v", p, err)
			}
			if ref.KloakConfig.SSLToS3 == nil || ref.KloakConfig.S3ToAEAD == nil || ref.KloakConfig.S3ToVersion == nil ||
				ref.KloakConfig.AEADToAESKey == nil || ref.KloakConfig.SSLToWBIO == nil || ref.KloakConfig.BIOToNum == nil ||
				ref.KloakConfig.S3ToClientRandom == nil || ref.KloakConfig.SSLToMaxSendFragment == nil ||
				ref.KloakConfig.S3ToWriteSequence == nil || ref.KloakConfig.S3ToUnreportedBytes == nil || ref.KloakConfig.S3ToPendingWrite == nil ||
				ref.KloakConfig.AEADToFixedNonce == nil || ref.KloakConfig.SSLToServerBit == nil {
				t.Fatalf("one or more offsets are null/missing in %s — re-run discovery", base)
			}
			if def.SSLToS3 != *ref.KloakConfig.SSLToS3 {
				t.Errorf("SSLToS3 mismatch: table=%d ref=%d", def.SSLToS3, *ref.KloakConfig.SSLToS3)
			}
			if def.S3ToAEAD != *ref.KloakConfig.S3ToAEAD {
				t.Errorf("S3ToAEAD mismatch: table=%d ref=%d", def.S3ToAEAD, *ref.KloakConfig.S3ToAEAD)
			}
			if def.S3ToVersion != *ref.KloakConfig.S3ToVersion {
				t.Errorf("S3ToVersion mismatch: table=%d ref=%d", def.S3ToVersion, *ref.KloakConfig.S3ToVersion)
			}
			if def.AEADToAESKey != *ref.KloakConfig.AEADToAESKey {
				t.Errorf("AEADToAESKey mismatch: table=%d ref=%d", def.AEADToAESKey, *ref.KloakConfig.AEADToAESKey)
			}
			if def.SSLToWBIO != *ref.KloakConfig.SSLToWBIO {
				t.Errorf("SSLToWBIO mismatch: table=%d ref=%d", def.SSLToWBIO, *ref.KloakConfig.SSLToWBIO)
			}
			if def.BIOToNum != *ref.KloakConfig.BIOToNum {
				t.Errorf("BIOToNum mismatch: table=%d ref=%d", def.BIOToNum, *ref.KloakConfig.BIOToNum)
			}
			if def.S3ToClientRandom != *ref.KloakConfig.S3ToClientRandom {
				t.Errorf("S3ToClientRandom mismatch: table=%d ref=%d", def.S3ToClientRandom, *ref.KloakConfig.S3ToClientRandom)
			}
			if def.SSLToMaxSendFragment != *ref.KloakConfig.SSLToMaxSendFragment {
				t.Errorf("SSLToMaxSendFragment mismatch: table=%d ref=%d", def.SSLToMaxSendFragment, *ref.KloakConfig.SSLToMaxSendFragment)
			}
			if def.S3ToWriteSequence != *ref.KloakConfig.S3ToWriteSequence {
				t.Errorf("S3ToWriteSequence mismatch: table=%d ref=%d", def.S3ToWriteSequence, *ref.KloakConfig.S3ToWriteSequence)
			}
			if def.S3ToUnreportedBytes != *ref.KloakConfig.S3ToUnreportedBytes {
				t.Errorf("S3ToUnreportedBytes mismatch: table=%d ref=%d", def.S3ToUnreportedBytes, *ref.KloakConfig.S3ToUnreportedBytes)
			}
			if def.S3ToPendingWrite != *ref.KloakConfig.S3ToPendingWrite {
				t.Errorf("S3ToPendingWrite mismatch: table=%d ref=%d", def.S3ToPendingWrite, *ref.KloakConfig.S3ToPendingWrite)
			}
			if def.AEADToFixedNonce != *ref.KloakConfig.AEADToFixedNonce {
				t.Errorf("AEADToFixedNonce mismatch: table=%d ref=%d", def.AEADToFixedNonce, *ref.KloakConfig.AEADToFixedNonce)
			}
			if def.SSLToServerBit != *ref.KloakConfig.SSLToServerBit {
				t.Errorf("SSLToServerBit mismatch: table=%d ref=%d", def.SSLToServerBit, *ref.KloakConfig.SSLToServerBit)
			}
		})
	}
}

// TestBoringSSLOffsetTable_Sane guards against an empty/zeroed default row,
// which would make DetectBoringSSL silently return uncalibrated offsets.
func TestBoringSSLOffsetTable_Sane(t *testing.T) {
	def, ok := boringsslOffsetTable["default"]
	if !ok {
		t.Fatalf("boringsslOffsetTable missing \"default\" row")
	}
	if def.SSLToS3 == 0 || def.S3ToAEAD == 0 || def.S3ToVersion == 0 || def.AEADToAESKey == 0 || def.SSLToWBIO == 0 || def.BIOToNum == 0 ||
		def.S3ToClientRandom == 0 || def.SSLToMaxSendFragment == 0 ||
		def.S3ToWriteSequence == 0 || def.S3ToUnreportedBytes == 0 || def.S3ToPendingWrite == 0 ||
		def.AEADToFixedNonce == 0 || def.SSLToServerBit == 0 {
		t.Errorf("default row has a zero offset: %+v", def)
	}
}

// buildELF compiles C source src with gcc and flags into a file in dir.
func buildELF(t *testing.T, dir, name, src string, flags ...string) string {
	t.Helper()
	gcc, err := exec.LookPath("gcc")
	if err != nil {
		t.Skipf("no gcc to build test ELFs: %v", err)
	}
	c := filepath.Join(dir, name+".c")
	if err := os.WriteFile(c, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, name)
	args := append(append([]string{"-O0", "-o", out}, flags...), c)
	if b, err := exec.Command(gcc, args...).CombinedOutput(); err != nil {
		t.Fatalf("gcc %v: %v\n%s", args, err, b)
	}
	return out
}

func isBoringSSLFile(t *testing.T, path string) bool {
	t.Helper()
	f, err := elf.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	return isBoringSSL(f)
}

// TestIsBoringSSL checks BoringSSL is told by its symbols, never by text in
// the binary's data: node (OpenSSL) carries "openssl_is_boringssl" and
// "BoringSSL" in its bundled JavaScript.
func TestIsBoringSSL(t *testing.T) {
	dir := t.TempDir()
	const sslWrite = "int SSL_write(void *s, const void *b, int n) { return n; }\n"
	// The text node's .rodata holds, in a library exporting OpenSSL's
	// SSL_write.
	const nodeText = "__attribute__((used)) const char js[] = " +
		"\"openssl_is_boringssl: openSSLIsBoringSSL, BoringSSL, vendor/boringssl\";\n"
	// A BoringSSL internal (bssl::seal_record), local to the binary: in
	// .symtab only, as in Bun's profile build.
	const bsslInternal = "__attribute__((used)) static int seal(void) __asm__(\"_ZN4bssl11seal_recordEv\");\n" +
		"static int seal(void) { return 1; }\n"
	for _, tc := range []struct {
		name  string
		src   string
		flags []string
		want  bool
	}{
		{"openssl with BoringSSL text", sslWrite + nodeText, []string{"-shared", "-fPIC"}, false},
		{"exports EVP_AEAD_CTX_seal", sslWrite + "int EVP_AEAD_CTX_seal(void) { return 1; }\n", []string{"-shared", "-fPIC"}, true},
		{"exports BORINGSSL_self_test", sslWrite + "int BORINGSSL_self_test(void) { return 1; }\n", []string{"-shared", "-fPIC"}, true},
		{"static bssl internal", sslWrite + bsslInternal + "int main(void) { return 0; }\n", nil, true},
		{"static bssl internal, stripped", sslWrite + bsslInternal + nodeText + "int main(void) { return 0; }\n", []string{"-s"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := buildELF(t, dir, strings.ReplaceAll(tc.name, " ", "_"), tc.src, tc.flags...)
			if got := isBoringSSLFile(t, path); got != tc.want {
				t.Errorf("isBoringSSL = %v, want %v", got, tc.want)
			}
		})
	}
	// The host's OpenSSL.
	for _, pattern := range []string{"/usr/lib/*-linux-gnu/lib*.so.3", "/usr/lib64/lib*.so.3"} {
		libs, _ := filepath.Glob(pattern)
		for _, lib := range libs {
			if base := filepath.Base(lib); base != "libssl.so.3" && base != "libcrypto.so.3" {
				continue
			}
			if isBoringSSLFile(t, lib) {
				t.Errorf("%s (OpenSSL) taken for BoringSSL", lib)
			}
		}
	}
}

// TestIsBoringSSLRealBinaries checks the detection on real builds, the
// files under $KLOAK_TLS_DETECT_DIR/boringssl (BoringSSL: its shared
// libssl and libcrypto, Bun's profile build) and .../openssl (OpenSSL:
// node, a distro's libssl and libcrypto). CI's e2e job copies them from the
// demo images; without the variable the test is skipped.
func TestIsBoringSSLRealBinaries(t *testing.T) {
	root := os.Getenv("KLOAK_TLS_DETECT_DIR")
	if root == "" {
		t.Skip("KLOAK_TLS_DETECT_DIR not set")
	}
	for _, kind := range []string{"boringssl", "openssl"} {
		files, err := os.ReadDir(filepath.Join(root, kind))
		if err != nil || len(files) == 0 {
			t.Fatalf("no %s binaries under %s: %v", kind, root, err)
		}
		for _, e := range files {
			path := filepath.Join(root, kind, e.Name())
			t.Run(kind+"/"+e.Name(), func(t *testing.T) {
				abs, err := filepath.Abs(path)
				if err != nil {
					t.Fatal(err)
				}
				_, _, err = DetectBoringSSL(0, "/proc/self/root"+abs)
				if got, want := err == nil, kind == "boringssl"; got != want {
					t.Errorf("DetectBoringSSL: BoringSSL = %v (%v), want %v", got, err, want)
				}
				if kind == "openssl" {
					version, _, _, err := DetectOpenSSLVersion(0, "/proc/self/root"+abs)
					t.Logf("OpenSSL version %q (%v)", version, err)
				}
			})
		}
	}
}
