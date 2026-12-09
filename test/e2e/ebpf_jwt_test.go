//go:build e2e_ebpf

package e2e

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
)

// e2eJWTSizes are the JWT lengths TestEBPFJWTBearer tries: about 1, 2, 4 and
// 8 KiB, as identity providers issue with many claims (groups, roles).
var e2eJWTSizes = []int{1 << 10, 2 << 10, 4 << 10, 8 << 10}

// tlsRecordPlaintext is the most plaintext one TLS record carries.
const tlsRecordPlaintext = 16 << 10

// signJWT returns an RS256 JWT signed by key, as issued (three base64url
// segments without padding, joined by dots), of about n bytes: its claims
// are padded with a "pad" claim.
func signJWT(t *testing.T, key *rsa.PrivateKey, subject string, n int) string {
	t.Helper()
	enc := base64.RawURLEncoding
	header := enc.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	sign := func(pad string) string {
		claims, err := json.Marshal(map[string]any{
			"iss": "https://issuer.kloak.test", "sub": subject, "aud": "kloak-e2e",
			"iat": 1767225600, "exp": 4102444800, "pad": pad,
		})
		if err != nil {
			t.Fatal(err)
		}
		signing := header + "." + enc.EncodeToString(claims)
		digest := sha256.Sum256([]byte(signing))
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		return signing + "." + enc.EncodeToString(sig)
	}
	// The pad's characters vary, like real claims (a uniform one would be
	// too sparse in HPACK Huffman bits for a same-length shadow).
	const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	padOf := func(k int) string {
		b := make([]byte, k)
		for i := range b {
			b[i] = chars[(i*7+i/11)%len(chars)]
		}
		return string(b)
	}
	// Base64 makes 4 characters of 3 bytes: grow the pad by 3/4 of what
	// is missing (at least one byte) until the token is n bytes or more.
	k, tok := 0, sign("")
	for len(tok) < n {
		k += max(1, (n-len(tok))*3/4)
		tok = sign(padOf(k))
	}
	return tok
}

// verifyJWT checks token's RS256 signature with pub.
func verifyJWT(token string, pub *rsa.PublicKey) error {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return fmt.Errorf("%d segments", len(parts))
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return err
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	return rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig)
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// echoJWTLine is a line the http echo logs with VERIFY_JWT_KEY set.
type echoJWTLine struct {
	Check   string `json:"check"`
	Remote  string `json:"remote"`
	Proto   string `json:"proto"`
	Headers map[string]struct {
		Len    int    `json:"len"`
		SHA256 string `json:"sha256"`
	} `json:"headers"`
	JWT string `json:"jwt"`
}

// jwtClient is a demo app sending the JWT.
type jwtClient struct {
	name       string
	manifest   string // under examples/
	deployment string
	env        [][2]string // for the demos retargeted with httpEchoTargetURL
	// bun retargets demo-bun's fetch() client (deployment-claude.yaml) at
	// the http echo.
	bun bool
	// raw: demo-boringssl, raw TLS (ALLOWED=/BLOCKED= lines) to its own
	// echo, which returns the bytes: checked in the demo's log.
	raw bool
	// blockedHeader carries the blocked secret.
	blockedHeader string
	// tokens is how many copies of the token one write holds.
	tokens int
	// oneRecord: why this client's writes are rewritten only within one TLS
	// record (empty: in any number). A longer write must go out as written:
	// the placeholder whole, never the real value or a mix.
	oneRecord string
	keepAlive bool
	// concurrent: the demo sends this many requests at once, each on its
	// own connection (CONCURRENCY): each write's references must be
	// published on its own connection (kloak#383). Done after 3 rounds'
	// worth, and then no request after the first verified one may have
	// arrived as its placeholder (a lost rewrite), and none may have failed
	// in the demo (a rewrite on the wrong connection breaks its record's
	// tag). The requests before it can go out as written: the Go offsets
	// are pushed once the controller finds the process, which the first
	// round can beat (TODO(kloak#383): push them when NRI prepares the
	// container).
	concurrent int
	skip       string
}

// The clients whose writes are rewritten within one TLS record only.
const oneRecordMemoryBIO = "TODO(kloak#383): a memory-BIO write is rewritten only within one TLS record"

var jwtClients = []jwtClient{
	{name: "go-http1-fresh", manifest: "demo-go/deployment.yaml", deployment: "demo-go",
		env: [][2]string{{"HTTP_VERSION", "1.1"}, {"AUTH_HEADER_ONLY", "true"}}, blockedHeader: "X-Secret-Blocked"},
	{name: "go-http1-keepalive", manifest: "demo-go/deployment.yaml", deployment: "demo-go",
		env: [][2]string{{"HTTP_VERSION", "1.1"}, {"AUTH_HEADER_ONLY", "true"}, {"KEEP_ALIVE", "true"}}, blockedHeader: "X-Secret-Blocked", keepAlive: true},
	{name: "go-http2-fresh", manifest: "demo-go/deployment.yaml", deployment: "demo-go",
		env: [][2]string{{"AUTH_HEADER_ONLY", "true"}}, blockedHeader: "X-Secret-Blocked"},
	{name: "go-http2-keepalive", manifest: "demo-go/deployment.yaml", deployment: "demo-go",
		env: [][2]string{{"AUTH_HEADER_ONLY", "true"}, {"KEEP_ALIVE", "true"}}, blockedHeader: "X-Secret-Blocked", keepAlive: true},
	{name: "go-http1-concurrent", manifest: "demo-go/deployment.yaml", deployment: "demo-go",
		env:           [][2]string{{"HTTP_VERSION", "1.1"}, {"AUTH_HEADER_ONLY", "true"}, {"CONCURRENCY", "8"}},
		blockedHeader: "X-Secret-Blocked", concurrent: 8},
	{name: "python-openssl", manifest: "demo-python/deployment.yaml", deployment: "demo-python",
		blockedHeader: "X-Secret-Blocked"},
	{name: "node-memory-bio", manifest: "demo-js/deployment.yaml", deployment: "demo-js",
		blockedHeader: "X-Secret-Blocked", tokens: 3, oneRecord: oneRecordMemoryBIO},
	{name: "bun-memory-bio", manifest: "demo-bun/deployment-claude.yaml", deployment: "demo-bun-claude",
		bun: true, blockedHeader: "X-Blocked-Key", tokens: 2, oneRecord: oneRecordMemoryBIO},
	{name: "boringssl", manifest: "demo-boringssl/deployment.yaml", deployment: "demo-boringssl", raw: true,
		tokens: 2},
	{name: "go-boringcrypto", skip: "Go built with GOEXPERIMENT=boringcrypto is not supported (no GHASH key extraction; " +
		"the go-boringssl case of TestEBPFSecretRewrite skips for the same reason)"},
}

// TestEBPFJWTBearer sends real RS256 JWTs of about 1 to 8 KiB, stored as
// kloak secrets, as "Authorization: Bearer <jwt>" from each demo app:
// Go net/http over HTTP/1.1 (its 4 KiB write buffer cuts the header line
// across TLS writes) and HTTP/2 (HPACK Huffman), on fresh and kept-alive
// connections; Python (OpenSSL), Node (OpenSSL, memory BIO), Bun (BoringSSL,
// memory BIO) and a BoringSSL C client (raw TLS: the token as a line). The
// http echo verifies each token's signature with the test's public key and
// logs its length and SHA-256 (VERIFY_JWT_KEY): the real token arrived whole
// and byte-exact. A copy restricted to another host must arrive as its
// shadow, and so must a token in a write longer than a client rewrites
// (oneRecord). Gated like the length cases (E2E_MAX_SECRET_LEN).
func TestEBPFJWTBearer(t *testing.T) {
	skipLongerThanSupported(t, e2eJWTSizes[0])
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
	echoFQDN := deployHTTPEchoServerEnv(t, []corev1.EnvVar{{Name: "VERIFY_JWT_KEY", Value: pubPEM}})
	echoPod := strings.SplitN(echoFQDN, ".", 2)[0]

	for _, size := range e2eJWTSizes {
		allowed := signJWT(t, key, "allowed", size)
		blocked := signJWT(t, key, "blocked", size)
		if err := verifyJWT(allowed, &key.PublicKey); err != nil {
			t.Fatalf("fixture: %v", err)
		}
		t.Run(fmt.Sprintf("%dB", len(allowed)), func(t *testing.T) {
			skipLongerThanSupported(t, len(allowed))
			for _, c := range jwtClients {
				t.Run(c.name, func(t *testing.T) {
					if c.skip != "" {
						t.Skip(c.skip)
					}
					// One write carries the request's copies of the token.
					asWritten := false
					if w := c.tokens*len(allowed) + 512; c.oneRecord != "" && w > tlsRecordPlaintext {
						t.Logf("a write of ~%d bytes, more than one TLS record: the token must go out as written (%s)", w, c.oneRecord)
						asWritten = true
					}
					runJWTClient(t, c, echoFQDN, echoPod, allowed, blocked, asWritten, &key.PublicKey)
				})
			}
		})
	}
}

// runJWTClient runs one client and checks what the echo got: the real token,
// or with asWritten the token's placeholder, whole.
func runJWTClient(t *testing.T, c jwtClient, echoFQDN, echoPod, allowed, blocked string, asWritten bool, pub *rsa.PublicKey) {
	gcCtx, gcCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer gcCancel()
	for _, n := range []string{"secret-allowed", "secret-blocked", "secret-allowed-kloak", "secret-blocked-kloak"} {
		_ = waitForSecretAbsent(gcCtx, testNamespace, n)
	}
	host := echoFQDN
	if c.raw {
		host = "tls-boring." + testNamespace + ".svc.cluster.local"
	}
	allowedData := map[string][]byte{"api-key": []byte(allowed)}
	blockedData := map[string][]byte{"api-key": []byte(blocked)}
	createEnabledSecret(t, "secret-allowed", allowedData, nil, map[string]string{"getkloak.io/hosts": host})
	createEnabledSecret(t, "secret-blocked", blockedData, nil, map[string]string{"getkloak.io/hosts": "example.com"})
	allowedShadow := string(assertShadowSecret(t, "secret-allowed", allowedData)["api-key"])
	blockedShadow := string(assertShadowSecret(t, "secret-blocked", blockedData)["api-key"])

	// The echo's lines from before this client are another client's.
	before, err := kubectl("logs", "-n", testNamespace, echoPod)
	if err != nil {
		t.Fatalf("echo logs: %v", err)
	}
	skipLines := strings.Count(before, "\n")

	manifest := filepath.Join(repoRoot, "examples", c.manifest)
	var transform func(string) string
	switch {
	case c.bun:
		transform = func(m string) string {
			return strings.Replace(m, `value: "tls-bun-claude.$(POD_NAMESPACE).svc.cluster.local"`,
				`value: "`+echoFQDN+`"`, 1)
		}
	case !c.raw:
		transform = httpEchoTargetURL(echoFQDN, c.env...)
	}
	if err := applyManifestTransformed(t, manifest, transform); err != nil {
		t.Fatalf("deploying %s: %v", c.deployment, err)
	}
	t.Cleanup(func() {
		_, _ = kubectl("delete", "-f", manifest, "-n", testNamespace, "--ignore-not-found", "--wait=true")
	})
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	if err := waitForDeploymentReady(ctx, testNamespace, c.deployment); err != nil {
		t.Fatalf("%s not ready: %v", c.deployment, err)
	}

	if c.raw {
		checkJWTRawEcho(t, c, allowed, blocked, allowedShadow, blockedShadow, asWritten, pub)
		return
	}

	wantAuth, what := sha256Hex("Bearer "+allowed), "the real %d-byte JWT, whole and verified"
	if asWritten {
		wantAuth, what = sha256Hex("Bearer "+allowedShadow), "the %d-byte JWT's placeholder, whole"
	}
	pollCtx, pollCancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer pollCancel()
	var lines []echoJWTLine
	for {
		out, _ := kubectl("logs", "-n", testNamespace, echoPod)
		all := strings.Split(out, "\n")
		lines = lines[:0]
		for _, l := range all[min(skipLines, len(all)):] {
			var e echoJWTLine
			if json.Unmarshal([]byte(l), &e) == nil && e.Check == "jwt" {
				lines = append(lines, e)
			}
		}
		if jwtEchoDone(lines, wantAuth, c.keepAlive, !asWritten) && countMatching(lines, wantAuth, !asWritten) >= 3*c.concurrent {
			break
		}
		select {
		case <-pollCtx.Done():
			demo, _ := kubectl("logs", "-n", testNamespace, "deploy/"+c.deployment, "--tail=40")
			t.Logf("=== %s logs ===\n%s", c.deployment, clipLog(demo))
			t.Logf("=== echo lines ===\n%+v", lines)
			t.Logf("=== Controller logs ===\n%s", clipLog(controllerLogs()))
			reqs := "a request"
			if c.keepAlive {
				reqs = "two requests on one connection"
			}
			t.Fatalf("the echo never got %s with "+what, reqs, len(allowed))
		case <-time.After(pollInterval):
		}
	}

	wantBlocked, realAuth := sha256Hex(blockedShadow), sha256Hex("Bearer "+allowed)
	for _, e := range lines {
		if asWritten && e.Headers["Authorization"].SHA256 == realAuth {
			t.Errorf("%s: the real JWT arrived in a write kloak does not rewrite (%s)", e.Remote, c.oneRecord)
		}
		if e.Headers["Authorization"].SHA256 != wantAuth {
			continue
		}
		b, ok := e.Headers[c.blockedHeader]
		switch {
		case !ok:
			t.Errorf("%s: no %s header", e.Remote, c.blockedHeader)
		case b.SHA256 == sha256Hex(blocked):
			t.Errorf("%s: the JWT restricted to example.com was rewritten towards %s", e.Remote, echoFQDN)
		case b.SHA256 != wantBlocked:
			t.Errorf("%s: %s arrived as neither the shadow nor the real value (%d bytes, want %d)",
				e.Remote, c.blockedHeader, b.Len, len(blockedShadow))
		}
	}
	if c.concurrent > 0 {
		shadowAuth := sha256Hex("Bearer " + allowedShadow)
		lost, verified := 0, false
		for i, e := range lines {
			verified = verified || (e.JWT == "valid" && e.Headers["Authorization"].SHA256 == wantAuth)
			if !verified {
				continue
			}
			if e.Headers["Authorization"].SHA256 == shadowAuth {
				t.Errorf("%s (request %d of %d): a concurrent request's JWT arrived as its placeholder", e.Remote, i+1, len(lines))
				lost++
			}
		}
		if lost > 0 {
			t.Logf("=== Controller logs ===\n%s", clipLog(controllerLogs()))
		}
		if demo, err := kubectl("logs", "-n", testNamespace, "deploy/"+c.deployment); err == nil && strings.Contains(demo, "Error:") {
			t.Errorf("concurrent requests failed in %s:\n%s", c.deployment, clipLog(demo))
		}
	}
	t.Logf("%d requests with "+what+" (%s)", countMatching(lines, wantAuth, !asWritten), len(allowed), lines[len(lines)-1].Proto)
}

// jwtEchoDone reports whether the echo got the Authorization value whose
// SHA-256 is wantAuth (with valid, a JWT whose signature verifies): in one
// request, or, for keepAlive, in two requests from one connection (the same
// client address and port).
func jwtEchoDone(lines []echoJWTLine, wantAuth string, keepAlive, valid bool) bool {
	perConn := map[string]int{}
	for _, e := range lines {
		if (valid && e.JWT != "valid") || e.Headers["Authorization"].SHA256 != wantAuth {
			continue
		}
		perConn[e.Remote]++
		if !keepAlive || perConn[e.Remote] >= 2 {
			return true
		}
	}
	return false
}

func countMatching(lines []echoJWTLine, wantAuth string, valid bool) int {
	n := 0
	for _, e := range lines {
		if (!valid || e.JWT == "valid") && e.Headers["Authorization"].SHA256 == wantAuth {
			n++
		}
	}
	return n
}

// checkJWTRawEcho checks demo-boringssl's log: its echo returns the bytes it
// received, ALLOWED=<token> and BLOCKED=<token> lines. With asWritten the
// allowed token must come back as its placeholder, whole.
func checkJWTRawEcho(t *testing.T, c jwtClient, allowed, blocked, allowedShadow, blockedShadow string, asWritten bool, pub *rsa.PublicKey) {
	t.Helper()
	want, what := allowed, "the real %d-byte JWT whole"
	if asWritten {
		want, what = allowedShadow, "the %d-byte JWT's placeholder whole"
	}
	pollCtx, pollCancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer pollCancel()
	out := pollDemoLogs(t, pollCtx, "app="+c.deployment, c.name,
		fmt.Sprintf("the echo never returned "+what, len(allowed)),
		func(s string) bool { return strings.Contains(s, "Echo: ALLOWED="+want+"\n") })
	// The two tokens differ in their claims' end and signature only.
	if asWritten && strings.Contains(out, allowed[len(allowed)-40:]) {
		t.Errorf("the real JWT arrived in a write kloak does not rewrite (%s)", c.oneRecord)
	}
	if !asWritten {
		// The echoed token, as it arrived, and its signature.
		i := strings.Index(out, "Echo: ALLOWED="+want+"\n") + len("Echo: ALLOWED=")
		got, _, _ := strings.Cut(out[i:], "\n")
		if err := verifyJWT(got, pub); err != nil {
			t.Errorf("the echoed JWT does not verify: %v", err)
		}
	}
	if strings.Contains(out, blocked[len(blocked)-40:]) {
		t.Errorf("the JWT restricted to example.com was rewritten")
	}
	if !strings.Contains(out, "BLOCKED="+blockedShadow+"\n") {
		t.Errorf("the JWT restricted to example.com did not arrive as its shadow")
	}
}
