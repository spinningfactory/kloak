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
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
)

// e2eJWTSizes are the JWT lengths TestEBPFJWTBearer tries: about 1, 2, 4 and
// 8 KiB, as identity providers issue with many claims (groups, roles).
var e2eJWTSizes = []int{1 << 10, 2 << 10, 4 << 10, 8 << 10}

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
	JWT  string `json:"jwt"`
	Body *struct {
		Len    int    `json:"len"`
		SHA256 string `json:"sha256"`
	} `json:"body"`
}

// jwtClient is a demo app sending the JWT.
type jwtClient struct {
	name       string
	manifest   string // under examples/
	deployment string
	env        [][2]string // for the demos retargeted with httpEchoTargetURL, and Bun's
	// bun retargets demo-bun's fetch() client (deployment-claude.yaml) at
	// the http echo.
	bun bool
	// raw: demo-boringssl, raw TLS (ALLOWED=/BLOCKED= lines) to its own
	// echo, which returns the bytes: checked in the demo's log.
	raw bool
	// blockedHeader carries the blocked secret.
	blockedHeader string
	// tokens is how many copies of the token one write holds: from 8 KiB
	// JWTs on, a memory-BIO client's write (Node, Bun) is more than the
	// 16 KiB one TLS record carries, and is cut into several.
	tokens    int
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
	// bodyBytes: the demo POSTs a body of this many bytes ("b" each,
	// BODY_BYTES), which must arrive whole.
	bodyBytes int
	skip      string
}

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
		blockedHeader: "X-Secret-Blocked", tokens: 3},
	// Node writes the headers and a 48 KiB body in one SSL_write: OpenSSL
	// cuts it into 16 KiB records, the placeholders in the first.
	{name: "node-memory-bio-post", manifest: "demo-js/deployment.yaml", deployment: "demo-js",
		env: [][2]string{{"BODY_BYTES", "49152"}}, blockedHeader: "X-Secret-Blocked", tokens: 3, bodyBytes: 49152},
	{name: "bun-memory-bio", manifest: "demo-bun/deployment-claude.yaml", deployment: "demo-bun-claude",
		bun: true, blockedHeader: "X-Blocked-Key", tokens: 2},
	// Bun cuts the request into 16 KiB SSL_writes sent several at once: a
	// 48 KiB body makes sends of several records of one length, of writes
	// with and without placeholders, each to be placed exactly
	// (spinningfactory/kloak#383).
	{name: "bun-memory-bio-post", manifest: "demo-bun/deployment-claude.yaml", deployment: "demo-bun-claude",
		bun: true, env: [][2]string{{"BODY_BYTES", "49152"}}, blockedHeader: "X-Blocked-Key", tokens: 2, bodyBytes: 49152},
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
// and byte-exact, whatever number of TLS records its write took. A copy
// restricted to another host must arrive as its shadow. Gated like the
// length cases (E2E_MAX_SECRET_LEN).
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
					runJWTClient(t, c, echoFQDN, echoPod, allowed, blocked, &key.PublicKey)
				})
			}
		})
	}
}

// runJWTClient runs one client and checks that the echo got the real token,
// whole.
func runJWTClient(t *testing.T, c jwtClient, echoFQDN, echoPod, allowed, blocked string, pub *rsa.PublicKey) {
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
			target := `value: "` + echoFQDN + `"`
			for _, e := range c.env {
				target += "\n            - name: " + e[0] + "\n              value: \"" + e[1] + "\""
			}
			return strings.Replace(m, `value: "tls-bun-claude.$(POD_NAMESPACE).svc.cluster.local"`, target, 1)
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
		checkJWTRawEcho(t, c, allowed, blocked, blockedShadow, pub)
		return
	}

	wantAuth, what := sha256Hex("Bearer "+allowed), "the real %d-byte JWT, whole and verified"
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
		if jwtEchoDone(lines, wantAuth, c.keepAlive) && countMatching(lines, wantAuth) >= 3*c.concurrent {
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

	wantBlocked := sha256Hex(blockedShadow)
	for _, e := range lines {
		if e.Headers["Authorization"].SHA256 != wantAuth {
			continue
		}
		if c.bodyBytes > 0 && (e.Body == nil || e.Body.Len != c.bodyBytes ||
			e.Body.SHA256 != sha256Hex(strings.Repeat("b", c.bodyBytes))) {
			t.Errorf("%s: the %d-byte body did not arrive whole (%+v)", e.Remote, c.bodyBytes, e.Body)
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
	t.Logf("%d requests with "+what+" (%s)", countMatching(lines, wantAuth), len(allowed), lines[len(lines)-1].Proto)
}

// jwtEchoDone reports whether the echo got the Authorization value whose
// SHA-256 is wantAuth, a JWT whose signature verifies: in one request, or,
// for keepAlive, in two requests from one connection (the same client address
// and port).
func jwtEchoDone(lines []echoJWTLine, wantAuth string, keepAlive bool) bool {
	perConn := map[string]int{}
	for _, e := range lines {
		if e.JWT != "valid" || e.Headers["Authorization"].SHA256 != wantAuth {
			continue
		}
		perConn[e.Remote]++
		if !keepAlive || perConn[e.Remote] >= 2 {
			return true
		}
	}
	return false
}

func countMatching(lines []echoJWTLine, wantAuth string) int {
	n := 0
	for _, e := range lines {
		if e.JWT == "valid" && e.Headers["Authorization"].SHA256 == wantAuth {
			n++
		}
	}
	return n
}

// checkJWTRawEcho checks demo-boringssl's log: its echo returns the bytes it
// received, ALLOWED=<token> and BLOCKED=<token> lines.
func checkJWTRawEcho(t *testing.T, c jwtClient, allowed, blocked, blockedShadow string, pub *rsa.PublicKey) {
	t.Helper()
	want, what := allowed, "the real %d-byte JWT whole"
	pollCtx, pollCancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer pollCancel()
	out := pollDemoLogs(t, pollCtx, "app="+c.deployment, c.name,
		fmt.Sprintf("the echo never returned "+what, len(allowed)),
		func(s string) bool { return strings.Contains(s, "Echo: ALLOWED="+want+"\n") })
	// The echoed token, as it arrived, and its signature.
	i := strings.Index(out, "Echo: ALLOWED="+want+"\n") + len("Echo: ALLOWED=")
	got, _, _ := strings.Cut(out[i:], "\n")
	if err := verifyJWT(got, pub); err != nil {
		t.Errorf("the echoed JWT does not verify: %v", err)
	}
	if strings.Contains(out, blocked[len(blocked)-40:]) {
		t.Errorf("the JWT restricted to example.com was rewritten")
	}
	if !strings.Contains(out, "BLOCKED="+blockedShadow+"\n") {
		t.Errorf("the JWT restricted to example.com did not arrive as its shadow")
	}
}

// TestEBPFSecretLengthsNode is TestEBPFSecretLengths through Node (OpenSSL
// behind a memory BIO): demo-js sends the allowed value as X-Secret-Allowed
// and in Authorization, and the blocked one, in one write, to the http echo,
// which logs each header's length and SHA-256. From 16 KiB values on the
// write is cut into several TLS records. Each allowed value must arrive
// whole, the blocked one as its shadow. Cases longer than this build takes
// skip.
func TestEBPFSecretLengthsNode(t *testing.T) {
	skipLongerThanSupported(t, e2eSecretLengths[0])
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	// The echo logs the headers' digests only with a key to verify JWTs
	// with: these values are not JWTs, and are told apart by digest.
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
	echoFQDN := deployHTTPEchoServerEnv(t, []corev1.EnvVar{{Name: "VERIFY_JWT_KEY", Value: pubPEM}})
	echoPod := strings.SplitN(echoFQDN, ".", 2)[0]
	manifest := filepath.Join(repoRoot, "examples", "demo-js", "deployment.yaml")

	for _, n := range e2eSecretLengths {
		allowed, blocked := secretOfLen("SECRET", n), secretOfLen("BLOCKE", n)
		t.Run(fmt.Sprintf("%dbytes", n), func(t *testing.T) {
			skipLongerThanSupported(t, n)
			gcCtx, gcCancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer gcCancel()
			for _, s := range []string{"secret-allowed", "secret-blocked", "secret-allowed-kloak", "secret-blocked-kloak"} {
				_ = waitForSecretAbsent(gcCtx, testNamespace, s)
			}
			allowedData := map[string][]byte{"api-key": []byte(allowed)}
			blockedData := map[string][]byte{"api-key": []byte(blocked)}
			createEnabledSecret(t, "secret-allowed", allowedData, nil, map[string]string{"getkloak.io/hosts": echoFQDN})
			createEnabledSecret(t, "secret-blocked", blockedData, nil, map[string]string{"getkloak.io/hosts": "example.com"})
			assertShadowSecret(t, "secret-allowed", allowedData)
			blockedShadow := string(assertShadowSecret(t, "secret-blocked", blockedData)["api-key"])

			before, err := kubectl("logs", "-n", testNamespace, echoPod)
			if err != nil {
				t.Fatalf("echo logs: %v", err)
			}
			skipLines := strings.Count(before, "\n")
			if err := applyManifestTransformed(t, manifest, httpEchoTargetURL(echoFQDN)); err != nil {
				t.Fatalf("deploying demo-js: %v", err)
			}
			// The echo is shared by the subtests: wait for this one's
			// client pods to exit, so the next one reads only its own
			// requests (a deleted Deployment's pod keeps sending until it
			// is killed).
			t.Cleanup(func() {
				_, _ = kubectl("delete", "-f", manifest, "-n", testNamespace, "--ignore-not-found", "--wait=true")
				_, _ = kubectl("wait", "--for=delete", "pod", "-l", "app=demo-js", "-n", testNamespace, "--timeout=90s")
			})
			ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
			defer cancel()
			if err := waitForDeploymentReady(ctx, testNamespace, "demo-js"); err != nil {
				t.Fatalf("demo-js not ready: %v", err)
			}
			// And take only lines from this subtest's pods, in case an
			// earlier one outlived its cleanup.
			ipsOut, err := kubectl("get", "pods", "-l", "app=demo-js", "-n", testNamespace,
				"-o", "jsonpath={range .items[*]}{.status.podIP}{\"\\n\"}{end}")
			if err != nil {
				t.Fatalf("demo-js pod IPs: %v", err)
			}
			podIPs := map[string]bool{}
			for _, ip := range strings.Fields(ipsOut) {
				podIPs[ip] = true
			}

			wantAllowed, wantAuth := sha256Hex(allowed), sha256Hex("Bearer "+allowed)
			pollCtx, pollCancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer pollCancel()
			var got *echoJWTLine
			var lines []echoJWTLine
			for got == nil {
				out, _ := kubectl("logs", "-n", testNamespace, echoPod)
				all := strings.Split(out, "\n")
				lines = lines[:0]
				for _, l := range all[min(skipLines, len(all)):] {
					var e echoJWTLine
					if json.Unmarshal([]byte(l), &e) == nil && e.Check == "jwt" && podIPs[remoteIP(e.Remote)] {
						lines = append(lines, e)
						if e.Headers["X-Secret-Allowed"].SHA256 == wantAllowed && e.Headers["Authorization"].SHA256 == wantAuth {
							got = &e
						}
					}
				}
				if got != nil {
					break
				}
				select {
				case <-pollCtx.Done():
					demo, _ := kubectl("logs", "-n", testNamespace, "deploy/demo-js", "--tail=40")
					t.Logf("=== demo-js logs ===\n%s", clipLog(demo))
					t.Logf("=== echo lines ===\n%+v", lines)
					t.Logf("=== Controller logs ===\n%s", clipLog(controllerLogs()))
					t.Fatalf("the echo never got the %d-byte allowed value whole", n)
				case <-time.After(pollInterval):
				}
			}
			for _, e := range lines {
				if b := e.Headers["X-Secret-Blocked"]; b.SHA256 != sha256Hex(blockedShadow) {
					t.Errorf("%s: X-Secret-Blocked arrived as other than its shadow (%d bytes, want %d)", e.Remote, b.Len, len(blockedShadow))
				}
			}
		})
	}
}

// remoteIP is the address of an echo line's "ip:port" (IPv6 in brackets).
func remoteIP(remote string) string {
	if host, _, err := net.SplitHostPort(remote); err == nil {
		return host
	}
	return remote
}
