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
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// e2eJWTSizes are the JWT lengths TestEBPFJWTBearer tries: about 1, 2, 4 and
// 8 KiB, as identity providers issue with many claims (groups, roles); and,
// with E2E_MAX_SECRET_LEN raised (the nightly 1 MiB job), 128 KiB, 512 KiB
// and just under 1 MiB (signJWT rounds a length up by a few bytes, and 1 MiB
// is the most a Secret holds), so that every client sends the longest
// secrets kloak takes (kloak#383).
var e2eJWTSizes = []int{1 << 10, 2 << 10, 4 << 10, 8 << 10, 128 << 10, 512 << 10, 1<<20 - 16}

// envValueMax is the longest value an environment variable can hold: Linux
// caps each string execve copies at MAX_ARG_STRLEN (32 pages), "NAME=" and
// its NUL included. A longer secret must be mounted as a file.
const envValueMax = 32*4096 - len("SECRET_ALLOWED=") - 1

// jwtExpect is what a request's token must arrive as.
type jwtExpect int

const (
	// jwtRewritten: the real token, whole, its signature verified.
	jwtRewritten jwtExpect = iota
	// jwtAsWritten: the placeholder, whole (a documented limit: kloak
	// leaves it as the application wrote it, and counts it).
	jwtAsWritten
)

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

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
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
	tokens int
	// bodySecret: the demo POSTs the allowed token as a streamed body
	// (BODY_SECRET: chunked over HTTP/1.1, DATA frames over HTTP/2), not
	// in a header, which must arrive whole: past a chunk or frame, the
	// placeholder is cut by chunk-size lines or frame headers.
	bodySecret bool
	// maxLen, with maxLenWhy: the longest token this client's writes are
	// rewritten whole for (0: any).
	maxLen    int
	maxLenWhy string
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

// Go's HTTP/1.1 client writes a header line 4 KiB at a time: a long token
// is hundreds of TLS writes, queued in the socket faster than they leave.
const queuedWritesGoHTTP1 = "TODO(kloak#383): a connection's write published while LEDGER_INBOX_SLOTS (4) earlier ones " +
	"still wait for tc loses its references (ledger_slot_lost): Go's HTTP/1.1 client writes a token past ~64 KiB as more " +
	"4 KiB writes than a new or busy connection sends at once, and the token goes out part rewritten"

// queuedWritesFramed: the same limit, met by clients whose framing cuts a
// long token into many writes: Go's HTTP/2 client writes each 16 KiB
// HEADERS / CONTINUATION or DATA frame on its own, Python requests each
// chunk's size line, data and CRLF.
const queuedWritesFramed = "TODO(kloak#383): a connection's write published while LEDGER_INBOX_SLOTS (4) earlier ones " +
	"still wait for tc loses its references (ledger_slot_lost): this client writes a token past ~64 KiB as more " +
	"frame or chunk writes than a new or busy connection sends at once, and the token goes out part rewritten"

var jwtClients = []jwtClient{
	{name: "go-http1-fresh", manifest: "demo-go/deployment.yaml", deployment: "demo-go",
		env: [][2]string{{"HTTP_VERSION", "1.1"}, {"AUTH_HEADER_ONLY", "true"}}, blockedHeader: "X-Secret-Blocked",
		maxLen: 64 << 10, maxLenWhy: queuedWritesGoHTTP1},
	{name: "go-http1-keepalive", manifest: "demo-go/deployment.yaml", deployment: "demo-go",
		env: [][2]string{{"HTTP_VERSION", "1.1"}, {"AUTH_HEADER_ONLY", "true"}, {"KEEP_ALIVE", "true"}}, blockedHeader: "X-Secret-Blocked", keepAlive: true,
		maxLen: 64 << 10, maxLenWhy: queuedWritesGoHTTP1},
	{name: "go-http2-fresh", manifest: "demo-go/deployment.yaml", deployment: "demo-go",
		env: [][2]string{{"AUTH_HEADER_ONLY", "true"}}, blockedHeader: "X-Secret-Blocked",
		maxLen: 64 << 10, maxLenWhy: queuedWritesFramed},
	{name: "go-http2-keepalive", manifest: "demo-go/deployment.yaml", deployment: "demo-go",
		env: [][2]string{{"AUTH_HEADER_ONLY", "true"}, {"KEEP_ALIVE", "true"}}, blockedHeader: "X-Secret-Blocked", keepAlive: true,
		maxLen: 64 << 10, maxLenWhy: queuedWritesFramed},
	{name: "go-http1-concurrent", manifest: "demo-go/deployment.yaml", deployment: "demo-go",
		env:           [][2]string{{"HTTP_VERSION", "1.1"}, {"AUTH_HEADER_ONLY", "true"}, {"CONCURRENCY", "8"}},
		blockedHeader: "X-Secret-Blocked", concurrent: 8, maxLen: 64 << 10, maxLenWhy: queuedWritesGoHTTP1},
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
// restricted to another host must arrive as its shadow, and so must a token
// cut by an HTTP/2 frame header (framed), counted by the data plane as
// unrewritten. Gated like the length cases
// (E2E_MAX_SECRET_LEN): past 64 KiB only in the nightly 1 MiB job.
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
					if c.maxLen > 0 && len(allowed) > c.maxLen {
						t.Skipf("a %d-byte token, past %d: %s", len(allowed), c.maxLen, c.maxLenWhy)
					}
					// Whatever number of TLS records its write takes, and
					// over HTTP/2 whatever number of frames its header block.
					runJWTClient(t, c, echoFQDN, echoPod, allowed, blocked, jwtRewritten, &key.PublicKey)
				})
			}
		})
	}
}

// e2eJWTBodySizes are the lengths TestEBPFJWTBody tries: past a chunk or an
// HTTP/2 frame (16 KiB), and the longest a Secret holds.
var e2eJWTBodySizes = []int{64<<10 - 16, 1<<20 - 16}

// jwtBodyClients stream the token as a request body (BODY_SECRET): Go over
// HTTP/1.1 (chunked, 32 KiB chunks) and HTTP/2 (DATA frames), Node (16 KiB
// req.write calls: chunked, the chunks of a fresh connection's request in
// one write) and Python requests (a generator: chunked, each chunk's size
// line, data and CRLF its own write).
var jwtBodyClients = []jwtClient{
	{name: "go-http1-chunked", manifest: "demo-go/deployment.yaml", deployment: "demo-go",
		env: [][2]string{{"HTTP_VERSION", "1.1"}, {"BODY_SECRET", "true"}}, blockedHeader: "X-Secret-Blocked", bodySecret: true,
		maxLen: 64 << 10, maxLenWhy: queuedWritesGoHTTP1},
	{name: "go-http2-data", manifest: "demo-go/deployment.yaml", deployment: "demo-go",
		env: [][2]string{{"BODY_SECRET", "true"}}, blockedHeader: "X-Secret-Blocked", bodySecret: true,
		maxLen: 64 << 10, maxLenWhy: queuedWritesFramed},
	{name: "node-chunked", manifest: "demo-js/deployment.yaml", deployment: "demo-js",
		env: [][2]string{{"BODY_SECRET", "true"}}, blockedHeader: "X-Secret-Blocked", bodySecret: true},
	{name: "python-chunked", manifest: "demo-python/deployment.yaml", deployment: "demo-python",
		env: [][2]string{{"BODY_SECRET", "true"}}, blockedHeader: "X-Secret-Blocked", bodySecret: true,
		maxLen: 64 << 10, maxLenWhy: queuedWritesFramed},
}

// TestEBPFJWTBody sends a JWT as a streamed request body (spinningfactory/
// kloak#383): a body longer than a chunk or a frame cuts the placeholder
// with chunk-size lines or HTTP/2 frame headers, which the data plane
// leaves as they are while it rewrites the placeholder's pieces around
// them. The echo logs the body's SHA-256: it must be the real token's,
// byte for byte. Gated like the length cases (E2E_MAX_SECRET_LEN): 1 MiB
// in the nightly job only.
func TestEBPFJWTBody(t *testing.T) {
	skipLongerThanSupported(t, e2eJWTBodySizes[0])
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
	for _, size := range e2eJWTBodySizes {
		allowed, blocked := signJWT(t, key, "allowed", size), signJWT(t, key, "blocked", size)
		t.Run(fmt.Sprintf("%dB", len(allowed)), func(t *testing.T) {
			skipLongerThanSupported(t, len(allowed))
			for _, c := range jwtBodyClients {
				t.Run(c.name, func(t *testing.T) {
					if c.maxLen > 0 && len(allowed) > c.maxLen {
						t.Skipf("a %d-byte token, past %d: %s", len(allowed), c.maxLen, c.maxLenWhy)
					}
					runJWTClient(t, c, echoFQDN, echoPod, allowed, blocked, jwtRewritten, &key.PublicKey)
				})
			}
		})
	}
}

// runJWTClient runs one client and checks what the echo got: the real token,
// or the token's placeholder, whole, as expect says.
func runJWTClient(t *testing.T, c jwtClient, echoFQDN, echoPod, allowed, blocked string, expect jwtExpect, pub *rsa.PublicKey) {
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
		if c.manifest == "demo-go/deployment.yaml" && max(len(allowed), len(blocked)) > envValueMax {
			toEcho := transform
			transform = func(m string) string { return demoGoSecretFiles(t, toEcho(m)) }
		}
	}
	unrewrittenBefore := dataplaneEvents(t, "unrewritten")
	logEventsDuring(t)
	if err := applyManifestTransformed(t, manifest, transform); err != nil {
		t.Fatalf("deploying %s: %v", c.deployment, err)
	}
	t.Cleanup(func() {
		_, _ = kubectl("delete", "-f", manifest, "-n", testNamespace, "--ignore-not-found", "--wait=true", "--grace-period=1")
	})
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	if err := waitForDeploymentReady(ctx, testNamespace, c.deployment); err != nil {
		t.Fatalf("%s not ready: %v", c.deployment, err)
	}

	if c.raw {
		checkJWTRawEcho(t, c, allowed, blocked, allowedShadow, blockedShadow, expect == jwtAsWritten, pub)
		checkUnrewrittenCounted(t, expect, unrewrittenBefore)
		return
	}

	realAuth, shadowAuth := sha256Hex("Bearer "+allowed), sha256Hex("Bearer "+allowedShadow)
	// token: what a line's token arrived as (its SHA-256 and length), and
	// whether it is the real one, verified.
	token := func(e echoJWTLine) (sum string, n int, valid bool) {
		a := e.Headers["Authorization"]
		return a.SHA256, a.Len, e.JWT == "valid"
	}
	if c.bodySecret {
		// The body, byte for byte: the real token's bytes are signed.
		realAuth, shadowAuth = sha256Hex(allowed), sha256Hex(allowedShadow)
		token = func(e echoJWTLine) (string, int, bool) {
			if e.Body == nil {
				return "", 0, false
			}
			return e.Body.SHA256, e.Body.Len, e.Body.SHA256 == realAuth
		}
	}
	// want: a line with the token as expected.
	want := func(e echoJWTLine) bool {
		sum, _, valid := token(e)
		switch sum {
		case realAuth:
			return expect != jwtAsWritten && valid
		case shadowAuth:
			return expect != jwtRewritten
		}
		return false
	}
	what := map[jwtExpect]string{
		jwtRewritten: "the real %d-byte JWT, whole and verified",
		jwtAsWritten: "the %d-byte JWT's placeholder, whole",
	}[expect]
	pollCtx, pollCancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer pollCancel()
	var lines []echoJWTLine
	// The echo is shared: a previous client's requests still in flight
	// (a long secret's take seconds) arrive after its pod is gone. Only
	// this client's pods' lines count.
	ips := map[string]bool{}
	for {
		if pods, err := clientset.CoreV1().Pods(testNamespace).List(context.Background(),
			metav1.ListOptions{LabelSelector: "app=" + c.deployment}); err == nil {
			for _, p := range pods.Items {
				if p.Status.PodIP != "" {
					ips[p.Status.PodIP] = true
				}
			}
		}
		out, _ := kubectl("logs", "-n", testNamespace, echoPod)
		all := strings.Split(out, "\n")
		lines = lines[:0]
		for _, l := range all[min(skipLines, len(all)):] {
			var e echoJWTLine
			if json.Unmarshal([]byte(l), &e) != nil || e.Check != "jwt" {
				continue
			}
			if host, _, err := net.SplitHostPort(e.Remote); err == nil && ips[host] {
				lines = append(lines, e)
			}
		}
		// A placeholder left as written must also be counted: requests
		// sent before kloak attached to the new process are not.
		counted := expect != jwtAsWritten || unrewrittenBefore == nil ||
			eventsTotal(dataplaneEvents(t, "unrewritten")) > eventsTotal(unrewrittenBefore)
		if jwtEchoDone(lines, want, c.keepAlive) && countMatching(lines, want) >= 3*c.concurrent && counted {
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
			if jwtEchoDone(lines, want, c.keepAlive) && !counted {
				t.Fatalf("the %d-byte JWT went out as written, but no unrewritten event was counted", len(allowed))
			}
			t.Fatalf("the echo never got %s with "+what, reqs, len(allowed))
		case <-time.After(pollInterval):
		}
	}

	wantBlocked := sha256Hex(blockedShadow)
	for _, e := range lines {
		sum, n, valid := token(e)
		switch {
		case expect == jwtAsWritten && sum == realAuth:
			t.Errorf("%s: the real JWT arrived in a write kloak does not rewrite", e.Remote)
		case sum != realAuth && sum != shadowAuth && c.bodySecret && n != len(allowed):
			// A body of another length: another subtest's token, from its
			// demo pod still sending while it terminates (the echo is
			// shared). A token patched in part keeps its length.
			t.Logf("%s: a %d-byte body, another subtest's token, arrived", e.Remote, n)
		case sum != realAuth && sum != shadowAuth && !c.bodySecret && strings.HasPrefix(e.JWT, "1 segments"):
			// No dots: a placeholder, but not this one. The secret was
			// recreated for this client, and its shadow can be replaced
			// again after the pod mounted it (the previous shadow's
			// garbage collection racing the new one's creation): the
			// file the pod rereads changes. It goes out as written.
			t.Logf("%s: a placeholder other than the shadow read at the start arrived as written", e.Remote)
		case sum != realAuth && sum != shadowAuth:
			// A token patched in part: never.
			t.Errorf("%s: the JWT arrived as neither the real value nor a placeholder (%d bytes, want %d; %s)",
				e.Remote, n, len(allowed)+len("Bearer ")*boolInt(!c.bodySecret), e.JWT)
		case sum == realAuth && !valid:
			t.Errorf("%s: the real JWT arrived, yet its signature does not verify (%s)", e.Remote, e.JWT)
		}
		if !want(e) {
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
			verified = verified || (e.JWT == "valid" && e.Headers["Authorization"].SHA256 == realAuth)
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
	n, rewritten := countMatching(lines, want), 0
	for _, e := range lines {
		if sum, _, _ := token(e); want(e) && sum == realAuth {
			rewritten++
		}
	}
	t.Logf("%d requests with "+what+", %d of them rewritten (%s)", n, len(allowed), rewritten, lines[len(lines)-1].Proto)
	checkUnrewrittenCounted(t, expect, unrewrittenBefore)
}

// checkUnrewrittenCounted checks that a token kloak must leave as written was
// counted: the data plane's unrewritten events grew since before (an
// operator alerts on them).
func checkUnrewrittenCounted(t *testing.T, expect jwtExpect, before map[string]uint64) {
	t.Helper()
	if expect != jwtAsWritten || before == nil {
		return
	}
	after := dataplaneEvents(t, "unrewritten")
	if after == nil {
		return
	}
	if eventsTotal(after) <= eventsTotal(before) {
		t.Errorf("the placeholder went out as written, but no unrewritten event was counted")
		return
	}
	t.Logf("unrewritten events counted: %v", eventsDelta(before, after))
}

// jwtEchoDone reports whether the echo got a line want accepts: in one
// request, or, for keepAlive, in two requests from one connection (the same
// client address and port).
func jwtEchoDone(lines []echoJWTLine, want func(echoJWTLine) bool, keepAlive bool) bool {
	perConn := map[string]int{}
	for _, e := range lines {
		if !want(e) {
			continue
		}
		perConn[e.Remote]++
		if !keepAlive || perConn[e.Remote] >= 2 {
			return true
		}
	}
	return false
}

func countMatching(lines []echoJWTLine, want func(echoJWTLine) bool) int {
	n := 0
	for _, e := range lines {
		if want(e) {
			n++
		}
	}
	return n
}

// demoGoSecretFiles has demo-go read its secrets from files (a Secret volume
// each, which the webhook points at the shadows) instead of environment
// variables, for a value too long for one (envValueMax).
func demoGoSecretFiles(t *testing.T, m string) string {
	t.Helper()
	for _, name := range []string{"allowed", "blocked"} {
		env := "SECRET_" + strings.ToUpper(name)
		old := "            - name: " + env + "\n" +
			"              valueFrom:\n" +
			"                secretKeyRef:\n" +
			"                  name: secret-" + name + "\n" +
			"                  key: api-key\n"
		if !strings.Contains(m, old) {
			t.Fatalf("demo-go's manifest has no %s secretKeyRef to replace", env)
		}
		m = strings.Replace(m, old, "            - name: "+env+"_FILE\n"+
			"              value: /etc/secrets/"+name+"/api-key\n", 1)
	}
	// The env list ends the container and the manifest.
	return strings.TrimRight(m, "\n") + "\n" +
		"          volumeMounts:\n" +
		"            - {name: allowed, mountPath: /etc/secrets/allowed, readOnly: true}\n" +
		"            - {name: blocked, mountPath: /etc/secrets/blocked, readOnly: true}\n" +
		"      volumes:\n" +
		"        - {name: allowed, secret: {secretName: secret-allowed}}\n" +
		"        - {name: blocked, secret: {secretName: secret-blocked}}\n"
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
		t.Errorf("the real JWT arrived in a write kloak does not rewrite")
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
			// is killed). node runs as PID 1 and ignores SIGTERM, so
			// without a short grace period each subtest waits out the
			// default 30 s.
			t.Cleanup(func() {
				_, _ = kubectl("delete", "-f", manifest, "-n", testNamespace, "--ignore-not-found", "--wait=true", "--grace-period=1")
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
