package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// loadSecret reads the secret value, preferring a direct env-var injection
// (envVar) over a file path read from fileEnvVar. The direct-env path is
// what the kloak webhook covers via `env[].valueFrom.secretKeyRef`
// rewriting (issue #96); the file path is the older volume-mount model.
// Keeping both lets the demo exercise either injection method without
// any code change — only the deployment manifest decides.
func loadSecret(envVar, fileEnvVar, defaultValue string) string {
	if val := os.Getenv(envVar); val != "" {
		log.Printf("Loaded secret from env var %s", envVar)
		return val
	}
	filePath := os.Getenv(fileEnvVar)
	if filePath != "" {
		content, err := os.ReadFile(filePath)
		if err == nil {
			log.Printf("Loaded secret from %s", filePath)
			return strings.TrimSpace(string(content))
		}
	}
	return defaultValue
}

func main() {
	// Load secrets. demo-go's deployment.yaml injects via
	// `env[].valueFrom.secretKeyRef` (env-var path), which exercises
	// the webhook's env rewriting plus the eBPF wire rewrite. Other
	// demos (demo-python, demo-js) still use the volume-mount path.
	keyAllowed := loadSecret("SECRET_ALLOWED", "SECRET_ALLOWED_FILE", "")
	keyBlocked := loadSecret("SECRET_BLOCKED", "SECRET_BLOCKED_FILE", "")
	// Optional: also send the allowed secret followed by this text, in an
	// X-Secret-Suffixed header, to show that text after a placeholder in
	// the same header value arrives intact.
	allowedSuffix := os.Getenv("SECRET_ALLOWED_SUFFIX")
	// Optional: send the allowed secret only as the Authorization bearer
	// token, not also as X-Secret-Allowed: a long token (a JWT) and the
	// blocked secret then still fit one HTTP/2 HEADERS frame (16 KiB).
	authOnly := os.Getenv("AUTH_HEADER_ONLY") == "true"
	// Optional, test-only: POST the allowed secret as the request body,
	// streamed (no Content-Length: chunked over HTTP/1.1, DATA frames over
	// HTTP/2), and not in a header. The e2e suite checks that a long
	// secret cut by the chunk-size lines or frame headers arrives whole.
	bodySecret := os.Getenv("BODY_SECRET") == "true"

	targetURL := os.Getenv("TARGET_URL")
	if targetURL == "" {
		targetURL = "https://httpbin.org/headers"
	}

	intervalStr := os.Getenv("REQUEST_INTERVAL")
	interval := 10 * time.Second
	if intervalStr != "" {
		if d, err := time.ParseDuration(intervalStr + "s"); err == nil {
			interval = d
		}
	}

	fmt.Println(strings.Repeat("=", 60))
	fmt.Println("Kloak Demo (Go): Host Restriction Feature")
	fmt.Println(strings.Repeat("=", 60))
	fmt.Printf("Target URL: %s\n\n", targetURL)
	fmt.Println("Secrets (as seen by the app - these are UUIDs if Kloak is working):")
	fmt.Printf("  Secret Allowed (httpbin.org): %s...\n", limitLen(keyAllowed, 30))
	fmt.Printf("  Secret Blocked (example.com): %s...\n\n", limitLen(keyBlocked, 30))
	fmt.Println("Expected behavior:")
	fmt.Println("  - X-Secret-Allowed: Should show ORIGINAL value in response")
	fmt.Println("  - X-Secret-Blocked: Should show UUID in response (not replaced)")
	fmt.Println(strings.Repeat("=", 60))

	// Disable HTTP keep-alive so every request opens a fresh TLS connection.
	// Kloak captures the GCM key (H) at the connection's cipher init; if the
	// uprobe attaches *after* a long-lived keep-alive connection is already
	// established, that connection is never instrumented and every subsequent
	// reused request misses the rewrite permanently (a primary e2e flake). A
	// fresh connection per request means a late attach is picked up on the very
	// next request instead. ForceAttemptHTTP2 keeps the h2 path the HPACK test
	// exercises.
	//
	// KEEP_ALIVE=true sends two requests per round on one connection
	// instead (the second on a kept-alive connection), then closes it, so a
	// connection opened before the attach is not kept. HTTP_VERSION=1.1
	// keeps the client on HTTP/1.1 (its 4 KiB write buffer then cuts a
	// long header line across TLS writes).
	keepAlive := os.Getenv("KEEP_ALIVE") == "true"
	transport := &http.Transport{
		DisableKeepAlives: !keepAlive,
		ForceAttemptHTTP2: true,
	}
	if os.Getenv("HTTP_VERSION") == "1.1" {
		transport.ForceAttemptHTTP2 = false
		// A non-nil, empty TLSNextProto turns HTTP/2 off.
		transport.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	}
	// INSECURE_SKIP_VERIFY is opt-in and defaults off, so the standalone/
	// human demo against a real endpoint (httpbin.org) keeps full cert
	// verification. The e2e suite sets it to "true" because it retargets
	// this demo at an in-cluster echo server that presents a self-signed
	// cert — a test-only concession, never enabled by default.
	if os.Getenv("INSECURE_SKIP_VERIFY") == "true" {
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: transport,
	}

	// CONCURRENCY=N sends N requests at once each round, each on its own
	// connection (with keep-alive off), from goroutines on several threads:
	// the e2e case for writes of one process interleaving across
	// connections.
	concurrency := 1
	if n, err := strconv.Atoi(os.Getenv("CONCURRENCY")); err == nil && n > 1 {
		concurrency = n
	}

	var requestCount atomic.Int64
	send := func() {
		fmt.Printf("\n--- Request #%d ---\n", requestCount.Add(1))

		method, reqBody := "GET", io.Reader(nil)
		if bodySecret {
			// A plain io.Reader (no WriteTo, no length): net/http copies
			// it 32 KiB at a time, as an application streaming a body.
			method, reqBody = "POST", struct{ io.Reader }{strings.NewReader(keyAllowed)}
		}
		req, err := http.NewRequest(method, targetURL, reqBody)
		if err != nil {
			log.Printf("Error creating request: %v", err)
			return
		}

		if !authOnly && !bodySecret {
			req.Header.Set("X-Secret-Allowed", keyAllowed)
		}
		req.Header.Set("X-Secret-Blocked", keyBlocked)
		if !bodySecret {
			req.Header.Set("Authorization", fmt.Sprintf("Bearer %s", keyAllowed))
		}
		if allowedSuffix != "" {
			req.Header.Set("X-Secret-Suffixed", keyAllowed+allowedSuffix)
		}

		resp, err := client.Do(req)
		if err != nil {
			log.Printf("Error: %v", err)
			return
		}
		fmt.Printf("Status: %s\n", resp.Status)
		fmt.Println("Response headers echoed back by httpbin:")
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		// The whole echo: the e2e length cases look for the whole
		// value of secrets of up to 64 KiB in it.
		fmt.Println(string(body))
	}
	// Optional: send this many rounds, then exit (a one-shot client: a Job,
	// an init container). 0, the default, sends forever.
	rounds, _ := strconv.Atoi(os.Getenv("REQUEST_COUNT"))
	for round := 1; ; round++ {
		if concurrency > 1 {
			var wg sync.WaitGroup
			for i := 0; i < concurrency; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					send()
				}()
			}
			wg.Wait()
		} else {
			send()
		}
		if keepAlive {
			send()
			transport.CloseIdleConnections()
		}
		if rounds > 0 && round >= rounds {
			return
		}

		fmt.Printf("\nWaiting %v before next request...\n", interval)
		time.Sleep(interval)
	}
}

func limitLen(s string, max int) string {
	if len(s) > max {
		return s[:max]
	}
	return s
}
