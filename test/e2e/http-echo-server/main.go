// Command kloak-http-echo is a tiny in-cluster HTTPS server used by the
// eBPF e2e suite as a hermetic replacement for httpbin.org.
//
// Why it exists: the Go demo (examples/demo-go) used to send its secret
// headers to the public https://httpbin.org/headers and read the echoed
// headers back to observe the in-kernel rewrite. That made the nightly
// "Go Versions Nightly" e2e flaky — httpbin.org routinely rate-limits or
// times out under CI load, which surfaced as spurious "uprobe path failed
// to rewrite" failures even though the BPF path was healthy. This server
// runs inside the cluster so the test never touches the public internet.
//
// It intentionally mirrors two properties of the old httpbin.org target:
//
//  1. GET /headers returns {"headers": {...request headers...}} as JSON,
//     so the demo prints (and the test greps for) the value that actually
//     hit the wire after the rewrite.
//
//  2. It serves HTTP/2 over ALPN using Go's standard library server, whose
//     HPACK decoder is strict about EOS padding (RFC 7541 §5.2). That is
//     what preserves TestEBPFHttp2HpackOverPadding as a regression guard —
//     an over-padded header block is rejected by the h2 decoder exactly as
//     the AWS ALB fronting httpbin.org used to reject it.
//
// With VERIFY_JWT_KEY set (an RSA public key, PEM), it also logs one JSON
// line per request (jwtCheck): the length and SHA-256 of the secret headers
// it received, and whether the Authorization header's bearer token is an
// RS256 JWT signed by that key. TestEBPFJWTBearer reads these lines: they
// describe what arrived, independently of what the client prints.
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"os"
	"strings"
	"time"
)

// loggedHeaders are the headers jwtCheck describes.
// X-Blocked-Key is the Bun demo's blocked secret (examples/demo-bun).
var loggedHeaders = []string{"Authorization", "X-Secret-Allowed", "X-Secret-Blocked", "X-Blocked-Key"}

// headerDigest describes a header's value without printing it.
type headerDigest struct {
	Len    int    `json:"len"`
	SHA256 string `json:"sha256"`
}

// jwtLine is the line logged per request with VERIFY_JWT_KEY set.
type jwtLine struct {
	Check   string                  `json:"check"` // always "jwt"
	Remote  string                  `json:"remote"`
	Proto   string                  `json:"proto"`
	Headers map[string]headerDigest `json:"headers"`
	JWT     string                  `json:"jwt"` // "valid", or why not
	// Body describes the request's body, when it has one (as it arrived:
	// a write that carries headers and body is rewritten whole).
	Body *headerDigest `json:"body,omitempty"`
}

// verifyRS256 checks that token is a JWT (header.claims.signature, base64url
// without padding) whose header names RS256 and whose signature is key's.
func verifyRS256(token string, key *rsa.PublicKey) error {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return fmt.Errorf("%d segments, want 3", len(parts))
	}
	hdr, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return fmt.Errorf("header: %w", err)
	}
	var h struct {
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(hdr, &h); err != nil {
		return fmt.Errorf("header: %w", err)
	}
	if h.Alg != "RS256" {
		return fmt.Errorf("alg %q, want RS256", h.Alg)
	}
	if _, err := base64.RawURLEncoding.DecodeString(parts[1]); err != nil {
		return fmt.Errorf("claims: %w", err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return fmt.Errorf("signature: %w", err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	return rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sig)
}

// jwtCheck logs what the request's secret headers carried (jwtLine).
func jwtCheck(key *rsa.PublicKey, r *http.Request) {
	line := jwtLine{Check: "jwt", Remote: r.RemoteAddr, Proto: r.Proto, Headers: map[string]headerDigest{}}
	for _, name := range loggedHeaders {
		if v := r.Header.Get(name); v != "" {
			sum := sha256.Sum256([]byte(v))
			line.Headers[name] = headerDigest{Len: len(v), SHA256: hex.EncodeToString(sum[:])}
		}
	}
	if b, err := io.ReadAll(io.LimitReader(r.Body, 1<<20)); err == nil && len(b) > 0 {
		sum := sha256.Sum256(b)
		line.Body = &headerDigest{Len: len(b), SHA256: hex.EncodeToString(sum[:])}
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	switch {
	case !ok:
		line.JWT = "no bearer token"
	default:
		if err := verifyRS256(token, key); err != nil {
			line.JWT = err.Error()
		} else {
			line.JWT = "valid"
		}
	}
	out, _ := json.Marshal(line)
	fmt.Println(string(out))
}

// jwtKey parses VERIFY_JWT_KEY (nil when unset).
func jwtKey() (*rsa.PublicKey, error) {
	v := os.Getenv("VERIFY_JWT_KEY")
	if v == "" {
		return nil, nil
	}
	block, _ := pem.Decode([]byte(v))
	if block == nil {
		return nil, errors.New("no PEM block")
	}
	k, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	rk, ok := k.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("a %T, want an RSA key", k)
	}
	return rk, nil
}

// selfSignedCert mints an ephemeral ECDSA cert. Clients (the demo and the
// kubelet readiness probe) connect with verification disabled, so the SAN
// contents don't matter — only that a valid cert/key pair is presented so
// the TLS+ALPN handshake (and therefore HTTP/2 negotiation) completes.
func selfSignedCert() tls.Certificate {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "kloak-http-echo"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		log.Fatalf("create certificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		log.Fatalf("marshal key: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		log.Fatalf("x509 keypair: %v", err)
	}
	return cert
}

func main() {
	addr := ":8443"
	if v := os.Getenv("ADDR"); v != "" {
		addr = v
	}

	key, err := jwtKey()
	if err != nil {
		log.Fatalf("VERIFY_JWT_KEY: %v", err)
	}

	mux := http.NewServeMux()

	// Readiness endpoint for the pod's HTTPS readiness probe.
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	// Everything else echoes the request headers back, httpbin-style, so the
	// caller can observe the post-rewrite wire value. Multi-valued headers are
	// joined with ", " to match httpbin's serialization.
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if key != nil {
			jwtCheck(key, r)
		}
		headers := make(map[string]string, len(r.Header))
		for k, v := range r.Header {
			headers[k] = strings.Join(v, ", ")
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"headers": headers,
			"proto":   r.Proto,
		})
	})

	srv := &http.Server{
		Addr:    addr,
		Handler: mux,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{selfSignedCert()},
			MinVersion:   tls.VersionTLS12,
		},
		ReadHeaderTimeout: 10 * time.Second,
		// The e2e sends secrets of up to 1 MiB (kloak's limit) as headers,
		// up to three copies a request: past the default 1 MiB. It also
		// sets the HTTP/2 SETTINGS_MAX_HEADER_LIST_SIZE the echo advertises.
		MaxHeaderBytes: 8 << 20,
	}

	// ListenAndServeTLS with empty cert/key paths uses TLSConfig.Certificates.
	// The stdlib server auto-configures HTTP/2 (adds "h2" to the ALPN list)
	// because TLSNextProto is nil — this is what gives us the strict HPACK
	// decoder the over-padding regression guard depends on.
	log.Printf("kloak-http-echo listening on %s (HTTP/1.1 + HTTP/2)", addr)
	log.Fatal(srv.ListenAndServeTLS("", ""))
}
