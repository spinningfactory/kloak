//go:build e2e_ebpf

package e2e

import (
	"context"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// TestEBPFDistroOpenSSLClients verifies that clients on distro base images,
// using the distro's own libssl, are rewritten. Distros ship upstream's
// OpenSSL version string with their own patches, and a patch can move a
// field kloak reads: Ubuntu 24.04's 3.0.13 carries an AVX-512 GCM backport
// that moves PROV_AES_GCM_CTX.ks, and before kloak knew it every placeholder
// a client on it sent went out unchanged (the GCM gate refused every
// context). tools/openssl-offsets/distro/ checks these builds' layouts; this
// checks the rewrite end to end, with the curl each image ships.
//
// Each image's curl sends its placeholder from an init container, as in
// TestEBPFInitContainerRewrite (once a second until it comes back rewritten,
// for up to a minute).
func TestEBPFDistroOpenSSLClients(t *testing.T) {
	const (
		secretValue = "REAL-DISTRO-OPENSSL-12345"
		secretName  = "distro-openssl-secret"
	)
	echoHost := deployTLSEchoServer(t)
	createEnabledSecret(t, secretName, map[string][]byte{"api-key": []byte(secretValue)}, nil,
		map[string]string{"getkloak.io/hosts": echoHost})
	assertShadowSecret(t, secretName, map[string][]byte{"api-key": []byte(secretValue)})

	for _, tc := range []struct{ name, image string }{
		// buildpack-deps' *-curl images: the distro's base image plus its
		// curl, which links the system libssl.
		{"ubuntu-24.04", "buildpack-deps:noble-curl"}, // OpenSSL 3.0.13 + Ubuntu's AVX-512 GCM backport
		{"ubuntu-22.04", "buildpack-deps:jammy-curl"}, // 3.0.2
		{"debian-12", "buildpack-deps:bookworm-curl"}, // 3.0.x
		{"debian-13", "buildpack-deps:trixie-curl"},   // 3.5.x
		{"ubi9", "registry.access.redhat.com/ubi9/ubi:latest"},
		{"amazonlinux-2023", "amazonlinux:2023"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			podName := "distro-openssl-" + strings.ReplaceAll(tc.name, ".", "-")
			pod := initContainerClientPod(podName, tc.image, secretName+"-kloak", echoHost)
			if _, err := clientset.CoreV1().Pods(testNamespace).Create(context.Background(), pod, metav1.CreateOptions{}); err != nil {
				t.Fatalf("creating pod %s: %v", podName, err)
			}
			t.Cleanup(func() {
				_ = clientset.CoreV1().Pods(testNamespace).Delete(context.Background(), podName, metav1.DeleteOptions{})
			})
			// Image pulls included: the larger images take a while on a cold node.
			logs := waitForInitContainer(t, podName, "send", 5*time.Minute)
			if !strings.Contains(logs, secretValue) {
				t.Fatalf("%s's placeholder never came back rewritten; its log:\n%s\n=== Controller logs ===\n%s",
					tc.image, logs, controllerLogs())
			}
			t.Logf("%s: %s", tc.image, firstLineWith(logs, "rewritten on attempt"))
		})
	}
}
