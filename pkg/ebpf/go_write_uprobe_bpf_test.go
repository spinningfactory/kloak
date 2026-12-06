//go:build linux

package ebpf

import (
	"crypto/tls"
	"net"
	"os"
	"testing"

	"github.com/cilium/ebpf/link"
)

// descendThenCall calls f n frames deeper than its caller, each frame the
// same small size: sweeping n moves the stack pointer f is called with in
// steps smaller than a stack check's window.
//
//go:noinline
func descendThenCall(n int, f func()) {
	if n == 0 {
		f()
		return
	}
	descendThenCall(n-1, f)
}

// TestGoTLSWriteUprobeRunsOncePerWrite checks that the crypto/tls Write
// uprobe runs once per Write, including a Write whose own stack check grows
// the goroutine's stack: runtime.morestack then restarts Write at its first
// instruction. Each Write runs on a new goroutine, called deeper and deeper
// (descendThenCall), so that for some depths Write's frame no longer fits
// the stack the goroutine started with: attached at the first instruction,
// the uprobe runs again for those (it did, doubling the verification
// counters of TestXorPathVerifiesPlaceholders and TestPrescanConfirmsSlots
// now and then, and taking a placeholder's continuation before the run whose
// references count); attached past the stack check, as production attaches
// it (goFuncBodyOffset), once.
//
// The counter is xor_conn_check, which the uprobe increments once per run
// for a non-empty write. The uprobe is scoped to this process, whose only
// crypto/tls Writes while it is attached are the test's (tests here do not
// run in parallel). Write runs on a closed connection: it returns
// net.ErrClosed, after the uprobe has run.
func TestGoTLSWriteUprobeRunsOncePerWrite(t *testing.T) {
	objs := loadTestObjects(t)
	exe, entry, body := goTLSWriteOffsets(t)
	if body == entry {
		t.Fatalf("no stack check past Write's entry at %#x", entry)
	}
	ex, err := link.OpenExecutable(exe)
	if err != nil {
		t.Fatal(err)
	}

	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	conn := tls.Client(a, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // never handshakes
	_ = conn.Close()
	payload := []byte("GET / HTTP/1.1\r\n\r\n")

	// The depths cover 128 KiB of stack in steps of descendThenCall's
	// frame: several stack sizes, whatever size a new goroutine starts with.
	const writes = 4096
	runs := func(offset uint64) uint64 {
		t.Helper()
		up, err := ex.Uprobe("", objs.BpfUprobeGoTlsWrite, &link.UprobeOptions{Address: offset, PID: os.Getpid()})
		if err != nil {
			t.Skipf("cannot attach the Go TLS uprobe: %v", err)
		}
		defer func() { _ = up.Close() }()
		before := debugCounter(t, objs, "xor_conn_check")
		for n := range writes {
			done := make(chan error)
			go descendThenCall(n, func() {
				_, err := conn.Write(payload)
				done <- err
			})
			if err := <-done; err == nil {
				t.Fatal("Write on a closed connection succeeded")
			}
		}
		return debugCounter(t, objs, "xor_conn_check") - before
	}

	// The cause: at the first instruction, some Writes run the uprobe twice.
	// Without any, the sweep did not grow a stack at Write's entry and the
	// check below would prove nothing.
	if got := runs(entry); got <= writes {
		t.Fatalf("attached at Write's entry: %d runs for %d Writes, want more (a stack grown at the entry)", got, writes)
	} else {
		t.Logf("attached at Write's entry: %d runs for %d Writes", got, writes)
	}
	if got := runs(body); got != writes {
		t.Errorf("attached past the stack check: %d runs for %d Writes, want %d", got, writes, writes)
	}
}
