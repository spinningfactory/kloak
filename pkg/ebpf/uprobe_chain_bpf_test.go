//go:build linux

package ebpf

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// The uprobe chain's state (kloak#383): a uprobe program runs
// migrate-disabled but preemptible, so a task preempted between (or in) the
// chain's programs can find another task's state in a per-CPU map when it
// resumes on the same CPU. TestUprobeChainPerThread makes that happen and
// checks that every write's staged entry is its own.

const chainWriterEnv = "KLOAK_TEST_CHAIN_WRITER"

// TestUprobeChainWriterChild is the writer process of TestUprobeChainPerThread
// (the test binary run again with chainWriterEnv set): it pins itself to a
// CPU, connects to the server, says READY, and on GO writes its payload in a
// loop for the given time. An "rt" writer runs SCHED_FIFO and sleeps 20 µs
// between writes: its wakeups preempt whatever runs on the CPU, wherever it
// is in the kernel. Without the environment it does nothing.
func TestUprobeChainWriterChild(t *testing.T) {
	spec := os.Getenv(chainWriterEnv)
	if spec == "" {
		t.Skip("run by TestUprobeChainPerThread")
	}
	// addr,cpu,seconds,payload-hex,mode
	f := strings.Split(spec, ",")
	cpu, _ := strconv.Atoi(f[1])
	secs, _ := strconv.Atoi(f[2])
	payload, err := hex.DecodeString(f[3])
	if err != nil {
		t.Fatal(err)
	}
	runtime.LockOSThread()
	var set unix.CPUSet
	set.Set(cpu)
	if err := unix.SchedSetaffinity(0, &set); err != nil {
		t.Fatal(err)
	}
	rt := f[4] == "rt"
	if rt {
		attr := &unix.SchedAttr{Size: unix.SizeofSchedAttr, Policy: 1 /* SCHED_FIFO */, Priority: 1}
		if err := unix.SchedSetAttr(0, attr, 0); err != nil {
			t.Fatal(err)
		}
	}
	conn, err := tls.Dial("tcp", f[0], &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	fmt.Println("READY")
	if line, _ := bufio.NewReader(os.Stdin).ReadString('\n'); line != "GO\n" {
		t.Fatalf("got %q", line)
	}
	n := 0
	for end := time.Now().Add(time.Duration(secs) * time.Second); time.Now().Before(end); n++ {
		if _, err := conn.Write(payload); err != nil {
			t.Fatal(err)
		}
		if rt {
			ts := unix.NsecToTimespec(20000)
			_ = unix.Nanosleep(&ts, nil)
		}
	}
	fmt.Println("WROTE", n)
}

// startDiscardTLSServer starts a TLS server, with a self-signed
// certificate, that reads everything its clients send.
func startDiscardTLSServer(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				_, _ = io.Copy(io.Discard, c)
			}()
		}
	}()
	return ln.Addr().String()
}

// chainWriter is a running TestUprobeChainWriterChild.
type chainWriter struct {
	cmd     *exec.Cmd
	stdin   io.WriteCloser
	stdout  *bufio.Reader
	payload []byte
}

func startChainWriter(t *testing.T, addr string, cpu int, secs int, payload []byte, mode string) *chainWriter {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestUprobeChainWriterChild$", "-test.v")
	cmd.Env = append(os.Environ(), fmt.Sprintf("%s=%s,%d,%d,%s,%s", chainWriterEnv, addr, cpu, secs, hex.EncodeToString(payload), mode))
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	w := &chainWriter{cmd: cmd, stdin: stdin, stdout: bufio.NewReader(out), payload: payload}
	w.waitFor(t, "READY")
	return w
}

// waitFor reads the child's output up to a line starting with prefix.
func (w *chainWriter) waitFor(t *testing.T, prefix string) string {
	t.Helper()
	for {
		line, err := w.stdout.ReadString('\n')
		if err != nil {
			t.Fatalf("writer %d: %v", w.cmd.Process.Pid, err)
		}
		if strings.HasPrefix(line, prefix) {
			return strings.TrimSpace(line)
		}
	}
}

// TestUprobeChainPerThread runs two writer processes on one CPU, each
// writing a different placeholder at a different offset in a loop, and
// samples the entry each one's uprobe chain staged (xor_pending, keyed by
// the process). One writer is real-time and sleeps between writes, so that
// its wakeups preempt the other in the middle of its uprobe chain (a fair
// task under PREEMPT_LAZY is otherwise only rescheduled on its way back to
// user space, where uprobes run just after the check). An entry holding the
// other process's reference or length is a chain that resumed on another
// task's state. Needs a preemptible kernel to fail without per-thread state,
// root, and two CPUs.
//
// A lookup can race an update: xor_pending is a preallocated hash map, whose
// replaced elements are reused at once, so a lookup copying one can get
// another key's next value, or a mix of two (a torn copy). Those are not
// what a chain committed: a sample counts only when two lookups in a row
// copy the same value (a committed entry stays until the process's next
// write, many lookups later) whose tgid is the process's.
func TestUprobeChainPerThread(t *testing.T) {
	if runtime.NumCPU() < 2 {
		t.Skip("needs 2 CPUs")
	}
	f := newVerifyFixture(t, realOfLen(40), realOfLen(300))
	addr := startDiscardTLSServer(t)
	a, b := []byte(f.secrets[0].Shadow), []byte(f.secrets[1].Shadow)
	payloads := [][]byte{
		append(append([]byte("A: "), a...), bytes.Repeat([]byte{'.'}, 200)...),
		append(append(bytes.Repeat([]byte{'-'}, 100), b...), bytes.Repeat([]byte{'.'}, 50)...),
	}
	wantRefs := []ref{f.wantRef(t, a, 3), f.wantRef(t, b, 100)}

	exe, offset := goTLSWriteOffset(t)
	ex, err := link.OpenExecutable(exe)
	if err != nil {
		t.Fatal(err)
	}
	const cpu, secs = 1, 3
	var writers []*chainWriter
	for i, p := range payloads {
		mode := "normal"
		if i == 1 {
			mode = "rt"
		}
		w := startChainWriter(t, addr, cpu, secs, p, mode)
		up, err := ex.Uprobe("", f.objs.BpfUprobeGoTlsWrite, &link.UprobeOptions{Address: offset, PID: w.cmd.Process.Pid})
		if err != nil {
			t.Skipf("cannot attach the Go TLS uprobe: %v", err)
		}
		t.Cleanup(func() { _ = up.Close() })
		writers = append(writers, w)
	}
	for _, w := range writers {
		if _, err := io.WriteString(w.stdin, "GO\n"); err != nil {
			t.Fatal(err)
		}
	}

	good, bad, recycled := [2]int{}, [2]int{}, [2]int{}
	end := time.Now().Add(secs * time.Second)
	for time.Now().Before(end) {
		for i, w := range writers {
			// Each writer has one connection: one entry.
			e, ea := pendingOf(f.objs, w.cmd.Process.Pid), pendingOf(f.objs, w.cmd.Process.Pid)
			if len(e) != 1 || len(ea) != 1 {
				continue
			}
			v, again := e[0], ea[0]
			if v != again || v.Tgid != uint32(w.cmd.Process.Pid) {
				recycled[i]++
				continue
			}
			ok := v.RefCount == 1 && v.PlaintextLen == uint32(len(w.payload))
			if ok {
				r := v.Refs[0]
				var k [8]byte
				for j, c := range r.Key.Prefix {
					k[j] = byte(c)
				}
				got := ref{string(k[:]), r.Gen, r.WriteOff, r.DeltaOff, r.Len}
				ok = got == wantRefs[i]
			}
			if ok {
				good[i]++
			} else {
				if bad[i] < 3 {
					t.Logf("writer %d's entry: refs %d, plaintext %d (writer %d's write is %d bytes)", i, v.RefCount, v.PlaintextLen, i, len(w.payload))
					for j := uint32(0); j < v.RefCount && int(j) < len(v.Refs); j++ {
						r := v.Refs[j]
						var k [8]byte
						for n, c := range r.Key.Prefix {
							k[n] = byte(c)
						}
						got := ref{string(k[:]), r.Gen, r.WriteOff, r.DeltaOff, r.Len}
						whose := "neither writer's"
						for n := range wantRefs {
							if got == wantRefs[n] {
								whose = fmt.Sprintf("writer %d's", n)
							}
						}
						t.Logf("  ref %d: %+v (%s)", j, got, whose)
					}
				}
				bad[i]++
			}
		}
	}
	for i, w := range writers {
		t.Logf("writer %d: %s; samples: %d own, %d another's, %d torn or of a reused element", i, w.waitFor(t, "WROTE"), good[i], bad[i], recycled[i])
		if good[i] == 0 {
			t.Errorf("writer %d: no entry of its own staged", i)
		}
		if bad[i] != 0 {
			t.Errorf("writer %d: %d of its staged entries were another write's", i, bad[i])
		}
	}
}
