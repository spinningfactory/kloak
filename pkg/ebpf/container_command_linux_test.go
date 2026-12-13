//go:build linux

package ebpf

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"go.uber.org/zap/zaptest"
)

// TestLookupInRoot checks that a container's command is looked up as the
// runtime looks it up, in the container's filesystem: an absolute path as
// is, a bare name in PATH, symlinks (absolute ones too) resolved within the
// root, and only executable regular files.
func TestLookupInRoot(t *testing.T) {
	root := t.TempDir()
	mk := func(name string, mode os.FileMode) {
		t.Helper()
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(name), mode); err != nil {
			t.Fatal(err)
		}
	}
	link := func(target, name string) {
		t.Helper()
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
	}
	// Names the host does not have: an absolute symlink resolved against
	// the host's root instead of the container's would not find them.
	mk("usr/bin/kloak-app", 0o755)
	mk("usr/local/bin/kloak-tool", 0o644) // not executable
	mk("usr/bin/kloak-tool", 0o755)
	link("/usr/bin", "bin")                 // usrmerge, absolute
	link("/usr/bin/kloak-app", "opt/entry") // absolute, to a file
	link("../../../../usr/bin/kloak-app", "srv/a/b/c")
	if err := os.MkdirAll(filepath.Join(root, "usr/sbin/kloak-dir"), 0o755); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		cwd  string
		cmd  string
		env  []string
		want string // the file under root, "" for an error
	}{
		{"absolute", "", "/usr/bin/kloak-app", nil, "usr/bin/kloak-app"},
		{"PATH through an absolute symlink", "", "kloak-app", []string{"PATH=/bin"}, "usr/bin/kloak-app"},
		{"absolute symlink to the file", "", "/opt/entry", nil, "usr/bin/kloak-app"},
		{"dotdot stays in the root", "", "/srv/a/b/c", nil, "usr/bin/kloak-app"},
		{"default PATH", "", "kloak-app", []string{"HOME=/"}, "usr/bin/kloak-app"},
		{"skips a file not executable", "", "kloak-tool", []string{"PATH=/usr/local/bin:/usr/bin"}, "usr/bin/kloak-tool"},
		{"the last PATH", "", "kloak-app", []string{"PATH=/nowhere", "PATH=/usr/bin"}, "usr/bin/kloak-app"},
		{"skips relative PATH entries", "", "kloak-app", []string{"PATH=:usr/bin:."}, ""},
		{"skips a directory", "", "kloak-dir", []string{"PATH=/usr/sbin"}, ""},
		{"not found", "", "kloak-missing", nil, ""},
		{"relative to an unknown working directory", "", "./kloak-app", nil, ""},
		{"relative to the working directory", "/usr/bin", "./kloak-app", nil, "usr/bin/kloak-app"},
		{"relative path", "/", "usr/bin/kloak-app", nil, "usr/bin/kloak-app"},
		{"relative path, dotdot stays in the root", "/usr", "../../../usr/bin/kloak-app", nil, "usr/bin/kloak-app"},
		{"bare name: PATH only, not the working directory", "/usr/bin", "kloak-app", []string{"PATH=/nowhere"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, err := lookupInRoot(root, tc.cwd, tc.cmd, tc.env)
			if tc.want == "" {
				if err == nil {
					_ = f.Close()
					t.Fatalf("lookupInRoot(%q) opened %s, want an error", tc.cmd, f.Name())
				}
				return
			}
			if err != nil {
				t.Fatalf("lookupInRoot(%q): %v", tc.cmd, err)
			}
			defer func() { _ = f.Close() }()
			got, err := f.Stat()
			if err != nil {
				t.Fatal(err)
			}
			want, err := os.Stat(filepath.Join(root, tc.want))
			if err != nil {
				t.Fatal(err)
			}
			if !os.SameFile(got, want) {
				t.Errorf("lookupInRoot(%q) opened %s, want %s", tc.cmd, f.Name(), tc.want)
			}
		})
	}
}

// containerCommandHelperEnv runs TestContainerCommandHelper as the command
// of TestContainerCommandAttachedBeforeExec's "container".
const containerCommandHelperEnv = "KLOAK_TEST_CONTAINER_COMMAND"

// TestContainerCommandHelper is the container's command: at once, a
// crypto/tls Write (on a closed connection: the uprobe runs, then Write
// returns net.ErrClosed), then it waits for a line on stdin and exits.
func TestContainerCommandHelper(t *testing.T) {
	if os.Getenv(containerCommandHelperEnv) == "" {
		t.Skip("the command of TestContainerCommandAttachedBeforeExec")
	}
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	conn := tls.Client(a, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // never handshakes
	_ = conn.Close()
	if _, err := conn.Write([]byte("GET / HTTP/1.1\r\n\r\n")); !errors.Is(err, net.ErrClosed) {
		t.Errorf("Write: %v, want net.ErrClosed", err)
	}
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
}

// TestContainerCommandAttachedBeforeExec checks what NRI's PrepareContainer
// relies on for a Go client that writes at once (a one-shot Job, an init
// container): the command's executable, opened (openContainerCommand) while
// the container's process still runs the runtime's executable, gets its Go
// offsets and its process-scoped crypto/tls Write uprobe before the process
// execs it, and the uprobe runs on the process's first Write after the
// exec. The "runtime" is a shell in a network namespace of its own, which
// changes to this test binary's directory and waits on stdin before it execs
// it (as ./<binary>) as TestContainerCommandHelper.
//
// go test strips the symbol table, so the uprobe is attached at Write's
// offset as the other Go uprobe tests attach it (goTLSWriteOffsets), not
// through attachExecutable's symbol lookup (the e2e Go clients cover that).
//
// It also checks that the lifecycle sweep keeps the uprobe while the process
// has not exec'd yet, and that once it has, the process is the one the
// uprobe is keyed by: the exec event's attach finds it, and neither
// retainProcess nor the sweep detaches it.
func TestContainerCommandAttachedBeforeExec(t *testing.T) {
	r := testPinRoot(t)
	objs, dispatch, _ := openTestPipeline(t, r)
	m := &TLSUprobeManager{objs: objs, dispatch: dispatch, pins: r, log: zaptest.NewLogger(t).Sugar(), tcMode: newTCModeResolver(TCAttachAuto)}
	t.Cleanup(func() { _ = m.Shutdown(ShutdownUninstall) })
	exe, _, body := goTLSWriteOffsets(t)
	// The container the uprobe and the offsets are recorded for: the uprobe
	// is the process's, whatever its cgroup.
	const cgroupID = 1

	// Its command is relative to its working directory, as an image's
	// `CMD ["./app"]` with a WORKDIR is: the runtime's init changes to the
	// working directory before it waits to exec it.
	dir, base := filepath.Split(exe)
	command := "./" + base
	sh := exec.Command("/bin/sh", "-c", `cd "$0" && read _ && exec "$@"`, dir, command, "-test.run=^TestContainerCommandHelper$")
	sh.Env = append(os.Environ(), containerCommandHelperEnv+"=1")
	sh.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
	stdin, err := sh.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := sh.Start(); err != nil {
		t.Skipf("cannot start a process in a network namespace of its own: %v", err)
	}
	defer func() {
		_ = stdin.Close()
		_ = sh.Process.Kill()
		_ = sh.Wait()
	}()
	pid := sh.Process.Pid

	// What AttachContainerTLS does for a Go command, at Write's offset.
	if !eventually(func() bool { d, _ := os.Readlink(fmt.Sprintf("/proc/%d/cwd", pid)); return d+"/" == dir }) {
		t.Fatal("the shell did not change to the command's directory")
	}
	cmd, err := openContainerCommand(pid, []string{command}, sh.Env)
	if err != nil {
		t.Fatalf("openContainerCommand: %v", err)
	}
	defer cmd.close()
	pending := procExe{pid: pid, start: cmd.start, exe: cmd.exeFile}
	m.pendingExec.Store(pending, time.Now().Add(pendingExecGrace))
	if !m.pushGoTLSOffsets(cmd, cgroupID) {
		t.Fatal("no Go offsets pushed for the command")
	}
	spec := m.exeUprobe(cmd, "", body, progGoTLSWrite)
	if _, err := m.ensureUprobe(spec, cgroupID); err != nil {
		t.Skipf("cannot attach the Go TLS uprobe: %v", err)
	}
	st, err := os.Stat(exe)
	if err != nil {
		t.Fatal(err)
	}
	var off GoTLSOffsets
	key := tlsuprobeTlsBinaryKey{CgroupId: cgroupID, ExeInode: st.Sys().(*syscall.Stat_t).Ino}
	if err := objs.GoTlsOffsetConfig.Lookup(&key, &off); err != nil {
		t.Fatalf("no Go offsets at the command's exe inode: %v", err)
	}

	// Still the shell: a sweep keeps the uprobe for the exec to come, which
	// processCurrent alone would take for one of a process that exec'd away.
	if processCurrent(pending) {
		t.Fatal("the shell already runs the command")
	}
	if stale := m.registry.sweepProcesses(m.processCurrent); len(stale) != 0 {
		t.Fatalf("the sweep took %d links of the command's uprobe before the exec", len(stale))
	}

	// The exec: the command's first Write runs the uprobe.
	before := debugCounter(t, objs, "xor_conn_check")
	if _, err := stdin.Write([]byte("\n")); err != nil {
		t.Fatal(err)
	}
	if !eventually(func() bool { return processCurrent(pending) }) {
		t.Fatal("the process did not exec the command")
	}
	if !eventually(func() bool { return debugCounter(t, objs, "xor_conn_check") > before }) {
		t.Fatal("the command's first Write did not run the uprobe attached before the exec")
	}

	// The process is the one the uprobe is keyed by.
	p, err := discoverProcess(pid)
	if err != nil {
		t.Fatal(err)
	}
	if got := m.exeUprobe(p, "", body, progGoTLSWrite).key; got != spec.key {
		t.Errorf("the exec'd process's uprobe key %+v, want the one attached before the exec %+v", got, spec.key)
	}
	m.retainProcess(pid)
	if stale := m.registry.sweepProcesses(m.processCurrent); len(stale) != 0 {
		t.Errorf("the sweep took %d links of the command's uprobe after the exec", len(stale))
	}
	if n, _ := m.registry.counts(); n != 1 {
		t.Errorf("%d uprobes after the exec, want the command's", n)
	}
	if _, ok := m.pendingExec.Load(pending); ok {
		t.Error("the pending exec is kept once the process runs the command")
	}

	if _, err := stdin.Write([]byte("\n")); err != nil {
		t.Fatal(err)
	}
	if err := sh.Wait(); err != nil {
		t.Errorf("the command: %v", err)
	}
}

// TestPrunePendingExec checks that the sweep forgets a command's pending
// exec once its grace has passed, whether or not a uprobe was attached for
// it.
func TestPrunePendingExec(t *testing.T) {
	m := &TLSUprobeManager{log: testLog()}
	now := time.Now()
	old := procExe{pid: 1, start: 1}
	fresh := procExe{pid: 2, start: 2}
	m.pendingExec.Store(old, now.Add(-time.Second))
	m.pendingExec.Store(fresh, now.Add(time.Minute))
	m.prunePendingExec(now)
	if _, ok := m.pendingExec.Load(old); ok {
		t.Error("an expired pending exec is kept")
	}
	if _, ok := m.pendingExec.Load(fresh); !ok {
		t.Error("a pending exec is dropped before its grace passed")
	}
	// An expired entry no longer keeps a process's uprobes.
	if m.processCurrent(old) {
		t.Error("processCurrent kept a process whose pending exec expired")
	}
}
