//go:build linux

package ebpf

import (
	"errors"
	"fmt"
	"os"
	"path"
	"strings"

	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// defaultContainerPath is the PATH a container's command is looked up in
// when its environment sets none, as the OCI runtimes do (runc's default,
// which containerd and CRI-O also put in the spec they generate).
const defaultContainerPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// openContainerCommand opens the executable the process pid of a container
// the runtime is about to start will run: args[0], looked up in the
// container's filesystem (the process's root) as the OCI runtime looks it up
// (an absolute path as is, a bare name in env's PATH). The returned process
// is pid as it will be once it execs it: an exec keeps the PID and the
// start time, and the executable is the file opened here (same device and
// inode as /proc/<pid>/exe will be). The caller closes it.
//
// A path relative to the working directory ("./app", "bin/app") is not
// resolved: the runtime does not report the working directory to NRI.
func openContainerCommand(pid int, args, env []string) (*tlsProcess, error) {
	if len(args) == 0 || args[0] == "" {
		return nil, errors.New("the container has no command")
	}
	start, err := procStartTime(pid)
	if err != nil {
		return nil, fmt.Errorf("reading the start time of pid %d: %w", pid, err)
	}
	f, err := lookupInRoot(fmt.Sprintf("/proc/%d/root", pid), args[0], env)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("stat %s: %w", f.Name(), err)
	}
	// The uprobes are attached at, and the ELF read from, this path: the
	// file opened in the container's root, whatever this process's mount
	// namespace would resolve its name to.
	exePath := fmt.Sprintf("/proc/self/fd/%d", f.Fd())
	ex, err := link.OpenExecutable(exePath)
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("opening executable %s: %w", f.Name(), err)
	}
	return &tlsProcess{
		pid:     pid,
		start:   start,
		exePath: exePath,
		exe:     ex,
		exeFile: fileKey{dev: uint64(st.Dev), ino: st.Ino}, //nolint:unconvert // Dev is uint32 on some arches
		file:    f,
	}, nil
}

// lookupInRoot opens the executable name, an absolute path or a name looked
// up in env's PATH, under the directory root as if it were the root of the
// filesystem: symlinks (absolute ones too) and ".." resolve within it
// (RESOLVE_IN_ROOT), as they do for the container's processes.
func lookupInRoot(root, name string, env []string) (*os.File, error) {
	var candidates []string
	switch {
	case path.IsAbs(name):
		candidates = []string{name}
	case strings.Contains(name, "/"):
		return nil, fmt.Errorf("command %q is relative to the container's working directory", name)
	default:
		for _, dir := range strings.Split(envPath(env), ":") {
			// An empty or relative entry is the working directory, unknown here.
			if path.IsAbs(dir) {
				candidates = append(candidates, path.Join(dir, name))
			}
		}
	}

	rootFd, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", root, err)
	}
	defer func() { _ = unix.Close(rootFd) }()

	for _, c := range candidates {
		fd, err := unix.Openat2(rootFd, c, &unix.OpenHow{
			Flags:   unix.O_RDONLY | unix.O_CLOEXEC,
			Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS,
		})
		if err != nil {
			continue
		}
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0o111 == 0 {
			_ = unix.Close(fd)
			continue
		}
		return os.NewFile(uintptr(fd), c), nil
	}
	return nil, fmt.Errorf("no executable %q in the container's filesystem", name)
}

// envPath returns the PATH that env sets (the last one, as the process sees
// it), or the runtimes' default.
func envPath(env []string) string {
	for i := len(env) - 1; i >= 0; i-- {
		if v, ok := strings.CutPrefix(env[i], "PATH="); ok {
			return v
		}
	}
	return defaultContainerPath
}
