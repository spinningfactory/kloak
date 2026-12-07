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
// (an absolute path as is, a bare name in env's PATH, a relative path in the
// working directory). The returned process is pid as it will be once it
// execs it: an exec keeps the PID and the start time, and the executable is
// the file opened here (same device and inode as /proc/<pid>/exe will be).
// The caller closes it.
//
// The runtime does not report the working directory to NRI: it is the
// process's own (containerCwd), which the OCI runtime's init has changed to
// before it waits to exec the command (runc, crun).
func openContainerCommand(pid int, args, env []string) (*tlsProcess, error) {
	if len(args) == 0 || args[0] == "" {
		return nil, errors.New("the container has no command")
	}
	start, err := procStartTime(pid)
	if err != nil {
		return nil, fmt.Errorf("reading the start time of pid %d: %w", pid, err)
	}
	root := fmt.Sprintf("/proc/%d/root", pid)
	cwd := ""
	if !path.IsAbs(args[0]) && strings.Contains(args[0], "/") {
		if cwd, err = containerCwd(pid, root); err != nil {
			return nil, err
		}
	}
	f, err := lookupInRoot(root, cwd, args[0], env)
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

// containerCwd returns the working directory of process pid as the
// container sees it (under root, /proc/<pid>/root): the path its
// /proc/<pid>/cwd link reads, checked to name that directory under root.
func containerCwd(pid int, root string) (string, error) {
	cwdLink := fmt.Sprintf("/proc/%d/cwd", pid)
	cwd, err := os.Readlink(cwdLink)
	if err != nil {
		return "", fmt.Errorf("reading the working directory of pid %d: %w", pid, err)
	}
	// A directory outside this process's root reads as its path from its
	// mount's root: the container's, which is what is wanted. Anything else
	// (" (deleted)", a path not under the container's root) is refused.
	var want unix.Stat_t
	if err := unix.Stat(cwdLink, &want); err != nil {
		return "", fmt.Errorf("stat %s: %w", cwdLink, err)
	}
	rootFd, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", fmt.Errorf("opening %s: %w", root, err)
	}
	defer func() { _ = unix.Close(rootFd) }()
	fd, err := unix.Openat2(rootFd, cwd, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return "", fmt.Errorf("working directory %q of pid %d not under its root: %w", cwd, pid, err)
	}
	defer func() { _ = unix.Close(fd) }()
	var got unix.Stat_t
	if err := unix.Fstat(fd, &got); err != nil {
		return "", err
	}
	if !path.IsAbs(cwd) || got.Dev != want.Dev || got.Ino != want.Ino {
		return "", fmt.Errorf("working directory %q of pid %d is not the one its root holds at that path", cwd, pid)
	}
	return cwd, nil
}

// lookupInRoot opens the executable name, an absolute path, a path relative
// to the directory cwd, or a name looked up in env's PATH, under the
// directory root as if it were the root of the filesystem: symlinks
// (absolute ones too) and ".." resolve within it (RESOLVE_IN_ROOT), as they
// do for the container's processes.
func lookupInRoot(root, cwd, name string, env []string) (*os.File, error) {
	var candidates []string
	switch {
	case path.IsAbs(name):
		candidates = []string{name}
	case strings.Contains(name, "/"):
		if !path.IsAbs(cwd) {
			return nil, fmt.Errorf("command %q is relative to a working directory not known", name)
		}
		candidates = []string{path.Join(cwd, name)}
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
