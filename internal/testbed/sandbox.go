// Package testbed runs polod, the fake outside services and the worlds they
// manage inside a throwaway sandbox, for the acceptance tests and the demo.
//
// The sandbox is a fresh mount, network, PID, IPC and UTS namespace. Inside
// it the program is free to mount filesystems, add addresses to the loopback
// interface and replace /etc/hosts, and none of that touches the machine it
// runs on. When the program exits, the kernel kills every process that is
// left and drops every mount. The sandbox is test scaffolding, not a
// security boundary: polod inside it is "the host" as far as worlds are
// concerned.
package testbed

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
)

const (
	envInside = "POLO_TESTBED_INSIDE"
	envDir    = "POLO_TESTBED_DIR"
	envBin    = "POLO_TESTBED_BIN"
	envRootfs = "POLO_TESTBED_ROOTFS"
	envVM     = "POLO_TESTBED_MICROVM"
)

// Options tell Enter what the sandboxed program needs.
type Options struct {
	// BinDir holds the built binaries (polod, polo, the fake services, the
	// scripted agent).
	BinDir string
	// RootfsDir holds the pinned base image tarball. It may be empty for
	// programs that start no world.
	RootfsDir string
	// MicroVMDir, when set, makes every polod of the run use microVM mode,
	// with the pinned hypervisor and guest kernel from this directory.
	MicroVMDir string
}

// Inside reports whether the program is already running in the sandbox.
func Inside() bool { return os.Getenv(envInside) == "1" }

// Run re-executes the running program inside a new sandbox, waits for it and
// returns its exit status. The caller is the program outside the sandbox.
func Run(opts Options) int {
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "testbed: root is required: the sandbox creates namespaces, mounts and network addresses")
		return 1
	}
	dir, err := os.MkdirTemp("", "polo-testbed-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "testbed:", err)
		return 1
	}
	// The tmpfs lives in the child's mount namespace; what is left here
	// afterwards is the empty mount point, and the (empty) cgroups of the
	// daemons that ran inside.
	defer os.Remove(dir)
	defer removeCgroups(CgroupPrefix(dir))

	// The child must die with us, and "us" for PR_SET_PDEATHSIG is the
	// thread that forks, so stay on this thread until the child is done.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cmd := exec.Command("/proc/self/exe", os.Args[1:]...)
	cmd.Args[0] = os.Args[0]
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = append(os.Environ(),
		envInside+"=1",
		envDir+"="+dir,
		envBin+"="+opts.BinDir,
		envRootfs+"="+opts.RootfsDir,
		envVM+"="+opts.MicroVMDir,
	)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWNS | syscall.CLONE_NEWNET | syscall.CLONE_NEWPID |
			syscall.CLONE_NEWIPC | syscall.CLONE_NEWUTS,
		Pdeathsig: syscall.SIGKILL,
	}
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() >= 0 {
			return ee.ExitCode()
		}
		fmt.Fprintln(os.Stderr, "testbed: sandbox ended:", err)
		return 1
	}
	return 0
}

// Setup prepares the sandbox from the inside and returns the Bed. It is
// called once, by the re-executed program.
func Setup() (*Bed, error) {
	if !Inside() {
		return nil, fmt.Errorf("not inside the sandbox")
	}
	return setupInside()
}

func setupInside() (*Bed, error) {
	dir := os.Getenv(envDir)
	if dir == "" {
		return nil, fmt.Errorf("%s is not set", envDir)
	}
	// Nothing we mount may propagate back to the machine we run on.
	if err := syscall.Mount("", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, ""); err != nil {
		return nil, fmt.Errorf("make mounts private: %w", err)
	}
	// A /proc that matches the new PID namespace.
	if err := syscall.Mount("proc", "/proc", "proc", syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOEXEC, ""); err != nil {
		return nil, fmt.Errorf("mount /proc: %w", err)
	}
	// State lives on tmpfs: overlayfs cannot use an upper directory that is
	// itself on overlayfs, which is what /tmp is inside most containers.
	if err := syscall.Mount("tmpfs", dir, "tmpfs", syscall.MS_NOSUID|syscall.MS_NODEV, "size=6g,mode=0700"); err != nil {
		return nil, fmt.Errorf("mount tmpfs on %s: %w", dir, err)
	}
	if err := syscall.Sethostname([]byte("testbed-host")); err != nil {
		return nil, fmt.Errorf("sethostname: %w", err)
	}
	bed := &Bed{
		Dir:        dir,
		BinDir:     os.Getenv(envBin),
		RootfsDir:  os.Getenv(envRootfs),
		MicroVMDir: os.Getenv(envVM),
	}
	if err := bed.setupNetwork(); err != nil {
		return nil, err
	}
	return bed, nil
}

// BuildBinaries builds every command in the repository into a fresh
// directory and returns it. It runs before the sandbox is entered, so the
// tests always exercise the code in the working tree.
func BuildBinaries(repoRoot string) (string, error) {
	out, err := os.MkdirTemp("", "polo-testbed-bin-")
	if err != nil {
		return "", err
	}
	// Readable by everyone: the binaries hold no secrets, and one test runs
	// the owner's tool as an unprivileged user.
	if err := os.Chmod(out, 0o755); err != nil {
		return "", err
	}
	cmd := exec.Command("go", "build", "-trimpath", "-o", out+string(filepath.Separator), "./cmd/...")
	cmd.Dir = repoRoot
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if msg, err := cmd.CombinedOutput(); err != nil {
		os.RemoveAll(out)
		return "", fmt.Errorf("go build ./cmd/...: %v\n%s", err, msg)
	}
	return out, nil
}

// RepoRoot walks up from the working directory to the directory with go.mod.
func RepoRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("go.mod not found above the working directory")
		}
		dir = parent
	}
}
