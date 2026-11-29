package acceptance

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"polo/internal/testbed"
)

// bed is the sandbox every test in this package runs in.
var bed *testbed.Bed

// isolationEnv selects the isolation mode the tests run polod in. Unset, it
// is namespace mode. "microvm" makes every world a VM.
const isolationEnv = "POLO_TEST_ISOLATION"

// prebuiltEnv names a directory of binaries to test instead of building them.
const prebuiltEnv = "POLO_TEST_BIN"

// microVM reports whether this run's worlds are VMs. Tests use it where
// what they look at on the host differs between the two modes.
func microVM() bool { return bed != nil && bed.MicroVMDir != "" }

// TestMain builds the binaries from the working tree and then runs the whole
// test binary again inside a throwaway mount, network and PID namespace.
// Root is required; without it the run fails rather than skipping anything.
func TestMain(m *testing.M) {
	if testbed.Inside() {
		b, err := testbed.Setup()
		if err != nil {
			fmt.Fprintln(os.Stderr, "acceptance:", err)
			os.Exit(1)
		}
		bed = b
		os.Exit(m.Run())
	}

	root, err := testbed.RepoRoot()
	if err != nil {
		fmt.Fprintln(os.Stderr, "acceptance:", err)
		os.Exit(1)
	}
	// A16 runs this test binary a second time, against the binaries the
	// first run built.
	bin, built := os.Getenv(prebuiltEnv), false
	if bin == "" {
		if bin, err = testbed.BuildBinaries(root); err != nil {
			fmt.Fprintln(os.Stderr, "acceptance:", err)
			os.Exit(1)
		}
		built = true
	}
	opts := testbed.Options{
		BinDir:    bin,
		RootfsDir: filepath.Join(root, ".cache", "rootfs"),
	}
	// The same tests, with every world a VM: this is how A16 runs them.
	if os.Getenv(isolationEnv) == "microvm" {
		opts.MicroVMDir = filepath.Join(root, ".cache", "microvm", runtime.GOARCH)
	}
	code := testbed.Run(opts)
	if built {
		os.RemoveAll(bin)
	}
	os.Exit(code)
}

// startDaemon starts a polod instance for one test and stops it afterwards.
func startDaemon(t *testing.T, env ...string) *testbed.Daemon {
	t.Helper()
	d, err := bed.NewDaemon()
	if err != nil {
		t.Fatal(err)
	}
	d.Env = env
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.Stop(); err != nil {
			t.Errorf("stopping polod: %v", err)
		}
		if t.Failed() {
			t.Logf("polod log:\n%s", d.Log())
		}
	})
	return d
}

// polo runs an owner command that must succeed and returns its output.
func polo(t *testing.T, d *testbed.Daemon, args ...string) string {
	t.Helper()
	res := d.Owner(args...)
	if res.Code != 0 {
		t.Fatalf("%s", res)
	}
	return res.Stdout
}

// newDir returns a fresh directory on the sandbox tmpfs.
func newDir(t *testing.T) string {
	t.Helper()
	dir, err := bed.NewDir("t")
	if err != nil {
		t.Fatal(err)
	}
	return dir
}
