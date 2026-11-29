package daemon

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"polo/internal/microvm"
	"polo/internal/world"
)

// MicroVM mode (POLO_ISOLATION=microvm): what polod checks and prepares
// before the first world starts.
//
// Three programs that polod did not write run in this mode. The hypervisor
// and the guest kernel are pinned by SHA-256 and checked here; nothing else
// is run in their place. The file server, virtiofsd, comes from the host's
// own packages; which one ran is in the record. See docs/DESIGN.md for what
// each is trusted with.

// fileServers are where virtiofsd is found on a host.
var fileServers = []string{"/usr/libexec/virtiofsd", "/usr/lib/qemu/virtiofsd", "/usr/lib/virtiofsd", "/usr/bin/virtiofsd"}

// vmFiles are the files every world's VM is given: the hypervisor, the
// guest kernel and the initramfs. They are polod's own copies, written from
// the bytes that were checked against the pins, in polod's state directory,
// and held open for as long as polod runs. A world gets these very files,
// through their descriptors.
type vmFiles struct {
	hypervisor, kernel, initramfs *os.File
}

func (f *vmFiles) close() {
	if f == nil {
		return
	}
	for _, file := range []*os.File{f.hypervisor, f.kernel, f.initramfs} {
		if file != nil {
			file.Close()
		}
	}
}

// keep writes data as polod's own copy and returns it open. The mode is
// what the VM monitor's unprivileged id needs: it is handed the file itself
// and can reach no path to it.
func keep(dir, name string, data []byte, mode os.FileMode) (*os.File, error) {
	path := filepath.Join(dir, name)
	if err := writeFileAtomic(path, data, mode); err != nil {
		return nil, err
	}
	if err := os.Chmod(path, mode); err != nil {
		return nil, err
	}
	return os.Open(path)
}

func envInt(name string, def, min, max int) (int, error) {
	v := os.Getenv(name)
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < min || n > max {
		return 0, fmt.Errorf("%s=%q: want a number from %d to %d", name, v, min, max)
	}
	return n, nil
}

// prepareMicroVM checks everything microVM mode needs and returns it. A
// polod asked for microVM mode never falls back to anything weaker: if
// something is missing it does not start.
func (d *Daemon) prepareMicroVM() (*world.MicroVM, error) {
	pins, err := microvm.LoadPins()
	if err != nil {
		return nil, err
	}
	arch := runtime.GOARCH
	if !pins.Supported(arch) {
		return nil, fmt.Errorf("POLO_ISOLATION=microvm: microVM mode has a pinned hypervisor and guest kernel for amd64 only, not for %s", arch)
	}
	kvm, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("POLO_ISOLATION=microvm needs KVM: %w", err)
	}
	kvm.Close()
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		return nil, fmt.Errorf("POLO_ISOLATION=microvm needs tap devices: %w", err)
	}
	dir := os.Getenv("POLO_MICROVM_DIR")
	if dir == "" {
		return nil, errors.New("POLO_ISOLATION=microvm: POLO_MICROVM_DIR must name the directory that holds the pinned hypervisor and guest kernel (\"make microvm\" fills .cache/microvm/<arch>)")
	}
	memory, err := envInt("POLO_MICROVM_MEMORY_MB", 512, 128, 1<<20)
	if err != nil {
		return nil, err
	}
	cpus, err := envInt("POLO_MICROVM_CPUS", 1, 1, 64)
	if err != nil {
		return nil, err
	}

	server := os.Getenv("POLO_VIRTIOFSD")
	if server == "" {
		for _, path := range fileServers {
			if st, err := os.Stat(path); err == nil && st.Mode().IsRegular() {
				server = path
				break
			}
		}
	}
	if server == "" {
		return nil, fmt.Errorf("POLO_ISOLATION=microvm needs virtiofsd (looked in %s; set POLO_VIRTIOFSD to name it)", strings.Join(fileServers, ", "))
	}
	if server, err = filepath.EvalSymlinks(server); err != nil {
		return nil, fmt.Errorf("virtiofsd: %w", err)
	}
	serverSum, err := microvm.FileSHA256(server)
	if err != nil {
		return nil, fmt.Errorf("virtiofsd: %w", err)
	}
	serverVersion := ""
	if out, err := exec.Command(server, "--version").Output(); err == nil {
		serverVersion = clipText(strings.TrimSpace(string(out)), 80)
	}
	// The file server runs in a filesystem that holds its own program and
	// nothing else of the host, so what the program needs to start is
	// worked out here, once.
	serverFiles, serverEnv, err := microvm.ProgramFiles(server)
	if err != nil {
		return nil, fmt.Errorf("virtiofsd: %w", err)
	}
	if len(serverFiles) > 64 {
		return nil, fmt.Errorf("virtiofsd: %s needs %d files to start, which is not believable", server, len(serverFiles))
	}

	pinned, err := pins.Load(dir, arch)
	if err != nil {
		return nil, err
	}
	// The guest's init is this binary. With the pinned modules it is the
	// whole initramfs.
	self, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		return nil, err
	}
	image, err := microvm.BuildInitramfs(self, pinned.Modules)
	if err != nil {
		return nil, err
	}
	vmDir := filepath.Join(d.cfg.StateDir, "microvm")
	if err := os.MkdirAll(vmDir, 0o700); err != nil {
		return nil, err
	}
	files := &vmFiles{}
	d.vmFiles = files
	if files.hypervisor, err = keep(vmDir, "hypervisor", pinned.Hypervisor, 0o555); err != nil {
		return nil, err
	}
	if files.kernel, err = keep(vmDir, "kernel", pinned.Kernel, 0o444); err != nil {
		return nil, err
	}
	if files.initramfs, err = keep(vmDir, "initramfs", image, 0o444); err != nil {
		return nil, err
	}

	details := pinned.Details
	details["file_server"] = server
	details["file_server_sha256"] = serverSum
	details["file_server_version"] = serverVersion
	details["file_server_files"] = serverFiles
	details["memory_mb"] = int64(memory)
	details["cpus"] = int64(cpus)
	details["initramfs_bytes"] = int64(len(image))
	if _, err := d.rec.Append("microvm.ready", "", details); err != nil {
		return nil, err
	}
	d.log.Printf("microVM mode: %v, Linux %v, %s", details["hypervisor"], details["kernel"], serverVersion)
	fd := func(f *os.File) string { return fmt.Sprintf("/proc/self/fd/%d", f.Fd()) }
	return &world.MicroVM{
		Hypervisor:      fd(files.hypervisor),
		Kernel:          fd(files.kernel),
		Initramfs:       fd(files.initramfs),
		FileServer:      server,
		FileServerFiles: serverFiles,
		FileServerEnv:   serverEnv,
		MemoryMB:        memory,
		CPUs:            cpus,
	}, nil
}
