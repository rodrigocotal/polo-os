// Package microvm holds what microVM mode needs besides polod itself: the
// pins of the hypervisor and of the guest kernel, the check of those files
// before they are used, and the initramfs a world's VM boots from.
//
// The hypervisor is Cloud Hypervisor, a static binary from its release page.
// The guest kernel is the kernel Ubuntu 24.04 was released with, taken from
// Ubuntu's own packages: the kernel image and the four modules a world's VM
// needs (vsock and virtio-fs). Everything is pinned by SHA-256, the files as
// downloaded and the files as used.
package microvm

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

//go:embed pins.json
var pinsJSON []byte

// Pins are the pinned files of microVM mode.
type Pins struct {
	Hypervisor struct {
		Name     string            `json:"name"`
		Version  string            `json:"version"`
		BaseURL  string            `json:"base_url"`
		Binaries map[string]Binary `json:"binaries"`
	} `json:"hypervisor"`
	Kernel struct {
		Release string                `json:"release"`
		Archive string                `json:"archive"`
		Arches  map[string]KernelArch `json:"arches"`
		// Modules are the module files in the order they are loaded.
		Modules []string `json:"modules"`
	} `json:"kernel"`
}

// Binary is one downloadable file.
type Binary struct {
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
}

// KernelArch is the guest kernel for one architecture.
type KernelArch struct {
	// Index is Ubuntu's package list, which publishes each package's
	// checksum.
	Index    string    `json:"index"`
	Packages []Package `json:"packages"`
	Files    []File    `json:"files"`
}

// Package is one Ubuntu package.
type Package struct {
	Name   string `json:"name"`
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
}

// File is one file taken out of the packages.
type File struct {
	// Path is the file's path inside its package.
	Path string `json:"path"`
	// As is where it is kept, relative to the directory for its
	// architecture.
	As     string `json:"as"`
	SHA256 string `json:"sha256"`
}

// LoadPins returns the pins compiled into this binary.
func LoadPins() (*Pins, error) {
	var p Pins
	if err := json.Unmarshal(pinsJSON, &p); err != nil {
		return nil, fmt.Errorf("microvm pins: %w", err)
	}
	return &p, nil
}

// HypervisorFile is the name the hypervisor is kept under.
const HypervisorFile = "cloud-hypervisor"

// Assets are the verified files microVM mode runs.
type Assets struct {
	Dir        string
	Hypervisor string
	Kernel     string
	// Modules are the module files in load order.
	Modules []string
	// Version describes them for the record.
	Version string
}

// Supported reports whether microVM mode has pins for an architecture.
func (p *Pins) Supported(arch string) bool {
	_, hv := p.Hypervisor.Binaries[arch]
	_, k := p.Kernel.Arches[arch]
	return hv && k
}

// Verify checks that the directory for arch holds exactly the pinned files
// and returns them. polod runs nothing as a hypervisor or a guest kernel
// that has not passed this check.
func (p *Pins) Verify(dir, arch string) (*Assets, error) {
	if !p.Supported(arch) {
		return nil, fmt.Errorf("microVM mode has no pinned hypervisor and kernel for %s", arch)
	}
	a := &Assets{Dir: dir, Version: p.Hypervisor.Name + " " + p.Hypervisor.Version + ", Linux " + p.Kernel.Release}
	a.Hypervisor = filepath.Join(dir, HypervisorFile)
	if err := checkFile(a.Hypervisor, p.Hypervisor.Binaries[arch].SHA256); err != nil {
		return nil, err
	}
	byName := map[string]string{}
	for _, f := range p.Kernel.Arches[arch].Files {
		path := filepath.Join(dir, filepath.FromSlash(f.As))
		if err := checkFile(path, f.SHA256); err != nil {
			return nil, err
		}
		byName[filepath.Base(f.As)] = path
	}
	a.Kernel = byName["vmlinuz"]
	if a.Kernel == "" {
		return nil, fmt.Errorf("microvm pins name no kernel image for %s", arch)
	}
	for _, m := range p.Kernel.Modules {
		path, ok := byName[m]
		if !ok {
			return nil, fmt.Errorf("microvm pins: module %s is not among the pinned files", m)
		}
		a.Modules = append(a.Modules, path)
	}
	return a, nil
}

// Module is one kernel module of the guest: its file name and its bytes.
type Module struct {
	Name string
	Data []byte
}

// Loaded are the pinned files, read and checked. What polod runs is these
// bytes, whatever happens afterwards to the files they were read from.
type Loaded struct {
	Hypervisor []byte
	Kernel     []byte
	// Modules are in load order.
	Modules []Module
	// Details describe the files for the record.
	Details map[string]any
}

// readChecked reads a file and checks the SHA-256 of what was read.
func readChecked(path, want string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("microVM mode: %w (run \"make microvm\" to fetch the pinned hypervisor and guest kernel)", err)
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != want {
		return nil, fmt.Errorf("microVM mode: %s has SHA-256 %s, the pin is %s", path, got, want)
	}
	return data, nil
}

// Load reads the pinned files from the directory for arch and checks each
// against its pin. polod runs nothing as a hypervisor or a guest kernel
// that has not passed this check.
func (p *Pins) Load(dir, arch string) (*Loaded, error) {
	if !p.Supported(arch) {
		return nil, fmt.Errorf("microVM mode has no pinned hypervisor and kernel for %s", arch)
	}
	l := &Loaded{Details: map[string]any{
		"hypervisor": p.Hypervisor.Name + " " + p.Hypervisor.Version, "hypervisor_sha256": p.Hypervisor.Binaries[arch].SHA256,
		"kernel": p.Kernel.Release,
	}}
	var err error
	if l.Hypervisor, err = readChecked(filepath.Join(dir, HypervisorFile), p.Hypervisor.Binaries[arch].SHA256); err != nil {
		return nil, err
	}
	pinned := map[string]File{}
	for _, f := range p.Kernel.Arches[arch].Files {
		pinned[filepath.Base(f.As)] = f
	}
	kernel, ok := pinned["vmlinuz"]
	if !ok {
		return nil, fmt.Errorf("microvm pins name no kernel image for %s", arch)
	}
	if l.Kernel, err = readChecked(filepath.Join(dir, filepath.FromSlash(kernel.As)), kernel.SHA256); err != nil {
		return nil, err
	}
	l.Details["kernel_sha256"] = kernel.SHA256
	for _, name := range p.Kernel.Modules {
		f, ok := pinned[name]
		if !ok {
			return nil, fmt.Errorf("microvm pins: module %s is not among the pinned files", name)
		}
		data, err := readChecked(filepath.Join(dir, filepath.FromSlash(f.As)), f.SHA256)
		if err != nil {
			return nil, err
		}
		l.Modules = append(l.Modules, Module{Name: name, Data: data})
	}
	return l, nil
}

// FileSHA256 returns the SHA-256 of a file.
func FileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func checkFile(path, want string) error {
	got, err := FileSHA256(path)
	if err != nil {
		return fmt.Errorf("microVM mode: %w (run \"make microvm\" to fetch the pinned hypervisor and guest kernel)", err)
	}
	if got != want {
		return fmt.Errorf("microVM mode: %s has SHA-256 %s, the pin is %s", path, got, want)
	}
	return nil
}
