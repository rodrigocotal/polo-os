package microvm

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestPinsAreComplete(t *testing.T) {
	p, err := LoadPins()
	if err != nil {
		t.Fatal(err)
	}
	if !p.Supported("amd64") {
		t.Fatal("no pins for amd64")
	}
	if p.Supported("riscv64") {
		t.Fatal("pins claimed for an architecture that has none")
	}
	for arch, k := range p.Kernel.Arches {
		have := map[string]bool{}
		for _, f := range k.Files {
			if len(f.SHA256) != 64 || f.Path == "" || f.As == "" {
				t.Errorf("%s: incomplete file pin %+v", arch, f)
			}
			have[filepath.Base(f.As)] = true
		}
		if !have["vmlinuz"] {
			t.Errorf("%s: no kernel image", arch)
		}
		for _, m := range p.Kernel.Modules {
			if !have[m] {
				t.Errorf("%s: module %s is to be loaded but is not pinned", arch, m)
			}
		}
		for _, pkg := range k.Packages {
			if len(pkg.SHA256) != 64 || pkg.File == "" || pkg.Name == "" {
				t.Errorf("%s: incomplete package pin %+v", arch, pkg)
			}
		}
		if b := p.Hypervisor.Binaries[arch]; len(b.SHA256) != 64 || b.File == "" {
			t.Errorf("%s: incomplete hypervisor pin %+v", arch, b)
		}
	}
}

func TestVerifyRejectsAnythingButThePinnedFiles(t *testing.T) {
	p, err := LoadPins()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if _, err := p.Verify(dir, "amd64"); err == nil {
		t.Fatal("an empty directory passed")
	}
	// Files with the right names and the wrong content.
	os.MkdirAll(filepath.Join(dir, "modules"), 0o755)
	os.WriteFile(filepath.Join(dir, HypervisorFile), []byte("not the hypervisor"), 0o755)
	for _, f := range p.Kernel.Arches["amd64"].Files {
		os.WriteFile(filepath.Join(dir, f.As), []byte("not the kernel"), 0o644)
	}
	if _, err := p.Verify(dir, "amd64"); err == nil {
		t.Fatal("files with the right names and the wrong content passed")
	}
	if _, err := p.Verify(dir, "riscv64"); err == nil {
		t.Fatal("an architecture without pins passed")
	}
	// The same holds for the check polod itself makes before it runs
	// anything.
	if _, err := p.Load(dir, "amd64"); err == nil {
		t.Fatal("files with the right names and the wrong content were loaded for use")
	}
	if _, err := p.Load(t.TempDir(), "amd64"); err == nil {
		t.Fatal("an empty directory was loaded for use")
	}
	if _, err := p.Load(dir, "riscv64"); err == nil {
		t.Fatal("an architecture without pins was loaded for use")
	}
	_ = runtime.GOARCH
}

func TestInitramfsRoundTrip(t *testing.T) {
	mods := []Module{
		{Name: "b.ko.zst", Data: []byte("module b, with an odd length!")},
		{Name: "a.ko.zst", Data: bytes.Repeat([]byte{0xab}, 4096)},
	}
	init := bytes.Repeat([]byte("init"), 1001)
	img, err := BuildInitramfs(init, mods)
	if err != nil {
		t.Fatal(err)
	}
	if len(img)%512 != 0 {
		t.Fatalf("the image is %d bytes, not a multiple of 512", len(img))
	}
	got, err := ReadInitramfs(img)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got["init"], init) {
		t.Fatal("the init program did not survive")
	}
	if string(got["modules/b.ko.zst"]) != "module b, with an odd length!" || len(got["modules/a.ko.zst"]) != 4096 {
		t.Fatal("the modules did not survive")
	}
	for _, d := range []string{"dev", "proc", "sys", "run", "newroot", "modules"} {
		if _, ok := got[d]; !ok {
			t.Errorf("no %s directory", d)
		}
	}
	// The same input gives the same image: nothing in it depends on when
	// or where it was built.
	again, _ := BuildInitramfs(init, mods)
	if !bytes.Equal(img, again) {
		t.Fatal("two builds of the same initramfs differ")
	}
	// The load order is the order given, not the order of the names.
	if string(got["modules/order"]) != "b.ko.zst\na.ko.zst\n" {
		t.Fatalf("load order: %q", got["modules/order"])
	}
	// A module cannot name its way out of /modules or replace the list.
	for _, name := range []string{"", "../init", "x/y.ko", "order"} {
		if _, err := BuildInitramfs(init, []Module{{Name: name, Data: []byte("x")}}); err == nil {
			t.Errorf("a module named %q was accepted", name)
		}
	}
}
