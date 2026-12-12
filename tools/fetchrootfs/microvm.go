package main

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"polo/internal/microvm"
)

// fetchMicroVM puts the pinned hypervisor and guest kernel for arch into
// dir/arch. Like the base image they are downloaded once, checked against
// their pins, and accepted from the cache without any network access after
// that. The kernel packages are also checked against the checksums Ubuntu
// publishes in its package list.
func fetchMicroVM(arch, dir string) error {
	pins, err := microvm.LoadPins()
	if err != nil {
		return err
	}
	if !pins.Supported(arch) {
		return fmt.Errorf("microVM mode has no pinned hypervisor and kernel for %s", arch)
	}
	dest := filepath.Join(dir, arch)
	if assets, err := pins.Verify(dest, arch); err == nil {
		fmt.Printf("microvm %s: %s holds the pinned files (%s; cached, no download)\n", arch, dest, assets.Version)
		return nil
	}
	if err := os.MkdirAll(filepath.Join(dest, "modules"), 0o755); err != nil {
		return err
	}
	client := &http.Client{Timeout: 15 * time.Minute}

	// The hypervisor: one static binary.
	hv := pins.Hypervisor.Binaries[arch]
	if err := download(client, pins.Hypervisor.BaseURL+hv.File, filepath.Join(dest, microvm.HypervisorFile), hv.SHA256, 0o755); err != nil {
		return err
	}
	fmt.Printf("microvm %s: %s %s, sha256 %s matches the pin\n", arch, pins.Hypervisor.Name, pins.Hypervisor.Version, hv.SHA256)

	// The guest kernel: two Ubuntu packages, from which a few files are
	// taken.
	k := pins.Kernel.Arches[arch]
	published, err := publishedPackages(client, pins.Kernel.Archive+k.Index)
	if err != nil {
		return fmt.Errorf("Ubuntu's package list: %w", err)
	}
	want := map[string]microvm.File{}
	for _, f := range k.Files {
		want[f.Path] = f
	}
	tmp, err := os.MkdirTemp(dest, "packages-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	for _, pkg := range k.Packages {
		if got, ok := published[pkg.File]; !ok || got != pkg.SHA256 {
			return fmt.Errorf("pin for %s (%s) differs from the checksum Ubuntu publishes (%q)", pkg.File, pkg.SHA256, got)
		}
		deb := filepath.Join(tmp, filepath.Base(pkg.File))
		if err := download(client, pins.Kernel.Archive+pkg.File, deb, pkg.SHA256, 0o644); err != nil {
			return err
		}
		fmt.Printf("microvm %s: %s, sha256 %s matches the pin and Ubuntu's published checksum\n", arch, pkg.Name, pkg.SHA256)
		if err := extract(deb, dest, want); err != nil {
			return fmt.Errorf("%s: %w", pkg.Name, err)
		}
	}
	if len(want) != 0 {
		for path := range want {
			return fmt.Errorf("the packages do not contain %s", path)
		}
	}
	assets, err := pins.Verify(dest, arch)
	if err != nil {
		return err
	}
	fmt.Printf("microvm %s: %s is complete: %s, kernel and %d modules, each matching its pin\n", arch, dest, assets.Version, len(assets.Modules))
	return nil
}

// download fetches url into path and accepts it only with the pinned
// checksum.
func download(client *http.Client, url, path, sha string, mode os.FileMode) error {
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s: %s", url, resp.Status)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".part-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmp, h), resp.Body); err != nil {
		tmp.Close()
		return fmt.Errorf("download %s: %w", url, err)
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != sha {
		return fmt.Errorf("downloaded %s has sha256 %s, the pin is %s", url, got, sha)
	}
	if err := os.Chmod(tmp.Name(), mode); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// publishedPackages reads an Ubuntu package list and returns, for every
// package file it names, the SHA-256 it publishes.
func publishedPackages(client *http.Client, url string) (map[string]string, error) {
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	zr, err := gzip.NewReader(resp.Body)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	var file, sum string
	sc := bufio.NewScanner(zr)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	flush := func() {
		if file != "" && sum != "" {
			out[file] = strings.ToLower(sum)
		}
		file, sum = "", ""
	}
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "":
			flush()
		case strings.HasPrefix(line, "Filename: "):
			file = strings.TrimPrefix(line, "Filename: ")
		case strings.HasPrefix(line, "SHA256: "):
			sum = strings.TrimPrefix(line, "SHA256: ")
		}
	}
	flush()
	return out, sc.Err()
}

// extract takes the wanted files out of a package and checks each against
// its pin. A package's content is compressed in a way the Go library does
// not read, so dpkg-deb unpacks it; nothing is installed.
func extract(deb, dest string, want map[string]microvm.File) error {
	cmd := exec.Command("dpkg-deb", "--fsys-tarfile", deb)
	cmd.Stderr = os.Stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("dpkg-deb is needed to unpack Ubuntu packages: %w", err)
	}
	tr := tar.NewReader(out)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			cmd.Process.Kill()
			cmd.Wait()
			return err
		}
		f, ok := want[strings.TrimPrefix(hdr.Name, "./")]
		if !ok || hdr.Typeflag != tar.TypeReg {
			continue
		}
		path := filepath.Join(dest, filepath.FromSlash(f.As))
		tmp, err := os.CreateTemp(filepath.Dir(path), ".part-*")
		if err != nil {
			return err
		}
		h := sha256.New()
		_, err = io.Copy(io.MultiWriter(tmp, h), tr)
		tmp.Close()
		if err == nil && hex.EncodeToString(h.Sum(nil)) != f.SHA256 {
			err = fmt.Errorf("%s has sha256 %s, the pin is %s", f.Path, hex.EncodeToString(h.Sum(nil)), f.SHA256)
		}
		if err == nil {
			err = os.Chmod(tmp.Name(), 0o644)
		}
		if err == nil {
			err = os.Rename(tmp.Name(), path)
		}
		if err != nil {
			os.Remove(tmp.Name())
			cmd.Process.Kill()
			cmd.Wait()
			return err
		}
		delete(want, f.Path)
	}
	io.Copy(io.Discard, out)
	return cmd.Wait()
}
