// Command fetchrootfs downloads the pinned Ubuntu base root filesystem and
// verifies it. It is the only part of the repository that talks to the
// outside network, and it only ever fetches pinned files and the checksum
// lists Ubuntu publishes for them: the base image, and with -microvm the
// hypervisor and the guest kernel of microVM mode.
//
// A cached file whose SHA-256 matches the pin is accepted without any
// network access, so builds, tests and the demo run offline after the first
// download.
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"polo/internal/rootfs"
)

func main() {
	arch := flag.String("arch", runtime.GOARCH, "architecture to fetch (amd64 or arm64), or \"all\"")
	dir := flag.String("dir", ".cache/rootfs", "directory that holds downloaded images")
	vm := flag.String("microvm", "", "instead of the base image, fetch the pinned hypervisor and guest kernel of microVM mode into this directory")
	flag.Parse()
	if *vm != "" {
		if *arch == "all" {
			fatal(fmt.Errorf("-microvm needs one architecture"))
		}
		if err := fetchMicroVM(*arch, *vm); err != nil {
			fatal(err)
		}
		return
	}

	pins, err := rootfs.LoadPins()
	if err != nil {
		fatal(err)
	}
	arches := []string{*arch}
	if *arch == "all" {
		arches = pins.Arches()
	}
	for _, a := range arches {
		if err := fetch(pins, a, *dir); err != nil {
			fatal(err)
		}
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "fetchrootfs:", err)
	os.Exit(1)
}

func fetch(pins *rootfs.Pins, arch, dir string) error {
	img, err := pins.For(arch)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	dest := filepath.Join(dir, img.File)
	if _, err := os.Stat(dest); err == nil {
		if _, err := pins.VerifyTarball(dest, arch); err == nil {
			fmt.Printf("rootfs %s: %s matches the pinned sha256 %s (cached, no download)\n", arch, dest, img.SHA256)
			return nil
		}
		fmt.Printf("rootfs %s: cached file does not match the pin, downloading again\n", arch)
		if err := os.Remove(dest); err != nil {
			return err
		}
	}

	client := &http.Client{Timeout: 10 * time.Minute}

	// The pin must be the value Ubuntu publishes for this file.
	published, err := publishedChecksum(client, pins.ChecksumsURL(), img.File)
	if err != nil {
		return fmt.Errorf("published checksums: %w", err)
	}
	if published != img.SHA256 {
		return fmt.Errorf("pin for %s (%s) differs from the checksum Ubuntu publishes (%s)", img.File, img.SHA256, published)
	}

	tmp, err := os.CreateTemp(dir, img.File+".part-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	resp, err := client.Get(pins.URL(img))
	if err != nil {
		tmp.Close()
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		tmp.Close()
		return fmt.Errorf("download %s: %s", pins.URL(img), resp.Status)
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), resp.Body)
	if err != nil {
		tmp.Close()
		return fmt.Errorf("download %s: %w", pins.URL(img), err)
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != img.SHA256 {
		return fmt.Errorf("downloaded %s has sha256 %s, the pin is %s", img.File, got, img.SHA256)
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), dest); err != nil {
		return err
	}
	fmt.Printf("rootfs %s: downloaded %s (%d bytes), sha256 %s matches the pin and Ubuntu's published checksum\n", arch, dest, n, got)
	return nil
}

// publishedChecksum reads Ubuntu's SHA256SUMS and returns the entry for file.
func publishedChecksum(client *http.Client, url, file string) (string, error) {
	resp, err := client.Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s: %s", url, resp.Status)
	}
	sc := bufio.NewScanner(io.LimitReader(resp.Body, 1<<20))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) != 2 {
			continue
		}
		if strings.TrimPrefix(fields[1], "*") == file {
			return strings.ToLower(fields[0]), nil
		}
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	return "", fmt.Errorf("%s has no entry for %s", url, file)
}
