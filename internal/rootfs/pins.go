// Package rootfs pins, fetches, verifies and imports the Ubuntu base root
// filesystem that every world starts from.
//
// The pins in pins.json are the only base images polod will accept. They are
// the SHA-256 values Ubuntu publishes in SHA256SUMS next to the images.
package rootfs

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
)

//go:embed pins.json
var pinsJSON []byte

// Image is one pinned base image.
type Image struct {
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
}

// Pins is the content of pins.json.
type Pins struct {
	Release       string           `json:"release"`
	BaseURL       string           `json:"base_url"`
	ChecksumsFile string           `json:"checksums_file"`
	Images        map[string]Image `json:"images"`
}

// LoadPins returns the pins compiled into the binary.
func LoadPins() (*Pins, error) {
	var p Pins
	if err := json.Unmarshal(pinsJSON, &p); err != nil {
		return nil, fmt.Errorf("rootfs pins: %w", err)
	}
	if p.BaseURL == "" || p.ChecksumsFile == "" || len(p.Images) == 0 {
		return nil, fmt.Errorf("rootfs pins: incomplete")
	}
	for arch, img := range p.Images {
		if img.File == "" || len(img.SHA256) != 64 {
			return nil, fmt.Errorf("rootfs pins: bad entry for %s", arch)
		}
		if _, err := hex.DecodeString(img.SHA256); err != nil {
			return nil, fmt.Errorf("rootfs pins: bad sha256 for %s", arch)
		}
	}
	return &p, nil
}

// Arches lists the pinned architectures in a stable order.
func (p *Pins) Arches() []string {
	out := make([]string, 0, len(p.Images))
	for a := range p.Images {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

// For returns the pinned image for an architecture (a GOARCH value).
func (p *Pins) For(arch string) (Image, error) {
	img, ok := p.Images[arch]
	if !ok {
		return Image{}, fmt.Errorf("no pinned base image for architecture %q", arch)
	}
	return img, nil
}

// URL is where the image is downloaded from.
func (p *Pins) URL(img Image) string { return p.BaseURL + img.File }

// ChecksumsURL is where Ubuntu publishes the checksums for the images.
func (p *Pins) ChecksumsURL() string { return p.BaseURL + p.ChecksumsFile }

// FileSHA256 returns the hex SHA-256 of a file.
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

// VerifyTarball checks that the file at path is the pinned image for arch.
// It is the gate every base image passes before polod will unpack it.
func (p *Pins) VerifyTarball(path, arch string) (Image, error) {
	img, err := p.For(arch)
	if err != nil {
		return Image{}, err
	}
	got, err := FileSHA256(path)
	if err != nil {
		return Image{}, err
	}
	if got != img.SHA256 {
		return Image{}, fmt.Errorf("base image %s: sha256 %s does not match the pin %s", filepath.Base(path), got, img.SHA256)
	}
	return img, nil
}
