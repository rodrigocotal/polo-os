package rootfs

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"

	"polo/internal/sysx"
)

// Import unpacks the pinned base image for the running architecture into the
// cache directory, with every user and group id shifted by shift, and returns
// the directory that holds the unpacked tree. It is a no-op when the tree is
// already there.
//
// The shift is what makes "root" inside a world an ordinary id outside: the
// world's user namespace maps id 0 to shift, and the files are stored with
// the ids the host sees.
//
// rootfsDir is where the tarball is looked for. Only a tarball whose SHA-256
// matches the pin compiled into this binary is unpacked.
func Import(rootfsDir, cacheDir string, shift uint32) (string, error) {
	pins, err := LoadPins()
	if err != nil {
		return "", err
	}
	img, err := pins.For(runtime.GOARCH)
	if err != nil {
		return "", err
	}
	dest := filepath.Join(cacheDir, fmt.Sprintf("%s-shift%d", img.SHA256[:16], shift))
	tree := filepath.Join(dest, "rootfs")
	marker := filepath.Join(dest, "complete")

	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return "", err
	}
	// Several polod instances may share one cache (the tests do).
	lock, err := os.OpenFile(filepath.Join(cacheDir, "import.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return "", err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return "", err
	}
	if _, err := os.Stat(marker); err == nil {
		return tree, nil
	}

	if rootfsDir == "" {
		return "", errors.New("no base image: set POLO_ROOTFS_DIR to the directory that holds the pinned tarball (make rootfs downloads it)")
	}
	tarball := filepath.Join(rootfsDir, img.File)
	if _, err := pins.VerifyTarball(tarball, runtime.GOARCH); err != nil {
		return "", fmt.Errorf("base image: %w", err)
	}

	// Start from nothing: a previous attempt may have been interrupted.
	if err := os.RemoveAll(dest); err != nil {
		return "", err
	}
	if err := os.MkdirAll(tree, 0o755); err != nil {
		return "", err
	}
	if err := unpack(tarball, tree, shift); err != nil {
		os.RemoveAll(dest)
		return "", fmt.Errorf("unpack %s: %w", img.File, err)
	}
	if err := os.WriteFile(marker, []byte(img.SHA256+"\n"), 0o644); err != nil {
		return "", err
	}
	return tree, nil
}

// unpack extracts a gzip-compressed tar archive into dir. All paths are
// resolved through an os.Root, so no entry can be written outside dir even
// if the archive were hostile; it is not, since its hash was just checked.
func unpack(tarball, dir string, shift uint32) error {
	f, err := os.Open(tarball)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()

	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	if err := os.Lchown(dir, int(shift), int(shift)); err != nil {
		return err
	}

	type dirMeta struct {
		name  string
		mode  fs.FileMode
		mtime time.Time
	}
	var dirs []dirMeta

	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		name := path.Clean("/" + hdr.Name)[1:]
		if name == "" {
			// The archive's entry for the root directory itself.
			dirs = append(dirs, dirMeta{".", fileMode(hdr), hdr.ModTime})
			continue
		}
		uid, gid := int(uint32(hdr.Uid)+shift), int(uint32(hdr.Gid)+shift)

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := root.Mkdir(name, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
				return err
			}
			if err := root.Lchown(name, uid, gid); err != nil {
				return err
			}
			dirs = append(dirs, dirMeta{name, fileMode(hdr), hdr.ModTime})

		case tar.TypeReg:
			out, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			if err != nil {
				return err
			}
			if _, err := io.Copy(out, tr); err != nil {
				out.Close()
				return err
			}
			// Owner first: changing the owner clears set-id bits.
			if err := out.Chown(uid, gid); err != nil {
				out.Close()
				return err
			}
			if err := out.Chmod(fileMode(hdr)); err != nil {
				out.Close()
				return err
			}
			if err := out.Close(); err != nil {
				return err
			}
			if err := root.Chtimes(name, hdr.ModTime, hdr.ModTime); err != nil {
				return err
			}

		case tar.TypeSymlink:
			if err := root.Symlink(hdr.Linkname, name); err != nil {
				return err
			}
			if err := root.Lchown(name, uid, gid); err != nil {
				return err
			}
			if err := lutimes(filepath.Join(dir, name), hdr.ModTime); err != nil {
				return err
			}

		case tar.TypeLink:
			target := path.Clean("/" + hdr.Linkname)[1:]
			if err := root.Link(target, name); err != nil {
				return err
			}

		case tar.TypeFifo:
			if err := syscall.Mkfifo(filepath.Join(dir, name), uint32(hdr.Mode&0o7777)); err != nil {
				return err
			}
			if err := root.Lchown(name, uid, gid); err != nil {
				return err
			}

		case tar.TypeChar, tar.TypeBlock:
			// Device nodes are not unpacked. A world gets its devices from
			// its init, and its root filesystem is mounted nodev.
			continue

		case tar.TypeXGlobalHeader, tar.TypeXHeader:
			continue

		default:
			return fmt.Errorf("%s: unsupported entry type %q", hdr.Name, hdr.Typeflag)
		}
	}

	// Directory modes and times last, deepest first, so that writing into a
	// directory does not disturb what was set on it.
	sort.Slice(dirs, func(i, j int) bool { return strings.Count(dirs[i].name, "/") > strings.Count(dirs[j].name, "/") })
	for _, d := range dirs {
		if err := root.Chmod(d.name, d.mode); err != nil {
			return err
		}
		if err := root.Chtimes(d.name, d.mtime, d.mtime); err != nil {
			return err
		}
	}
	return nil
}

// fileMode converts a tar header's mode, including the set-id and sticky bits.
func fileMode(hdr *tar.Header) fs.FileMode {
	mode := fs.FileMode(hdr.Mode & 0o777)
	if hdr.Mode&0o4000 != 0 {
		mode |= fs.ModeSetuid
	}
	if hdr.Mode&0o2000 != 0 {
		mode |= fs.ModeSetgid
	}
	if hdr.Mode&0o1000 != 0 {
		mode |= fs.ModeSticky
	}
	return mode
}

// lutimes sets the modification time of a path without following a symlink.
func lutimes(path string, t time.Time) error {
	ts := syscall.NsecToTimespec(t.UnixNano())
	return sysx.Lutimes(path, ts, ts)
}
