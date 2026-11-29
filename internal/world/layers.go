package world

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"polo/internal/sysx"
)

// --- the system layer -----------------------------------------------------

// SystemFile is one file of the system layer.
type SystemFile struct {
	Content []byte
	Mode    fs.FileMode
}

// DefaultSystemFiles are the files every world needs to find the gate.
func DefaultSystemFiles() map[string]SystemFile {
	return map[string]SystemFile{
		"etc/hosts": {Mode: 0o644, Content: []byte("127.0.0.1 localhost\n" + GateIP + " " + GateHost + "\n")},
		"etc/resolv.conf": {Mode: 0o644, Content: []byte(
			"# This world has no resolver and no route to one.\n" +
				"# Everything goes through the gatekeeper at " + GateHost + ".\n")},
	}
}

// buildSystemLayer writes the system layer and returns its directory. The
// directory is named after a hash of its content and never modified once
// complete, because running worlds use it as a lower layer.
func buildSystemLayer(layerDir string, files map[string]SystemFile) (string, error) {
	names := make([]string, 0, len(files))
	for name := range files {
		clean := filepath.Clean("/" + name)[1:]
		if clean == "" || clean != name {
			return "", fmt.Errorf("bad system file name %q", name)
		}
		names = append(names, name)
	}
	sort.Strings(names)
	h := sha256.New()
	for _, name := range names {
		fmt.Fprintf(h, "%s\x00%o\x00%d\x00", name, files[name].Mode.Perm(), len(files[name].Content))
		h.Write(files[name].Content)
	}
	dir := filepath.Join(layerDir, "sys-"+hex.EncodeToString(h.Sum(nil))[:16])
	if _, err := os.Stat(filepath.Join(dir, ".complete")); err == nil {
		return filepath.Join(dir, "layer"), nil
	}
	if err := os.RemoveAll(dir); err != nil {
		return "", err
	}
	layer := filepath.Join(dir, "layer")
	if err := os.MkdirAll(layer, 0o755); err != nil {
		return "", err
	}
	made := map[string]bool{}
	mkdirs := func(rel string) error {
		var path string
		for _, part := range strings.Split(rel, "/") {
			path = filepath.Join(path, part)
			if made[path] {
				continue
			}
			full := filepath.Join(layer, path)
			if err := os.Mkdir(full, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
				return err
			}
			if err := os.Lchown(full, IDBase, IDBase); err != nil {
				return err
			}
			made[path] = true
		}
		return nil
	}
	if err := os.Lchown(layer, IDBase, IDBase); err != nil {
		return "", err
	}
	for _, name := range names {
		if d := filepath.Dir(name); d != "." {
			if err := mkdirs(d); err != nil {
				return "", err
			}
		}
		full := filepath.Join(layer, name)
		if err := os.WriteFile(full, files[name].Content, 0o600); err != nil {
			return "", err
		}
		if err := os.Lchown(full, IDBase, IDBase); err != nil {
			return "", err
		}
		if err := os.Chmod(full, files[name].Mode.Perm()); err != nil {
			return "", err
		}
	}
	if err := os.WriteFile(filepath.Join(dir, ".complete"), nil, 0o600); err != nil {
		return "", err
	}
	return layer, nil
}

// --- overlay mounts -------------------------------------------------------

// lowerPaths resolves a world's layer references to directories, top first.
func (w *World) lowerPaths() ([]string, error) {
	var out []string
	for _, ref := range w.meta.Lowers {
		switch {
		case ref == "base":
			out = append(out, w.m.opts.BaseDir)
		case ref == "sys":
			out = append(out, w.m.sysDir)
		case strings.HasPrefix(ref, "snap:"):
			world, cp, ok := strings.Cut(strings.TrimPrefix(ref, "snap:"), "/")
			if !ok || !ValidName(world) || !validCheckpointID(cp) {
				return nil, fmt.Errorf("bad layer reference %q", ref)
			}
			out = append(out, filepath.Join(w.m.opts.Dir, world, "checkpoints", cp, "upper"))
		default:
			return nil, fmt.Errorf("bad layer reference %q", ref)
		}
	}
	for _, p := range out {
		if st, err := os.Stat(p); err != nil || !st.IsDir() {
			return nil, fmt.Errorf("layer %s is missing", p)
		}
	}
	return out, nil
}

func validCheckpointID(s string) bool {
	if len(s) < 2 || len(s) > 12 || s[0] != 'c' {
		return false
	}
	for _, c := range s[1:] {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// overlayFlags: a world's root never honours device nodes or set-id bits.
const overlayFlags = syscall.MS_NODEV | syscall.MS_NOSUID

// overlayFeatures pins the overlay features that change the on-disk format
// of the writable layer, so that a snapshot of it is a plain tree with
// whiteouts and opaque markers and nothing else.
const overlayFeatures = "index=off,metacopy=off,redirect_dir=off"

func isMountPoint(dir string) bool {
	var st, parent syscall.Stat_t
	if syscall.Lstat(dir, &st) != nil || syscall.Lstat(filepath.Dir(dir), &parent) != nil {
		return false
	}
	return st.Dev != parent.Dev
}

// mountRoot mounts the world's root filesystem on the host, if it is not
// mounted yet.
func (w *World) mountRoot() error {
	if isMountPoint(w.rootDir()) {
		return nil
	}
	lowers, err := w.lowerPaths()
	if err != nil {
		return err
	}
	opts := "lowerdir=" + strings.Join(lowers, ":") + ",upperdir=" + w.upperDir() + ",workdir=" + w.workDir() + "," + overlayFeatures
	if len(opts) > 4000 {
		return errors.New("too many layers for one overlay mount; this world is forked too deeply")
	}
	if err := syscall.Mount("overlay", w.rootDir(), "overlay", overlayFlags, opts); err != nil {
		return fmt.Errorf("mount overlay for %s: %w", w.meta.Name, err)
	}
	return nil
}

// mountLowerView mounts the world's lower layers alone, read-only. It is how
// polod asks the kernel what the world looked like before its own changes.
func (w *World) mountLowerView() error {
	if isMountPoint(w.lowerViewDir()) {
		return nil
	}
	lowers, err := w.lowerPaths()
	if err != nil {
		return err
	}
	if len(lowers) < 2 {
		return errors.New("a lower view needs at least two layers")
	}
	opts := "lowerdir=" + strings.Join(lowers, ":") + "," + overlayFeatures
	if err := syscall.Mount("overlay", w.lowerViewDir(), "overlay", overlayFlags|syscall.MS_RDONLY, opts); err != nil {
		return fmt.Errorf("mount lower view for %s: %w", w.meta.Name, err)
	}
	return nil
}

// unmountAll unmounts everything mounted at dir.
func unmountAll(dir string) {
	for i := 0; i < 50 && isMountPoint(dir); i++ {
		err := syscall.Unmount(dir, 0)
		if err == nil {
			continue
		}
		if errors.Is(err, syscall.EBUSY) && i < 20 {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		// Still busy: detach it, so that it goes away when its last user does.
		syscall.Unmount(dir, syscall.MNT_DETACH)
	}
}

// --- extended attributes --------------------------------------------------

const opaqueXattr = "trusted.overlay.opaque"

// skipXattrs are bookkeeping attributes that overlayfs keeps on a live
// writable layer. They refer to inodes of that one mount and must not be
// carried into a copy.
var skipXattrs = map[string]bool{
	"trusted.overlay.origin":   true,
	"trusted.overlay.impure":   true,
	"trusted.overlay.nlink":    true,
	"trusted.overlay.upper":    true,
	"trusted.overlay.uuid":     true,
	"trusted.overlay.protattr": true,
}

func isOpaque(path string) bool {
	v, err := sysx.Lgetxattr(path, opaqueXattr)
	return err == nil && len(v) == 1 && v[0] == 'y'
}

func copyXattrs(src, dst string) error {
	names, err := sysx.Llistxattr(src)
	if err != nil {
		return fmt.Errorf("list attributes of %s: %w", src, err)
	}
	for _, name := range names {
		if skipXattrs[name] {
			continue
		}
		v, err := sysx.Lgetxattr(src, name)
		if err != nil {
			if errors.Is(err, syscall.ENODATA) {
				continue
			}
			return fmt.Errorf("read %s of %s: %w", name, src, err)
		}
		if err := sysx.Lsetxattr(dst, name, v); err != nil {
			return fmt.Errorf("set %s on %s: %w", name, dst, err)
		}
	}
	return nil
}

// --- copying a writable layer ---------------------------------------------

// isWhiteout reports whether st is an overlay whiteout: a character device
// with device number 0.
func isWhiteout(st *syscall.Stat_t) bool {
	return st.Mode&syscall.S_IFMT == syscall.S_IFCHR && st.Rdev == 0
}

type inodeKey struct{ dev, ino uint64 }

// copyTree copies the directory tree at src to dst, which must not exist.
// It is used on writable layers only: it never follows a symbolic link, and
// it preserves owners, modes, times, hard links, whiteouts and extended
// attributes (including the overlay's opaque markers).
//
// The caller guarantees that nothing writes to src meanwhile: the world is
// stopped or frozen.
func copyTree(src, dst string) error {
	return copyEntry(src, dst, map[inodeKey]string{})
}

func copyEntry(src, dst string, links map[inodeKey]string) error {
	var st syscall.Stat_t
	if err := syscall.Lstat(src, &st); err != nil {
		return fmt.Errorf("lstat %s: %w", src, err)
	}
	perm := st.Mode & 0o7777

	switch st.Mode & syscall.S_IFMT {
	case syscall.S_IFDIR:
		if err := syscall.Mkdir(dst, 0o700); err != nil {
			return fmt.Errorf("mkdir %s: %w", dst, err)
		}
		entries, err := os.ReadDir(src)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if err := copyEntry(filepath.Join(src, e.Name()), filepath.Join(dst, e.Name()), links); err != nil {
				return err
			}
		}

	case syscall.S_IFREG:
		key := inodeKey{uint64(st.Dev), st.Ino}
		if st.Nlink > 1 {
			if first, ok := links[key]; ok {
				return os.Link(first, dst)
			}
			links[key] = dst
		}
		if err := copyFile(src, dst); err != nil {
			return err
		}

	case syscall.S_IFLNK:
		target, err := os.Readlink(src)
		if err != nil {
			return err
		}
		if err := os.Symlink(target, dst); err != nil {
			return err
		}

	case syscall.S_IFCHR, syscall.S_IFBLK, syscall.S_IFIFO, syscall.S_IFSOCK:
		// Whiteouts are character devices 0:0. A world cannot create any
		// other device node, and its root is mounted nodev in any case.
		if err := syscall.Mknod(dst, st.Mode, int(st.Rdev)); err != nil {
			return fmt.Errorf("mknod %s: %w", dst, err)
		}

	default:
		return fmt.Errorf("%s: unknown file type %o", src, st.Mode&syscall.S_IFMT)
	}

	if err := copyXattrs(src, dst); err != nil {
		return err
	}
	if err := os.Lchown(dst, int(st.Uid), int(st.Gid)); err != nil {
		return err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFLNK {
		// After the owner: changing the owner clears set-id bits.
		if err := syscall.Chmod(dst, perm); err != nil {
			return fmt.Errorf("chmod %s: %w", dst, err)
		}
	}
	if err := sysx.Lutimes(dst, st.Atim, st.Mtim); err != nil {
		return fmt.Errorf("set times of %s: %w", dst, err)
	}
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.OpenFile(src, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return fmt.Errorf("copy %s: %w", src, err)
	}
	return out.Close()
}

// --- hashing a file tree --------------------------------------------------

// TreeHasher computes the hash of a file tree: for every entry its path,
// type, permission bits, owner and group as the world sees them, size,
// modification time, link target or device number, and for regular files
// the SHA-256 of the content. Two trees with the same hash look the same to
// anything running in the world.
//
// The tree is read through an os.Root, so a symbolic link inside it can
// never lead the walk out of it.
func hashTree(dir string) (string, int, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", 0, err
	}
	defer root.Close()

	h := sha256.New()
	out := bufio.NewWriter(h)
	count := 0
	err = fs.WalkDir(root.FS(), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := root.Lstat(path)
		if err != nil {
			return err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("%s: no stat data", path)
		}
		count++
		var extra string
		var size int64
		kind := byte('?')
		switch st.Mode & syscall.S_IFMT {
		case syscall.S_IFDIR:
			kind = 'd'
		case syscall.S_IFREG:
			kind = 'f'
			size = st.Size
			sum, err := hashFile(root, path)
			if err != nil {
				return err
			}
			extra = sum
		case syscall.S_IFLNK:
			kind = 'l'
			target, err := root.Readlink(path)
			if err != nil {
				return err
			}
			extra = target
		case syscall.S_IFCHR:
			kind = 'c'
			extra = fmt.Sprint(st.Rdev)
		case syscall.S_IFBLK:
			kind = 'b'
			extra = fmt.Sprint(st.Rdev)
		case syscall.S_IFIFO:
			kind = 'p'
		case syscall.S_IFSOCK:
			kind = 's'
		}
		fmt.Fprintf(out, "%q %c %o %d %d %d %d.%09d %q\n", path, kind, st.Mode&0o7777,
			int64(st.Uid)-IDBase, int64(st.Gid)-IDBase, size, st.Mtim.Sec, st.Mtim.Nsec, extra)
		return nil
	})
	if err != nil {
		return "", 0, err
	}
	if err := out.Flush(); err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), count, nil
}

func hashFile(root *os.Root, path string) (string, error) {
	f, err := root.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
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

// --- cgroups --------------------------------------------------------------

// Cgroup2Mount finds where the cgroup v2 hierarchy is mounted.
func Cgroup2Mount() (string, error) {
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(data), "\n") {
		// "... mountpoint options - fstype source superoptions"
		before, after, ok := strings.Cut(line, " - ")
		if !ok {
			continue
		}
		if fields := strings.Fields(after); len(fields) > 0 && fields[0] == "cgroup2" {
			if pre := strings.Fields(before); len(pre) >= 5 {
				return pre[4], nil
			}
		}
	}
	return "", errors.New("no cgroup v2 hierarchy is mounted; polod needs one to freeze and stop worlds")
}

// prepareCgroup creates polod's own directory in the cgroup v2 hierarchy and
// clears out what a previous run left in it.
func prepareCgroup(name string) (string, error) {
	if name == "" {
		name = "polod"
	}
	if strings.ContainsAny(name, "/.") {
		return "", fmt.Errorf("bad cgroup name %q", name)
	}
	mount, err := Cgroup2Mount()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(mount, name)
	if err := os.Mkdir(dir, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
		return "", err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	for _, e := range entries {
		if e.IsDir() {
			killCgroup(filepath.Join(dir, e.Name()))
			removeCgroup(filepath.Join(dir, e.Name()))
		}
	}
	return dir, nil
}

func killCgroup(dir string) {
	os.WriteFile(filepath.Join(dir, "cgroup.kill"), []byte("1"), 0)
}

// removeCgroup removes a cgroup once it is empty, waiting briefly for its
// processes to be gone.
func removeCgroup(dir string) {
	for i := 0; i < 100; i++ {
		err := syscall.Rmdir(dir)
		if err == nil || errors.Is(err, syscall.ENOENT) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// freezeCgroup stops (or resumes) every process in a cgroup and waits until
// the kernel confirms it.
func freezeCgroup(dir string, freeze bool) error {
	value, want := "0", "frozen 0"
	if freeze {
		value, want = "1", "frozen 1"
	}
	if err := os.WriteFile(filepath.Join(dir, "cgroup.freeze"), []byte(value), 0); err != nil {
		return err
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		data, err := os.ReadFile(filepath.Join(dir, "cgroup.events"))
		if err != nil {
			return err
		}
		if strings.Contains(string(data), want) {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("cgroup %s did not reach %q", dir, want)
		}
		time.Sleep(2 * time.Millisecond)
	}
}
