package world

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
)

// PutFile writes a file into a world's file tree on the owner's behalf, for
// example to install the agent's harness. The file belongs to world root.
//
// The write goes through an os.Root on the world's mounted root, with the
// world frozen or stopped, so nothing in the world can redirect it.
func (m *Manager) PutFile(name, dest string, content io.Reader, mode fs.FileMode) (string, int64, error) {
	w, err := m.get(name)
	if err != nil {
		return "", 0, err
	}
	rel := strings.TrimPrefix(path.Clean("/"+dest), "/")
	if rel == "" || strings.HasSuffix(dest, "/") {
		return "", 0, fmt.Errorf("%q is not a file path", dest)
	}
	w.op.Lock()
	defer w.op.Unlock()
	release, err := w.quiesce()
	if err != nil {
		return "", 0, err
	}
	defer release()

	root, err := os.OpenRoot(w.rootDir())
	if err != nil {
		return "", 0, err
	}
	defer root.Close()

	// Create missing parent directories, owned by world root.
	var dir string
	parts := strings.Split(rel, "/")
	for _, part := range parts[:len(parts)-1] {
		dir = path.Join(dir, part)
		info, err := root.Stat(dir)
		if err == nil {
			if !info.IsDir() {
				return "", 0, fmt.Errorf("/%s is not a directory", dir)
			}
			continue
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return "", 0, err
		}
		if err := root.Mkdir(dir, 0o755); err != nil {
			return "", 0, err
		}
		if err := root.Lchown(dir, IDBase, IDBase); err != nil {
			return "", 0, err
		}
	}
	if info, err := root.Lstat(rel); err == nil {
		if info.IsDir() {
			return "", 0, fmt.Errorf("/%s is a directory", rel)
		}
		if err := root.Remove(rel); err != nil {
			return "", 0, err
		}
	}
	f, err := root.OpenFile(rel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", 0, err
	}
	h := sha256.New()
	size, err := io.Copy(io.MultiWriter(f, h), content)
	if err != nil {
		f.Close()
		return "", 0, err
	}
	if err := f.Chown(IDBase, IDBase); err != nil {
		f.Close()
		return "", 0, err
	}
	if err := f.Chmod(mode.Perm()); err != nil {
		f.Close()
		return "", 0, err
	}
	if err := f.Close(); err != nil {
		return "", 0, err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if _, err := m.record("world.put", name, map[string]any{
		"path": "/" + rel, "size": size, "sha256": sum, "mode": fmt.Sprintf("%04o", mode.Perm()),
	}); err != nil {
		return "", 0, err
	}
	return sum, size, nil
}
