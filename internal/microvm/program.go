package microvm

import (
	"context"
	"debug/elf"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// ProgramFiles returns the host files a program needs in order to start,
// the program included, and the environment it must be started with so
// that it finds them when they are all it has.
//
// A world's file server is such a program: it runs in a filesystem that
// holds these files and nothing else of the host.
//
// A static program needs only itself. Any other names its loader, and the
// loader is asked which libraries it would load for the program ("--list",
// which the loaders of the GNU and musl C libraries both have). The program
// itself is not run for this.
func ProgramFiles(program string) (files, env []string, err error) {
	if !filepath.IsAbs(program) || filepath.Clean(program) != program {
		return nil, nil, fmt.Errorf("%q is not a plain absolute path", program)
	}
	loader, err := programLoader(program)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", program, err)
	}
	if loader == "" {
		return []string{program}, nil, nil
	}
	if !filepath.IsAbs(loader) || filepath.Clean(loader) != loader {
		return nil, nil, fmt.Errorf("%s names the loader %q, which is not a plain absolute path", program, loader)
	}
	// An empty environment: the answer must not depend on polod's own. And
	// a time limit: polod waits for this before it starts.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	list := exec.CommandContext(ctx, loader, "--list", program)
	list.Env = []string{}
	out, err := list.Output()
	if err != nil {
		return nil, nil, fmt.Errorf("ask %s which libraries %s loads: %w", loader, program, err)
	}
	libraries, others, err := parseLoaded(string(out))
	if err != nil {
		return nil, nil, fmt.Errorf("%s --list %s: %w", loader, program, err)
	}
	files = unique(append(append([]string{program, loader}, libraries...), others...))
	// The loader looks for each library by name. In a filesystem with no
	// loader cache it is told where: the directories the libraries were
	// found in, where they will be again.
	var dirs []string
	for _, lib := range libraries {
		dir := filepath.Dir(lib)
		if strings.ContainsAny(dir, ":;") {
			return nil, nil, fmt.Errorf("the directory of %s cannot be named in a library path", lib)
		}
		dirs = append(dirs, dir)
	}
	if len(dirs) > 0 {
		env = []string{"LD_LIBRARY_PATH=" + strings.Join(unique(dirs), ":")}
	}
	return files, env, nil
}

// unique returns list without repeats, in the same order.
func unique(list []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, item := range list {
		if !seen[item] {
			seen[item] = true
			out = append(out, item)
		}
	}
	return out
}

// programLoader returns the loader an ELF program names, or "" if it is
// static.
func programLoader(program string) (string, error) {
	f, err := elf.Open(program)
	if err != nil {
		return "", err
	}
	defer f.Close()
	for _, p := range f.Progs {
		if p.Type != elf.PT_INTERP {
			continue
		}
		if p.Filesz == 0 || p.Filesz > 4096 {
			return "", errors.New("the name of its loader has an impossible length")
		}
		name := make([]byte, p.Filesz)
		if _, err := p.ReadAt(name, 0); err != nil {
			return "", fmt.Errorf("read the name of its loader: %w", err)
		}
		return strings.TrimRight(string(name), "\x00"), nil
	}
	return "", nil
}

// parseLoaded reads what a loader prints for "--list": one line for each
// object it would load.
//
//	linux-vdso.so.1 (0x00007ffc...)                       from the kernel: no file
//	libc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x...)  a library, found by name
//	/lib64/ld-linux-x86-64.so.2 (0x...)                   an object named by path
//	libfoo.so.1 => not found                              the program cannot start
//
// It returns the libraries found by name and the objects named by path. A
// line it does not understand is an error: a file left out would only show
// when the first world starts.
func parseLoaded(out string) (libraries, others []string, err error) {
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		switch {
		case len(f) == 0:
		case len(f) >= 3 && f[1] == "=>":
			if !strings.HasPrefix(f[2], "/") {
				return nil, nil, fmt.Errorf("%s: %s", f[0], strings.Join(f[2:], " "))
			}
			if len(f) != 4 || !isAddress(f[3]) || filepath.Clean(f[2]) != f[2] {
				return nil, nil, fmt.Errorf("cannot read the line %q", strings.TrimSpace(line))
			}
			libraries = append(libraries, f[2])
		case len(f) == 2 && isAddress(f[1]):
			if strings.HasPrefix(f[0], "/") {
				if filepath.Clean(f[0]) != f[0] {
					return nil, nil, fmt.Errorf("cannot read the line %q", strings.TrimSpace(line))
				}
				others = append(others, f[0])
			}
			// Otherwise an object with no file, such as the vDSO.
		case strings.TrimSpace(line) == "statically linked":
		default:
			return nil, nil, fmt.Errorf("cannot read the line %q", strings.TrimSpace(line))
		}
	}
	return libraries, others, nil
}

// isAddress reports whether s looks like "(0x7f...)".
func isAddress(s string) bool {
	if !strings.HasPrefix(s, "(0x") || !strings.HasSuffix(s, ")") || len(s) < 5 {
		return false
	}
	return strings.Trim(s[3:len(s)-1], "0123456789abcdefABCDEF") == ""
}
