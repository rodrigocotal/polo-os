package microvm

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestParseLoaded(t *testing.T) {
	// What the GNU loader prints for the file server this was built with.
	const gnu = `	linux-vdso.so.1 (0x00007fc71e1f1000)
	libseccomp.so.2 => /lib/x86_64-linux-gnu/libseccomp.so.2 (0x00007fc71e1be000)
	libcap-ng.so.0 => /lib/x86_64-linux-gnu/libcap-ng.so.0 (0x00007fc71e1b6000)
	libgcc_s.so.1 => /lib/x86_64-linux-gnu/libgcc_s.so.1 (0x00007fc71e188000)
	libm.so.6 => /lib/x86_64-linux-gnu/libm.so.6 (0x00007fc71dd17000)
	libc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x00007fc71da00000)
	/lib64/ld-linux-x86-64.so.2 (0x00007fc71e1f3000)
`
	libs, others, err := parseLoaded(gnu)
	if err != nil {
		t.Fatal(err)
	}
	wantLibs := []string{
		"/lib/x86_64-linux-gnu/libseccomp.so.2", "/lib/x86_64-linux-gnu/libcap-ng.so.0",
		"/lib/x86_64-linux-gnu/libgcc_s.so.1", "/lib/x86_64-linux-gnu/libm.so.6", "/lib/x86_64-linux-gnu/libc.so.6",
	}
	if !reflect.DeepEqual(libs, wantLibs) || !reflect.DeepEqual(others, []string{"/lib64/ld-linux-x86-64.so.2"}) {
		t.Errorf("libraries %v, others %v", libs, others)
	}

	// What the musl loader prints: the same shapes.
	const musl = `	/lib/ld-musl-x86_64.so.1 (0x7f1c2a4e5000)
	libgcc_s.so.1 => /usr/lib/libgcc_s.so.1 (0x7f1c2a0d1000)
	libc.musl-x86_64.so.1 => /lib/ld-musl-x86_64.so.1 (0x7f1c2a4e5000)
`
	libs, others, err = parseLoaded(musl)
	if err != nil || len(libs) != 2 || len(others) != 1 {
		t.Errorf("musl: libraries %v, others %v, %v", libs, others, err)
	}

	if libs, others, err := parseLoaded("\tstatically linked\n"); err != nil || libs != nil || others != nil {
		t.Errorf("static: %v %v %v", libs, others, err)
	}

	// Anything that would leave a file out must be an error, not a guess.
	for name, out := range map[string]string{
		"a library that is missing":   "\tlibfoo.so.1 => not found\n",
		"a path with a space":         "\tlibfoo.so.1 => /opt/my libs/libfoo.so.1 (0x00007f0000000000)\n",
		"a path that is not plain":    "\tlibfoo.so.1 => /opt/../lib/libfoo.so.1 (0x00007f0000000000)\n",
		"a line without an address":   "\tlibfoo.so.1 => /lib/libfoo.so.1\n",
		"a line of something else":    "ld.so: error while loading shared libraries\n",
		"an object path not plain":    "\t/lib64/../lib/ld.so (0x00007f0000000000)\n",
		"an address that is not one":  "\tlibfoo.so.1 => /lib/libfoo.so.1 (deadbeef)\n",
		"a relative library location": "\tlibfoo.so.1 => ./libfoo.so.1 (0x00007f0000000000)\n",
	} {
		if libs, others, err := parseLoaded(out); err == nil {
			t.Errorf("%s: accepted as %v %v", name, libs, others)
		}
	}
}

func TestProgramFiles(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	files, env, err := ProgramFiles(self)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 || files[0] != self {
		t.Fatalf("files %v, want the program first", files)
	}
	loader, err := programLoader(self)
	if err != nil {
		t.Fatal(err)
	}
	if loader == "" {
		// This test was built as one static file, as polod is.
		if len(files) != 1 || env != nil {
			t.Errorf("a static program needs %v with %v, want itself alone", files, env)
		}
	} else {
		// Built against the C library: its loader and libraries are files.
		if len(files) < 3 || files[1] != loader || len(env) != 1 || !strings.HasPrefix(env[0], "LD_LIBRARY_PATH=/") {
			t.Errorf("a dynamic program needs %v with %v, want its loader, its libraries and where they are", files, env)
		}
	}
	seen := map[string]bool{}
	for _, f := range files {
		if st, err := os.Stat(f); err != nil || !st.Mode().IsRegular() || seen[f] {
			t.Errorf("%s: not a file, or listed twice (%v)", f, err)
		}
		seen[f] = true
	}

	for _, bad := range []string{"relative/path", "/usr/../bin/true", "/nonexistent/program", "/etc/hostname"} {
		if files, _, err := ProgramFiles(bad); err == nil {
			t.Errorf("%s: accepted as %v", bad, files)
		}
	}
}
