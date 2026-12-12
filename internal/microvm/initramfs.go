package microvm

import (
	"bytes"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
)

// The initramfs of a world's VM: the init program and the kernel modules it
// loads, and nothing else. It is a cpio archive in the "newc" format, which
// is what the kernel unpacks into its first root file system.

// InitPath is where the init program is in the initramfs. The kernel runs
// /init from an initramfs by default.
const InitPath = "/init"

// ModuleDir is where the modules are in the initramfs.
const ModuleDir = "/modules"

type cpioEntry struct {
	name string
	mode uint32
	data []byte
}

// BuildInitramfs returns an initramfs with init as /init and the modules
// under /modules, in the order they are to be loaded.
func BuildInitramfs(init []byte, modules []Module) ([]byte, error) {
	entries := []cpioEntry{
		{name: "dev", mode: 0o040755},
		{name: "proc", mode: 0o040555},
		{name: "sys", mode: 0o040555},
		{name: "run", mode: 0o040755},
		{name: "newroot", mode: 0o040755},
		{name: strings.TrimPrefix(ModuleDir, "/"), mode: 0o040755},
		{name: strings.TrimPrefix(InitPath, "/"), mode: 0o100755, data: init},
	}
	// The init loads the modules in the order this file lists them.
	var order strings.Builder
	for _, m := range modules {
		if m.Name == "" || m.Name != path.Base(m.Name) || m.Name == "order" {
			return nil, fmt.Errorf("bad module name %q", m.Name)
		}
		entries = append(entries, cpioEntry{name: path.Join(strings.TrimPrefix(ModuleDir, "/"), m.Name), mode: 0o100644, data: m.Data})
		order.WriteString(m.Name + "\n")
	}
	entries = append(entries, cpioEntry{name: path.Join(strings.TrimPrefix(ModuleDir, "/"), "order"), mode: 0o100644, data: []byte(order.String())})
	// Directories before what is in them.
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].name < entries[j].name })
	var buf bytes.Buffer
	for i, e := range entries {
		if err := writeCpio(&buf, uint32(i+1), e); err != nil {
			return nil, err
		}
	}
	if err := writeCpio(&buf, 0, cpioEntry{name: "TRAILER!!!"}); err != nil {
		return nil, err
	}
	// The kernel reads the archive in 512-byte blocks.
	for buf.Len()%512 != 0 {
		buf.WriteByte(0)
	}
	return buf.Bytes(), nil
}

// writeCpio writes one entry: a header of 110 characters, the name with a
// terminating zero, and the data, each padded to a multiple of four bytes.
func writeCpio(w *bytes.Buffer, ino uint32, e cpioEntry) error {
	if len(e.name) == 0 || len(e.name) > 255 || strings.ContainsRune(e.name, 0) {
		return fmt.Errorf("initramfs: bad name %q", e.name)
	}
	nlink := uint32(1)
	if e.mode&0o170000 == 0o040000 {
		nlink = 2
	}
	if e.name == "TRAILER!!!" {
		nlink = 1
	}
	fields := []uint32{
		ino,                     // c_ino
		e.mode,                  // c_mode
		0,                       // c_uid
		0,                       // c_gid
		nlink,                   // c_nlink
		0,                       // c_mtime
		uint32(len(e.data)),     // c_filesize
		0,                       // c_devmajor
		0,                       // c_devminor
		0,                       // c_rdevmajor
		0,                       // c_rdevminor
		uint32(len(e.name) + 1), // c_namesize, with the terminating zero
		0,                       // c_check
	}
	w.WriteString("070701")
	for _, f := range fields {
		fmt.Fprintf(w, "%08X", f)
	}
	w.WriteString(e.name)
	w.WriteByte(0)
	pad4(w)
	w.Write(e.data)
	pad4(w)
	return nil
}

func pad4(w *bytes.Buffer) {
	for w.Len()%4 != 0 {
		w.WriteByte(0)
	}
}

// ReadInitramfs lists the entries of a newc archive: name to content. It is
// the reverse of BuildInitramfs, for checking one.
func ReadInitramfs(data []byte) (map[string][]byte, error) {
	out := map[string][]byte{}
	r := bytes.NewReader(data)
	for {
		header := make([]byte, 110)
		if _, err := io.ReadFull(r, header); err != nil {
			return nil, fmt.Errorf("initramfs: header: %w", err)
		}
		if string(header[:6]) != "070701" {
			return nil, fmt.Errorf("initramfs: bad magic %q", header[:6])
		}
		field := func(i int) (uint32, error) {
			var v uint32
			_, err := fmt.Sscanf(string(header[6+8*i:14+8*i]), "%08X", &v)
			return v, err
		}
		size, err := field(6)
		if err != nil {
			return nil, err
		}
		nameSize, err := field(11)
		if err != nil {
			return nil, err
		}
		name := make([]byte, nameSize)
		if _, err := io.ReadFull(r, name); err != nil {
			return nil, err
		}
		skip4(r, 110+int64(nameSize))
		content := make([]byte, size)
		if _, err := io.ReadFull(r, content); err != nil {
			return nil, err
		}
		skip4(r, int64(size))
		n := strings.TrimRight(string(name), "\x00")
		if n == "TRAILER!!!" {
			return out, nil
		}
		out[n] = content
	}
}

func skip4(r *bytes.Reader, n int64) {
	if rem := n % 4; rem != 0 {
		r.Seek(4-rem, io.SeekCurrent)
	}
}
