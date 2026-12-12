package main

import (
	"fmt"
	"os"
	"syscall"
)

// scriptedagent mmap PATH: map a file into memory for writing, shared with
// the file, change it through the mapping, and say whether that worked.
//
// Databases and browsers do this. Whether a world's files allow it depends
// on how the world gets them, which is what the tests use this to find out.
func mmapCommand(args []string) int {
	if len(args) != 1 {
		usage()
	}
	out := map[string]any{"path": args[0]}
	err := sharedMapping(args[0])
	if err != nil {
		out["shared_mapping"] = "failed"
		out["error"] = err.Error()
	} else {
		out["shared_mapping"] = "ok"
	}
	printJSON(out)
	return 0
}

func sharedMapping(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	const size = 8192
	if err := f.Truncate(size); err != nil {
		return err
	}
	mem, err := syscall.Mmap(int(f.Fd()), 0, size, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
	if err != nil {
		return fmt.Errorf("mmap: %w", err)
	}
	copy(mem[4096:], "written through the mapping")
	if err := syscall.Munmap(mem); err != nil {
		return fmt.Errorf("munmap: %w", err)
	}
	// What was written through the mapping is what the file now holds.
	got := make([]byte, 27)
	if _, err := f.ReadAt(got, 4096); err != nil {
		return err
	}
	if string(got) != "written through the mapping" {
		return fmt.Errorf("the file holds %q after the mapping was written", got)
	}
	return nil
}
