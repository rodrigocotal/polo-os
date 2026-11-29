// Package sysx holds the few system calls PoloOS needs that package syscall
// does not wrap: file times and extended attributes without following
// symbolic links, and mknodat.
package sysx

import (
	"strings"
	"syscall"
	"unsafe"
)

// Flags for the *at system calls.
const (
	AtFDCWD           = -0x64
	AtSymlinkNofollow = 0x100
)

// Lutimes sets the access and modification times of path. If path is a
// symbolic link, the link itself is changed.
func Lutimes(path string, atime, mtime syscall.Timespec) error {
	return UtimesNanoAt(AtFDCWD, path, atime, mtime, AtSymlinkNofollow)
}

// UtimesNanoAt is utimensat(2).
func UtimesNanoAt(dirfd int, path string, atime, mtime syscall.Timespec, flags int) error {
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return err
	}
	ts := [2]syscall.Timespec{atime, mtime}
	if _, _, errno := syscall.Syscall6(syscall.SYS_UTIMENSAT, uintptr(dirfd), uintptr(unsafe.Pointer(p)),
		uintptr(unsafe.Pointer(&ts[0])), uintptr(flags), 0, 0); errno != 0 {
		return errno
	}
	return nil
}

// Mknodat is mknodat(2): it creates a special file named name in the
// directory open as dirfd.
func Mknodat(dirfd int, name string, mode uint32, dev int) error {
	p, err := syscall.BytePtrFromString(name)
	if err != nil {
		return err
	}
	if _, _, errno := syscall.Syscall6(syscall.SYS_MKNODAT, uintptr(dirfd), uintptr(unsafe.Pointer(p)),
		uintptr(mode), uintptr(dev), 0, 0); errno != 0 {
		return errno
	}
	return nil
}

// Llistxattr returns the names of the extended attributes of path, without
// following a symbolic link. A filesystem without extended attributes has
// none.
func Llistxattr(path string) ([]string, error) {
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return nil, err
	}
	for size := 1024; ; size *= 4 {
		buf := make([]byte, size)
		n, _, errno := syscall.Syscall(syscall.SYS_LLISTXATTR, uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		if errno == syscall.ERANGE && size < 1<<20 {
			continue
		}
		if errno == syscall.ENOTSUP || errno == syscall.ENODATA {
			return nil, nil
		}
		if errno != 0 {
			return nil, errno
		}
		var names []string
		for _, name := range strings.Split(string(buf[:n]), "\x00") {
			if name != "" {
				names = append(names, name)
			}
		}
		return names, nil
	}
}

// Lgetxattr returns one extended attribute of path, without following a
// symbolic link.
func Lgetxattr(path, name string) ([]byte, error) {
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return nil, err
	}
	nm, err := syscall.BytePtrFromString(name)
	if err != nil {
		return nil, err
	}
	for size := 256; ; size *= 4 {
		buf := make([]byte, size)
		n, _, errno := syscall.Syscall6(syscall.SYS_LGETXATTR, uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(nm)),
			uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0, 0)
		if errno == syscall.ERANGE && size < 1<<20 {
			continue
		}
		if errno != 0 {
			return nil, errno
		}
		return buf[:n], nil
	}
}

// Lsetxattr sets one extended attribute of path, without following a
// symbolic link.
func Lsetxattr(path, name string, value []byte) error {
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return err
	}
	nm, err := syscall.BytePtrFromString(name)
	if err != nil {
		return err
	}
	var vp unsafe.Pointer
	if len(value) > 0 {
		vp = unsafe.Pointer(&value[0])
	}
	if _, _, errno := syscall.Syscall6(syscall.SYS_LSETXATTR, uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(nm)),
		uintptr(vp), uintptr(len(value)), 0, 0); errno != 0 {
		return errno
	}
	return nil
}
