package sysx

import (
	"syscall"
	"unsafe"
)

// The kernel keeps keys for processes in keyrings: see keyrings(7) and
// keyctl(2). A process's session keyring is inherited by the processes it
// starts, across user namespaces too, and whoever has a keyring that way
// may read, change and add to what is in it. A world must not get the one
// polod was started with.

const (
	keyctlGetKeyringID       = 0
	keyctlJoinSessionKeyring = 1
	keyctlDescribe           = 6
	keyctlUnlink             = 9
	keyctlSearch             = 10
	keyctlRead               = 11

	// keySpecSession names the session keyring of the calling thread.
	keySpecSession = -3
)

// keyID is a key's serial number, or one of the negative ids that name a
// keyring of the caller, as the system call takes it.
func keyID(id int) uintptr { return uintptr(id) }

// NewSessionKeyring gives the calling thread a new, empty session keyring
// of its own. A process started from this thread afterwards has that
// keyring, and not the one this process was started with. It changes the
// calling thread only: call it on a thread that is used for nothing else
// (OnOwnThread).
func NewSessionKeyring() error {
	if _, _, errno := syscall.RawSyscall(syscall.SYS_KEYCTL, keyctlJoinSessionKeyring, 0, 0); errno != 0 {
		return errno
	}
	return nil
}

// SessionKeyring returns the serial number of the calling thread's session
// keyring. A thread without one is given the keyring of its user id, as the
// kernel does whenever the session keyring is asked for.
func SessionKeyring() (int, error) {
	id, _, errno := syscall.RawSyscall(syscall.SYS_KEYCTL, keyctlGetKeyringID, keyID(keySpecSession), 1)
	if errno != 0 {
		return 0, errno
	}
	return int(int32(id)), nil
}

// AddSessionKey puts a key of type "user" into the calling thread's session
// keyring and returns its serial number.
func AddSessionKey(description string, payload []byte) (int, error) {
	kind, _ := syscall.BytePtrFromString("user")
	desc, err := syscall.BytePtrFromString(description)
	if err != nil {
		return 0, err
	}
	var data unsafe.Pointer
	if len(payload) > 0 {
		data = unsafe.Pointer(&payload[0])
	}
	id, _, errno := syscall.Syscall6(syscall.SYS_ADD_KEY, uintptr(unsafe.Pointer(kind)), uintptr(unsafe.Pointer(desc)),
		uintptr(data), uintptr(len(payload)), keyID(keySpecSession), 0)
	if errno != 0 {
		return 0, errno
	}
	return int(int32(id)), nil
}

// FindSessionKey looks for a key of type "user" in the calling thread's
// session keyring, and in the keyrings linked into it, and returns its
// serial number.
func FindSessionKey(description string) (int, error) {
	kind, _ := syscall.BytePtrFromString("user")
	desc, err := syscall.BytePtrFromString(description)
	if err != nil {
		return 0, err
	}
	id, _, errno := syscall.Syscall6(syscall.SYS_KEYCTL, keyctlSearch, keyID(keySpecSession),
		uintptr(unsafe.Pointer(kind)), uintptr(unsafe.Pointer(desc)), 0, 0)
	if errno != 0 {
		return 0, errno
	}
	return int(int32(id)), nil
}

// ReadKey returns what a key holds.
func ReadKey(id int) ([]byte, error) {
	buf := make([]byte, 4096)
	n, _, errno := syscall.Syscall6(syscall.SYS_KEYCTL, keyctlRead, keyID(id),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0, 0)
	if errno != 0 {
		return nil, errno
	}
	if int(n) > len(buf) {
		n = uintptr(len(buf))
	}
	return buf[:n], nil
}

// DescribeKey returns the kernel's description of a key or keyring:
// "type;uid;gid;permissions;name".
func DescribeKey(id int) (string, error) {
	buf := make([]byte, 1024)
	n, _, errno := syscall.Syscall6(syscall.SYS_KEYCTL, keyctlDescribe, keyID(id),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0, 0)
	if errno != 0 {
		return "", errno
	}
	if int(n) > len(buf) {
		n = uintptr(len(buf))
	}
	// The length counts the terminating zero byte.
	for n > 0 && buf[n-1] == 0 {
		n--
	}
	return string(buf[:n]), nil
}

// RemoveSessionKey takes a key out of the calling thread's session keyring.
func RemoveSessionKey(id int) error {
	if _, _, errno := syscall.RawSyscall(syscall.SYS_KEYCTL, keyctlUnlink, keyID(id), keyID(keySpecSession)); errno != 0 {
		return errno
	}
	return nil
}
