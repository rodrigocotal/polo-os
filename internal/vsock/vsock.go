// Package vsock is the one channel between polod and the init of a world
// that runs in a microVM.
//
// Inside the VM it is an AF_VSOCK socket. On the host the hypervisor shows
// the same channel as a Unix socket: to reach a port the guest listens on,
// the host connects to that socket and writes "CONNECT <port>\n", and the
// hypervisor answers "OK <port>\n" once the guest has accepted.
//
// Package syscall has no address type for AF_VSOCK, so the guest side uses
// the system calls directly.
package vsock

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	afVsock = 40
	// CIDAny binds to whatever context id the VM has.
	CIDAny = 0xffffffff
	// CIDHost is the host as the guest sees it.
	CIDHost = 2
)

// sockaddrVM is struct sockaddr_vm.
type sockaddrVM struct {
	family    uint16
	reserved1 uint16
	port      uint32
	cid       uint32
	flags     uint8
	zero      [3]byte
}

// Listener accepts connections inside a VM.
type Listener struct {
	fd int
}

// Listen opens a listening socket on a port of the VM this process is in.
func Listen(port uint32) (*Listener, error) {
	fd, err := syscall.Socket(afVsock, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("vsock socket: %w", err)
	}
	sa := sockaddrVM{family: afVsock, port: port, cid: CIDAny}
	if _, _, errno := syscall.Syscall(syscall.SYS_BIND, uintptr(fd), uintptr(unsafe.Pointer(&sa)), unsafe.Sizeof(sa)); errno != 0 {
		syscall.Close(fd)
		return nil, fmt.Errorf("vsock bind to port %d: %w", port, errno)
	}
	if err := syscall.Listen(fd, 64); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("vsock listen: %w", err)
	}
	return &Listener{fd: fd}, nil
}

// Accept waits for a connection and returns it with the context id of the
// peer. It blocks its thread.
func (l *Listener) Accept() (*os.File, uint32, error) {
	for {
		var sa sockaddrVM
		size := uint32(unsafe.Sizeof(sa))
		// Non-blocking, so that the Go runtime waits for it with its
		// poller and a Close interrupts a pending Read.
		fd, _, errno := syscall.Syscall6(syscall.SYS_ACCEPT4, uintptr(l.fd), uintptr(unsafe.Pointer(&sa)),
			uintptr(unsafe.Pointer(&size)), syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, 0, 0)
		if errno == syscall.EINTR {
			continue
		}
		if errno != 0 {
			return nil, 0, fmt.Errorf("vsock accept: %w", errno)
		}
		return os.NewFile(fd, "vsock"), sa.cid, nil
	}
}

// Close stops the listener.
func (l *Listener) Close() error { return syscall.Close(l.fd) }

// Dial connects, on the host, to a port a guest listens on, through the
// Unix socket the hypervisor made for that guest. Everything read from the
// connection afterwards comes from inside the VM.
func Dial(socketPath string, port uint32, timeout time.Duration) (net.Conn, error) {
	conn, err := net.DialTimeout("unix", socketPath, timeout)
	if err != nil {
		return nil, err
	}
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := fmt.Fprintf(conn, "CONNECT %d\n", port); err != nil {
		conn.Close()
		return nil, err
	}
	// The answer is one short line. It is read byte by byte so that nothing
	// of what follows it is taken.
	line, err := readLine(conn, 64)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("vsock connect to port %d: %w", port, err)
	}
	if !strings.HasPrefix(line, "OK ") {
		conn.Close()
		return nil, fmt.Errorf("vsock connect to port %d: the hypervisor answered %q", port, line)
	}
	conn.SetDeadline(time.Time{})
	return conn, nil
}

func readLine(conn net.Conn, max int) (string, error) {
	var b strings.Builder
	one := make([]byte, 1)
	for b.Len() < max {
		if _, err := conn.Read(one); err != nil {
			if b.Len() == 0 {
				return "", errors.New("the guest is not listening")
			}
			return "", err
		}
		if one[0] == '\n' {
			return b.String(), nil
		}
		b.WriteByte(one[0])
	}
	return "", errors.New("answer too long")
}
