// Package netcfg does the little network configuration PoloOS needs, with
// nothing but system calls: bring the loopback interface up, add an address
// to it, and run a function inside another network namespace.
//
// A world's network namespace holds a loopback interface and nothing else.
// polod enters it once to add the gate address and to create its listening
// sockets; after that the namespace is reachable only through those sockets.
package netcfg

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

// InNamespace runs fn on a fresh OS thread that has joined the network
// namespace at nsPath (for example /proc/<pid>/ns/net). Sockets created by
// fn belong to that namespace and keep working after fn returns.
//
// The thread is never returned to the Go scheduler: it ends with the
// goroutine, so no other goroutine can find itself in the wrong namespace.
func InNamespace(nsPath string, fn func() error) error {
	errc := make(chan error, 1)
	go func() {
		// Deliberately not unlocked; see above.
		runtime.LockOSThread()
		f, err := os.Open(nsPath)
		if err != nil {
			errc <- err
			return
		}
		defer f.Close()
		if _, _, errno := syscall.RawSyscall(sysSetns, f.Fd(), syscall.CLONE_NEWNET, 0); errno != 0 {
			errc <- fmt.Errorf("setns %s: %w", nsPath, errno)
			return
		}
		errc <- fn()
	}()
	return <-errc
}

// ifreq is struct ifreq for the flag ioctls: a name and a short.
type ifreqFlags struct {
	name  [syscall.IFNAMSIZ]byte
	flags uint16
	_     [22]byte
}

// LinkUp sets an interface up in the calling thread's network namespace.
func LinkUp(name string) error {
	if len(name) >= syscall.IFNAMSIZ {
		return errors.New("interface name too long")
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	var req ifreqFlags
	copy(req.name[:], name)
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.SIOCGIFFLAGS, uintptr(unsafe.Pointer(&req))); errno != 0 {
		return fmt.Errorf("get flags of %s: %w", name, errno)
	}
	req.flags |= syscall.IFF_UP
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.SIOCSIFFLAGS, uintptr(unsafe.Pointer(&req))); errno != 0 {
		return fmt.Errorf("set %s up: %w", name, errno)
	}
	return nil
}

// ifreqIndex is struct ifreq for SIOCGIFINDEX: a name and an int.
type ifreqIndex struct {
	name  [syscall.IFNAMSIZ]byte
	index int32
	_     [20]byte
}

func linkIndex(name string) (int32, error) {
	if len(name) >= syscall.IFNAMSIZ {
		return 0, errors.New("interface name too long")
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	defer syscall.Close(fd)
	var req ifreqIndex
	copy(req.name[:], name)
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), syscall.SIOCGIFINDEX, uintptr(unsafe.Pointer(&req))); errno != 0 {
		return 0, fmt.Errorf("index of %s: %w", name, errno)
	}
	return req.index, nil
}

// AddAddr adds an IPv4 address with the given prefix length to an interface
// in the calling thread's network namespace. An address that is already
// there is not an error.
func AddAddr(ifname string, ip net.IP, prefixLen int) error {
	ip4 := ip.To4()
	if ip4 == nil {
		return fmt.Errorf("%v is not an IPv4 address", ip)
	}
	if prefixLen < 0 || prefixLen > 32 {
		return fmt.Errorf("bad prefix length %d", prefixLen)
	}
	index, err := linkIndex(ifname)
	if err != nil {
		return err
	}

	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return err
	}

	// nlmsghdr (16) + ifaddrmsg (8) + two attributes of 4+4 bytes each.
	const total = syscall.NLMSG_HDRLEN + syscall.SizeofIfAddrmsg + 2*(syscall.SizeofRtAttr+4)
	msg := make([]byte, total)
	native := binary.NativeEndian
	native.PutUint32(msg[0:], total)
	native.PutUint16(msg[4:], syscall.RTM_NEWADDR)
	native.PutUint16(msg[6:], syscall.NLM_F_REQUEST|syscall.NLM_F_ACK|syscall.NLM_F_CREATE|syscall.NLM_F_EXCL)
	native.PutUint32(msg[8:], 1) // sequence number
	off := syscall.NLMSG_HDRLEN
	msg[off] = syscall.AF_INET
	msg[off+1] = byte(prefixLen)
	msg[off+2] = 0 // flags
	msg[off+3] = syscall.RT_SCOPE_UNIVERSE
	native.PutUint32(msg[off+4:], uint32(index))
	off += syscall.SizeofIfAddrmsg
	for _, attr := range []uint16{syscall.IFA_LOCAL, syscall.IFA_ADDRESS} {
		native.PutUint16(msg[off:], syscall.SizeofRtAttr+4)
		native.PutUint16(msg[off+2:], attr)
		copy(msg[off+4:], ip4)
		off += syscall.SizeofRtAttr + 4
	}
	if err := syscall.Sendto(fd, msg, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return err
	}

	buf := make([]byte, 4096)
	n, _, err := syscall.Recvfrom(fd, buf, 0)
	if err != nil {
		return err
	}
	if n < syscall.NLMSG_HDRLEN+4 || native.Uint16(buf[4:]) != syscall.NLMSG_ERROR {
		return errors.New("netlink: unexpected reply to RTM_NEWADDR")
	}
	if code := int32(native.Uint32(buf[syscall.NLMSG_HDRLEN:])); code != 0 {
		errno := syscall.Errno(-code)
		if errno == syscall.EEXIST {
			return nil
		}
		return fmt.Errorf("add %v/%d to %s: %w", ip4, prefixLen, ifname, errno)
	}
	return nil
}

// NewTap creates a tap device in the calling thread's network namespace and
// returns the descriptor that carries its frames. Whoever holds the
// descriptor is the other end of the link: in microVM mode that is the
// hypervisor, on behalf of the VM's network device.
//
// The device carries the virtio-net header on every frame, which is what a
// hypervisor expects of a tap it is handed.
func NewTap(name string) (*os.File, error) {
	if len(name) >= syscall.IFNAMSIZ {
		return nil, errors.New("interface name too long")
	}
	const (
		tunSetIff  = 0x400454ca
		iffTap     = 0x0002
		iffNoPI    = 0x1000
		iffVnetHdr = 0x4000
	)
	fd, err := syscall.Open("/dev/net/tun", syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/net/tun: %w", err)
	}
	var req ifreqFlags
	copy(req.name[:], name)
	req.flags = iffTap | iffNoPI | iffVnetHdr
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), tunSetIff, uintptr(unsafe.Pointer(&req))); errno != 0 {
		syscall.Close(fd)
		return nil, fmt.Errorf("create tap %s: %w", name, errno)
	}
	return os.NewFile(uintptr(fd), "tap:"+name), nil
}

// NewNamespace makes a new network namespace, runs fn inside it on a fresh
// OS thread, and returns a descriptor that keeps the namespace. Sockets and
// devices created by fn belong to the namespace and keep working after fn
// returns. Nothing else is ever in it: no process, and after fn no thread.
//
// As in InNamespace the thread is never returned to the Go scheduler.
func NewNamespace(fn func() error) (*os.File, error) {
	type result struct {
		ns  *os.File
		err error
	}
	done := make(chan result, 1)
	go func() {
		// Deliberately not unlocked.
		runtime.LockOSThread()
		if err := syscall.Unshare(syscall.CLONE_NEWNET); err != nil {
			done <- result{nil, fmt.Errorf("new network namespace: %w", err)}
			return
		}
		ns, err := os.Open("/proc/thread-self/ns/net")
		if err != nil {
			done <- result{nil, err}
			return
		}
		if err := fn(); err != nil {
			ns.Close()
			done <- result{nil, err}
			return
		}
		done <- result{ns, nil}
	}()
	r := <-done
	return r.ns, r.err
}

// DisableIPv6 turns IPv6 off for every interface, present and future, of the
// calling thread's network namespace.
func DisableIPv6() error {
	for _, name := range []string{"all", "default"} {
		if err := os.WriteFile("/proc/sys/net/ipv6/conf/"+name+"/disable_ipv6", []byte("1"), 0); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				// A kernel without IPv6.
				return nil
			}
			return fmt.Errorf("disable IPv6 (%s): %w", name, err)
		}
	}
	return nil
}
