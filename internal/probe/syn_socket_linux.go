//go:build linux

package probe

import (
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

// Reserve the source tuple without listening. A listener would create a false
// open port when scanning this machine and expose a temporary network service.
func reserveSYNSource(ip net.IP) (uint16, func(), error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, unix.IPPROTO_TCP)
	if err != nil {
		return 0, nil, err
	}
	closeSocket := func() { _ = unix.Close(fd) }
	address := &unix.SockaddrInet4{}
	copy(address.Addr[:], ip.To4())
	if err := unix.Bind(fd, address); err != nil {
		closeSocket()
		return 0, nil, err
	}
	bound, err := unix.Getsockname(fd)
	if err != nil {
		closeSocket()
		return 0, nil, err
	}
	value, ok := bound.(*unix.SockaddrInet4)
	if !ok || value.Port == 0 {
		closeSocket()
		return 0, nil, fmt.Errorf("invalid SYN source socket address")
	}
	return uint16(value.Port), closeSocket, nil
}
