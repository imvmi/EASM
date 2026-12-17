//go:build !linux

package probe

import "net"

func reserveSYNSource(net.IP) (uint16, func(), error) { return 0, nil, ErrSYNUnavailable }
