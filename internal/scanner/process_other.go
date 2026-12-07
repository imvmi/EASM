//go:build !linux

package scanner

import "syscall"

func scannerProcessAttributes() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true}
}
