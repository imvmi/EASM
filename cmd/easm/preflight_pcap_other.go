//go:build !linux && !darwin

package main

import (
	"fmt"
	"runtime"
)

func checkPCAP() (string, error) {
	return "", fmt.Errorf("libpcap startup checks are unsupported on %s", runtime.GOOS)
}
