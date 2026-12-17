//go:build linux || darwin

package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestPCAPLoaderRejectsMissingAndWrongLibrary(t *testing.T) {
	if _, err := inspectPCAP(filepath.Join(t.TempDir(), "missing-libpcap")); err == nil {
		t.Fatal("missing library accepted")
	}
	libc := "libc.so.6"
	if runtime.GOOS == "darwin" {
		libc = "/usr/lib/libSystem.B.dylib"
	}
	if runtime.GOOS == "linux" {
		triplet := map[string]string{"amd64": "x86_64-linux-gnu", "arm64": "aarch64-linux-gnu"}[runtime.GOARCH]
		libc = filepath.Join("/lib", triplet, "libc.so.6")
		if _, err := os.Stat(libc); err != nil {
			t.Skip("glibc fixture unavailable")
		}
	}
	if _, err := inspectPCAP(libc); err == nil || !strings.Contains(err.Error(), "pcap_findalldevs") {
		t.Fatalf("non-pcap library accepted: %v", err)
	}
}

func TestSystemPCAPVersion(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS supplies libpcap; Linux availability is covered by release smoke tests")
	}
	version, err := checkPCAP()
	if err != nil || !strings.Contains(strings.ToLower(version), "libpcap") {
		t.Fatal(version, err)
	}
}
