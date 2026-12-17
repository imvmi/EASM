//go:build darwin

package main

import (
	"errors"
	"fmt"

	"github.com/ebitengine/purego"
)

func checkPCAP() (string, error) {
	// macOS system libraries may live only in dyld's cache.
	names := []string{"/usr/lib/libpcap.A.dylib", "libpcap.dylib", "/opt/homebrew/opt/libpcap/lib/libpcap.dylib", "/usr/local/opt/libpcap/lib/libpcap.dylib"}
	var failures []error
	for _, name := range names {
		version, err := inspectPCAP(name)
		if err == nil {
			return version, nil
		}
		failures = append(failures, fmt.Errorf("%s: %w", name, err))
	}
	return "", errors.Join(failures...)
}

func inspectPCAP(name string) (version string, err error) {
	handle, err := purego.Dlopen(name, purego.RTLD_NOW|purego.RTLD_LOCAL)
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, purego.Dlclose(handle)) }()
	for _, symbol := range []string{"pcap_findalldevs", "pcap_freealldevs", "pcap_open_live", "pcap_close"} {
		if _, err := purego.Dlsym(handle, symbol); err != nil {
			return "", fmt.Errorf("missing %s: %w", symbol, err)
		}
	}
	address, err := purego.Dlsym(handle, "pcap_lib_version")
	if err != nil {
		return "", err
	}
	var getVersion func() string
	purego.RegisterFunc(&getVersion, address)
	version = getVersion()
	if version == "" {
		return "", fmt.Errorf("pcap_lib_version returned an empty version")
	}
	return name + ": " + version, nil
}
