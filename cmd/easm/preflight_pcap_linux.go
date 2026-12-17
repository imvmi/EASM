package main

import (
	"debug/elf"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// Inspect optional libraries without linking libdl/glibc into Linux releases.
// This keeps CGO-disabled binaries usable on both glibc and musl systems.
// This is an installation/ABI check, not a capture or permission test.
func checkPCAP() (string, error) {
	dirs := []string{"/lib", "/usr/lib", "/usr/local/lib", "/lib64", "/usr/lib64"}
	triplet := map[string]string{"amd64": "x86_64-linux-gnu", "arm64": "aarch64-linux-gnu"}[runtime.GOARCH]
	if triplet != "" {
		dirs = append(dirs, filepath.Join("/lib", triplet), filepath.Join("/usr/lib", triplet))
	}
	for _, dir := range filepath.SplitList(os.Getenv("LD_LIBRARY_PATH")) {
		if dir != "" {
			dirs = append(dirs, dir)
		}
	}
	var failures []error
	seen := map[string]bool{}
	for _, dir := range dirs {
		paths, err := filepath.Glob(filepath.Join(dir, "libpcap.so*"))
		if err != nil {
			failures = append(failures, err)
			continue
		}
		for _, path := range paths {
			if seen[path] {
				continue
			}
			seen[path] = true
			info, err := inspectPCAP(path)
			if err == nil {
				return info, nil
			}
			failures = append(failures, fmt.Errorf("%s: %w", path, err))
		}
	}
	if len(failures) == 0 {
		return "", fmt.Errorf("libpcap.so not found in standard library directories or LD_LIBRARY_PATH")
	}
	return "", errors.Join(failures...)
}

func inspectPCAP(path string) (string, error) {
	f, err := elf.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	machine := map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64}[runtime.GOARCH]
	if machine == 0 || f.Machine != machine || f.Type != elf.ET_DYN || f.Class != elf.ELFCLASS64 {
		return "", fmt.Errorf("incompatible libpcap ELF for %s", runtime.GOARCH)
	}
	symbols, err := f.DynamicSymbols()
	if err != nil {
		return "", err
	}
	exported := map[string]bool{}
	for _, symbol := range symbols {
		if symbol.Section != elf.SHN_UNDEF {
			exported[symbol.Name] = true
		}
	}
	for _, name := range []string{"pcap_findalldevs", "pcap_freealldevs", "pcap_open_live", "pcap_close", "pcap_lib_version"} {
		if !exported[name] {
			return "", fmt.Errorf("missing %s", name)
		}
	}
	return path + " (ELF architecture and pcap exports verified)", nil
}
