package core

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

// ChromeExecutable uses only local discovery; optional screenshot support never
// downloads a browser or becomes a prerequisite for core scan stages.
func ChromeExecutable() string {
	if configured := os.Getenv("EASM_CHROME_PATH"); configured != "" {
		path, err := exec.LookPath(configured)
		if err == nil {
			return path
		}
		return ""
	}
	for _, name := range []string{"chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "chrome", "chrome.exe"} {
		if path, err := exec.LookPath(name); err == nil {
			return path
		}
	}
	paths := []string{}
	if runtime.GOOS == "darwin" {
		paths = append(paths, "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/Applications/Chromium.app/Contents/MacOS/Chromium")
		if home, err := os.UserHomeDir(); err == nil {
			paths = append(paths, filepath.Join(home, "Applications/Google Chrome.app/Contents/MacOS/Google Chrome"))
		}
	}
	if runtime.GOOS == "windows" {
		for _, name := range []string{"PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"} {
			if root := os.Getenv(name); root != "" {
				paths = append(paths, filepath.Join(root, "Google/Chrome/Application/chrome.exe"))
			}
		}
	}
	for _, path := range paths {
		if found, err := exec.LookPath(path); err == nil {
			return found
		}
	}
	return ""
}

func RuntimeCapabilities() map[string]any {
	chrome := ChromeExecutable()
	syn := map[string]any{"supported": runtime.GOOS == "linux", "ipv4_only": true, "privileges": "requires CAP_NET_RAW or root; checked when scanning", "auto_fallback": "connect when unsupported or permission denied"}
	return map[string]any{"scope": "this_process", "os": runtime.GOOS, "arch": runtime.GOARCH, "native_stages": []string{"passive", "bruteforce", "dns", "ports", "services", "web", "tls", "risk"}, "connect": true, "syn": syn, "screenshots": map[string]any{"available": chrome != "", "optional": true, "executable": chrome}}
}
