// Package resources contains the default resources shipped with every binary.
package resources

import (
	"embed"
	"io/fs"
	"os"
	"path/filepath"
)

//go:embed subdomains-10000.txt license/*LICENSE THIRD_PARTY.md manifest.json
var Files embed.FS

// Read uses an explicit resource directory when supplied. A missing override is
// an error, rather than silently scanning with different settings.
func Read(directory, name string) ([]byte, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "read", Path: name, Err: fs.ErrInvalid}
	}
	if directory != "" {
		return os.ReadFile(filepath.Join(directory, name))
	}
	return Files.ReadFile(name)
}
