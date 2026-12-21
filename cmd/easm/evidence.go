package main

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Evidence paths are relative to runs/{scan}/{job}/{generation}; copying this
// tree preserves graph artifact and screenshot URLs. No source file is changed.
func copyEvidence(ctx context.Context, source, destination string) (int64, error) {
	sourcePath, err := filepath.EvalSymlinks(source)
	if err != nil {
		return 0, err
	}
	destinationPath, err := filepath.EvalSymlinks(destination)
	if err != nil {
		return 0, err
	}
	sourcePath, err = filepath.Abs(sourcePath)
	if err != nil {
		return 0, err
	}
	destinationPath, err = filepath.Abs(destinationPath)
	if err != nil {
		return 0, err
	}
	if rel, err := filepath.Rel(filepath.Join(sourcePath, "runs"), destinationPath); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return 0, fmt.Errorf("destination cannot be inside source evidence tree")
	}
	root, err := os.OpenRoot(source)
	if err != nil {
		return 0, err
	}
	defer root.Close()
	if _, err := root.Stat("runs"); os.IsNotExist(err) {
		return 0, nil
	} else if err != nil {
		return 0, err
	}
	var count int64
	err = fs.WalkDir(root.FS(), "runs", func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		target := filepath.Join(destination, filepath.FromSlash(path))
		if info.IsDir() {
			return os.MkdirAll(target, 0700)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("non-regular evidence file: %s", path)
		}
		in, err := root.Open(path)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(out, &contextReader{ctx: ctx, r: in})
		syncErr := out.Sync()
		closeErr := out.Close()
		if copyErr != nil {
			return copyErr
		}
		if syncErr != nil {
			return syncErr
		}
		if closeErr != nil {
			return closeErr
		}
		count++
		return nil
	})
	return count, err
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r *contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}
