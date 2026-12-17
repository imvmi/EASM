package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"easm/internal/storage/sqlite"
)

type backupManifest struct {
	Format    string            `json:"format"`
	CreatedAt time.Time         `json:"created_at"`
	Files     map[string]string `json:"sha256"`
}

// Offline backups hold the same data-directory lock as serve, so the SQLite
// snapshot and immutable run artifacts cannot race Worker retention/deletion.
func backupData(ctx context.Context, data, output string) error {
	if output == "" {
		return fmt.Errorf("backup requires -output pointing to a new directory")
	}
	if _, err := os.Stat(filepath.Join(data, "easm.db")); err != nil {
		return fmt.Errorf("SQLite database: %w", err)
	}
	db, err := sqlite.Open(ctx, data)
	if err != nil {
		return err
	}
	defer db.Close()
	return publishDataDirectory(ctx, output, func(staging string) error {
		if err := db.Backup(ctx, filepath.Join(staging, "easm.db")); err != nil {
			return err
		}
		if _, err := copyEvidence(ctx, data, staging); err != nil {
			return err
		}
		sums, err := dataChecksums(ctx, staging)
		if err != nil {
			return err
		}
		raw, err := json.MarshalIndent(backupManifest{"easm.backup.v1", time.Now().UTC(), sums}, "", "  ")
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(staging, "backup.json"), raw, 0600)
	})
}

func restoreData(ctx context.Context, backup, destination string) error {
	if backup == "" {
		return fmt.Errorf("restore requires -backup pointing to a backup directory")
	}
	root, err := os.OpenRoot(backup)
	if err != nil {
		return err
	}
	defer root.Close()
	f, err := root.Open("backup.json")
	if err != nil {
		return err
	}
	var manifest backupManifest
	err = json.NewDecoder(io.LimitReader(f, 64<<20)).Decode(&manifest)
	f.Close()
	if err != nil {
		return err
	}
	if manifest.Format != "easm.backup.v1" || manifest.Files["easm.db"] == "" {
		return fmt.Errorf("invalid backup manifest")
	}
	for path, sum := range manifest.Files {
		if !fs.ValidPath(path) || (path != "easm.db" && !strings.HasPrefix(path, "runs/")) {
			return fmt.Errorf("invalid backup path %q", path)
		}
		decoded, err := hex.DecodeString(sum)
		if err != nil || len(decoded) != sha256.Size {
			return fmt.Errorf("invalid checksum for %s", path)
		}
	}
	return publishDataDirectory(ctx, destination, func(staging string) error {
		in, err := root.Open("easm.db")
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(filepath.Join(staging, "easm.db"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		_, err = io.Copy(out, &contextReader{ctx: ctx, r: in})
		syncErr := out.Sync()
		closeErr := out.Close()
		if err != nil {
			return err
		}
		if syncErr != nil {
			return syncErr
		}
		if closeErr != nil {
			return closeErr
		}
		if _, err := copyEvidence(ctx, backup, staging); err != nil {
			return err
		}
		sums, err := dataChecksums(ctx, staging)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(sums, manifest.Files) {
			return fmt.Errorf("backup checksum mismatch: database or evidence is missing, changed or unexpected")
		}
		// Validate integrity and schema compatibility before publishing. Opening
		// the restored store later performs normal interrupted-job recovery.
		db, err := sqlite.Open(ctx, staging)
		if err != nil {
			return err
		}
		defer db.Close()
		var check string
		if err := db.Reader.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&check); err != nil {
			return err
		}
		if check != "ok" {
			return fmt.Errorf("restored database integrity: %s", check)
		}
		rows, err := db.Reader.QueryContext(ctx, "PRAGMA foreign_key_check")
		if err != nil {
			return err
		}
		invalid := rows.Next()
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		if invalid {
			return fmt.Errorf("restored database has invalid references")
		}
		return db.Close()
	})
}

func dataChecksums(ctx context.Context, directory string) (map[string]string, error) {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	sums := map[string]string{}
	err = fs.WalkDir(root.FS(), ".", func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		if path != "easm.db" && !strings.HasPrefix(path, "runs/") {
			return fmt.Errorf("unexpected backup file: %s", path)
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("non-regular backup file: %s", path)
		}
		f, err := root.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		hash := sha256.New()
		if _, err := io.Copy(hash, &contextReader{ctx: ctx, r: f}); err != nil {
			return err
		}
		sums[path] = hex.EncodeToString(hash.Sum(nil))
		return nil
	})
	return sums, err
}

func publishDataDirectory(ctx context.Context, destination string, build func(string) error) error {
	destination, err := filepath.Abs(destination)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0700); err != nil {
		return err
	}
	if err := os.Mkdir(destination, 0700); err != nil {
		return fmt.Errorf("destination must not exist: %w", err)
	}
	defer os.Remove(destination)
	staging, err := os.MkdirTemp(filepath.Dir(destination), ".easm-stage-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(staging)
	if err := build(staging); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := os.Remove(destination); err != nil {
		return fmt.Errorf("destination reservation changed: %w", err)
	}
	return os.Rename(staging, destination)
}
