// Package sqlite is the embedded storage backend. It owns one writer, a WAL
// reader pool and the process lock for a data directory.
package sqlite

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gofrs/flock"
	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrations embed.FS

var ErrInUse = errors.New("data directory is already in use by another EASM instance")

type DB struct {
	Reader    *sql.DB
	writer    *sql.DB
	lock      *flock.Flock
	path      string
	closeOnce sync.Once
	closeErr  error
}

// Times are UTC microseconds, avoiding locale and variable-width text ordering.
func Timestamp(t time.Time) int64 { return t.UTC().UnixMicro() }
func Time(value int64) time.Time  { return time.UnixMicro(value).UTC() }

func Open(ctx context.Context, directory string) (_ *DB, err error) {
	if directory == "" {
		return nil, fmt.Errorf("data directory is required")
	}
	directory, err = filepath.Abs(directory)
	if err != nil {
		return nil, err
	}
	if err = os.MkdirAll(directory, 0700); err != nil {
		return nil, err
	}
	directory, err = filepath.EvalSymlinks(directory)
	if err != nil {
		return nil, err
	}
	db := &DB{path: filepath.Join(directory, "easm.db"), lock: flock.New(filepath.Join(directory, "easm.lock"), flock.SetPermissions(0600))}
	locked, err := db.lock.TryLock()
	if err != nil {
		_ = db.lock.Close()
		return nil, err
	}
	if !locked {
		_ = db.lock.Close()
		return nil, ErrInUse
	}
	defer func() {
		if err != nil {
			_ = db.Close()
		}
	}()
	file, err := os.OpenFile(db.path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = file.Close(); err != nil {
		return nil, err
	}
	u := url.URL{Scheme: "file", Path: filepath.ToSlash(db.path)}
	q := url.Values{}
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "synchronous(NORMAL)")
	q.Set("_txlock", "immediate")
	u.RawQuery = q.Encode()
	db.writer, err = sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	db.writer.SetMaxOpenConns(1)
	db.writer.SetMaxIdleConns(1)
	var journal string
	if err = db.writer.QueryRowContext(ctx, "PRAGMA journal_mode=WAL").Scan(&journal); err != nil {
		return nil, err
	}
	if journal != "wal" {
		return nil, fmt.Errorf("SQLite WAL unavailable: %s", journal)
	}
	if err = db.migrate(ctx); err != nil {
		return nil, err
	}
	q.Del("_txlock")
	q.Add("_pragma", "query_only(1)")
	q.Set("mode", "ro")
	u.RawQuery = q.Encode()
	db.Reader, err = sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	db.Reader.SetMaxOpenConns(4)
	db.Reader.SetMaxIdleConns(4)
	if err = db.Reader.PingContext(ctx); err != nil {
		return nil, err
	}
	return db, nil
}

func (db *DB) Close() error {
	db.closeOnce.Do(func() {
		if db.Reader != nil {
			db.closeErr = errors.Join(db.closeErr, db.Reader.Close())
		}
		if db.writer != nil {
			db.closeErr = errors.Join(db.closeErr, db.writer.Close())
		}
		if db.lock != nil {
			db.closeErr = errors.Join(db.closeErr, db.lock.Close())
		}
	})
	return db.closeErr
}

// Write serializes short transactions. Network operations must run outside fn.
// The connection DSN uses BEGIN IMMEDIATE so write acquisition precedes reads.
func (db *DB) Write(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := db.writer.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func (db *DB) migrate(ctx context.Context) error {
	names, err := migrations.ReadDir("migrations")
	if err != nil {
		return err
	}
	sort.Slice(names, func(i, j int) bool { return names[i].Name() < names[j].Name() })
	return db.Write(ctx, func(tx *sql.Tx) error {
		var current int
		if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&current); err != nil {
			return err
		}
		if current > len(names) {
			return fmt.Errorf("database version %d is newer than supported version %d", current, len(names))
		}
		for index, file := range names {
			version := index + 1
			if !strings.HasPrefix(file.Name(), fmt.Sprintf("%03d_", version)) {
				return fmt.Errorf("invalid migration sequence: %s", file.Name())
			}
			if version <= current {
				continue
			}
			body, err := migrations.ReadFile("migrations/" + file.Name())
			if err != nil {
				return err
			}
			if _, err = tx.ExecContext(ctx, string(body)); err != nil {
				return fmt.Errorf("migration %s: %w", file.Name(), err)
			}
			if _, err = tx.ExecContext(ctx, "PRAGMA user_version="+strconv.Itoa(version)); err != nil {
				return err
			}
		}
		return nil
	})
}

// Backup creates a consistent standalone SQLite snapshot, including committed
// WAL data. Existing files are never overwritten, and partial copies are removed.
func (db *DB) Backup(ctx context.Context, destination string) (err error) {
	destination, err = filepath.Abs(destination)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if err = file.Close(); err != nil {
		_ = os.Remove(destination)
		return err
	}
	defer func() {
		if err != nil {
			_ = os.Remove(destination)
		}
	}()
	_, err = db.writer.ExecContext(ctx, "VACUUM INTO ?", destination)
	return err
}
