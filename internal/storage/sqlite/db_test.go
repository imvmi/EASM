package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestWALReadersConcurrentWritesAndPersistence(t *testing.T) {
	ctx := context.Background()
	directory := t.TempDir()
	db, err := Open(ctx, directory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if other, err := Open(ctx, directory); !errors.Is(err, ErrInUse) {
		if other != nil {
			_ = other.Close()
		}
		t.Fatal("second instance admitted", err)
	}
	if err := db.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "INSERT INTO settings(key,value) VALUES('before','{}')")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// Keep an older reader snapshot open while writers commit through WAL.
	reader, err := db.Reader.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Rollback()
	var before int
	if err := reader.QueryRowContext(ctx, "SELECT count(*) FROM settings").Scan(&before); err != nil || before != 1 {
		t.Fatal(before, err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 20)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs <- db.Write(ctx, func(tx *sql.Tx) error {
				_, err := tx.ExecContext(ctx, "INSERT INTO settings(key,value) VALUES(?,?)", fmt.Sprint(i), `{"saved":true}`)
				return err
			})
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	var count int
	if err := reader.QueryRowContext(ctx, "SELECT count(*) FROM settings").Scan(&count); err != nil || count != before {
		t.Fatal("reader snapshot changed", count, err)
	}
	_ = reader.Rollback()
	if err := db.Reader.QueryRowContext(ctx, "SELECT count(*) FROM settings").Scan(&count); err != nil || count != 21 {
		t.Fatal("writes lost", count, err)
	}
	if _, err := db.Reader.ExecContext(ctx, "DELETE FROM settings"); err == nil {
		t.Fatal("reader pool permits writes")
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(ctx, directory)
	if err != nil {
		t.Fatal("restart failed", err)
	}
	if err := db.Reader.QueryRowContext(ctx, "SELECT count(*) FROM settings").Scan(&count); err != nil || count != 21 {
		t.Fatal("restart lost committed data", count, err)
	}
}

func TestTransactionsConstraintsAndCancelledWriter(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	want := errors.New("reject batch")
	err = db.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.Exec("INSERT INTO settings VALUES('rollback','{}')"); err != nil {
			return err
		}
		return want
	})
	if !errors.Is(err, want) {
		t.Fatal(err)
	}
	var count int
	if err := db.Reader.QueryRow("SELECT count(*) FROM settings").Scan(&count); err != nil || count != 0 {
		t.Fatal("partial transaction persisted", count, err)
	}
	for _, query := range []string{
		"INSERT INTO settings VALUES('bad-json','invalid')",
		"INSERT INTO sessions VALUES('orphan',999,0)",
	} {
		if err := db.Write(ctx, func(tx *sql.Tx) error { _, err := tx.Exec(query); return err }); err == nil {
			t.Fatal("constraint not enforced", query)
		}
	}
	started, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() { done <- db.Write(ctx, func(*sql.Tx) error { close(started); <-release; return nil }) }()
	<-started
	cancelCtx, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	err = db.Write(cancelCtx, func(*sql.Tx) error { return errors.New("cancelled writer ran") })
	close(release)
	if firstErr := <-done; firstErr != nil {
		t.Fatal(firstErr)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("writer admission ignored cancellation", err)
	}
}

func TestBackupContainsWALAndRefusesOverwrite(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.Exec("INSERT INTO settings VALUES('snapshot','{\"version\":1}')")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(t.TempDir(), "easm.db")
	if err := db.Backup(ctx, destination); err != nil {
		t.Fatal(err)
	}
	if err := db.Backup(ctx, destination); err == nil {
		t.Fatal("existing backup overwritten")
	}
	backup, err := Open(ctx, filepath.Dir(destination))
	if err != nil {
		t.Fatal(err)
	}
	defer backup.Close()
	var value, integrity string
	if err := backup.Reader.QueryRow("SELECT value FROM settings WHERE key='snapshot'").Scan(&value); err != nil || value != `{"version":1}` {
		t.Fatal("WAL data missing in backup", value, err)
	}
	if err := backup.Reader.QueryRow("PRAGMA integrity_check").Scan(&integrity); err != nil || integrity != "ok" {
		t.Fatal("invalid backup", integrity, err)
	}
}

func TestNewerSchemaIsRejectedAndLockReleased(t *testing.T) {
	ctx := context.Background()
	directory := t.TempDir()
	db, err := Open(ctx, directory)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.writer.Exec("PRAGMA user_version=999"); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if db, err := Open(ctx, directory); err == nil || errors.Is(err, ErrInUse) {
			if db != nil {
				db.Close()
			}
			t.Fatal("future migration accepted or lock leaked", err)
		}
	}
}
