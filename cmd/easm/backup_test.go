package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"easm/internal/core"
	"easm/internal/storage/sqlite"
	"easm/internal/store"
)

func TestBackupRestoreIncludesEvidenceAndValidatesBeforePublishing(t *testing.T) {
	ctx := context.Background()
	data := filepath.Join(t.TempDir(), "data")
	s, err := store.OpenLocal(ctx, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Bootstrap(ctx, "admin", "backup-test-password", ""); err != nil {
		t.Fatal(err)
	}
	project, err := s.CreateProject(ctx, "backup project", core.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	rel := filepath.Join("runs", "1", "2", "3", "evidence.stdout")
	if err := os.MkdirAll(filepath.Dir(filepath.Join(data, rel)), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(data, rel), []byte("raw evidence\n"), 0600); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(t.TempDir(), "backup")
	if err := backupData(ctx, data, backup); !errors.Is(err, sqlite.ErrInUse) {
		t.Fatal("running instance not excluded", err)
	}
	s.Close()
	if err := backupData(ctx, data, backup); err != nil {
		t.Fatal(err)
	}
	if err := backupData(ctx, data, backup); err == nil {
		t.Fatal("existing backup overwritten")
	}
	restored := filepath.Join(t.TempDir(), "restored")
	if err := restoreData(ctx, backup, restored); err != nil {
		t.Fatal(err)
	}
	reopened, err := store.OpenLocal(ctx, restored)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	var name string
	if err := reopened.ReadRow(ctx, "SELECT name FROM projects WHERE id=$1", project).Scan(&name); err != nil || name != "backup project" {
		t.Fatal("database lost", name, err)
	}
	raw, err := os.ReadFile(filepath.Join(restored, rel))
	if err != nil || string(raw) != "raw evidence\n" {
		t.Fatal("evidence lost", string(raw), err)
	}
	if err := restoreData(ctx, backup, restored); err == nil {
		t.Fatal("existing destination overwritten")
	}
	if err := os.WriteFile(filepath.Join(backup, rel), []byte("tampered"), 0600); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(t.TempDir(), "bad")
	if err := restoreData(ctx, backup, bad); err == nil {
		t.Fatal("tampered evidence accepted")
	}
	if _, err := os.Stat(bad); !os.IsNotExist(err) {
		t.Fatal("failed restore was published", err)
	}
	if err := os.Remove(filepath.Join(backup, rel)); err != nil {
		t.Fatal(err)
	}
	if err := restoreData(ctx, backup, bad); err == nil {
		t.Fatal("missing evidence accepted")
	}
	if _, err := copyEvidence(ctx, data, filepath.Join(data, "runs")); err == nil {
		t.Fatal("recursive self-copy accepted")
	}
}
