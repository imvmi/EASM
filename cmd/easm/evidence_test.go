package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestEvidenceCopyRejectsEscapesAndHonorsCancellation(t *testing.T) {
	source := t.TempDir()
	if err := os.Mkdir(filepath.Join(source, "runs"), 0700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(outside, []byte("outside"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(source, "runs", "escape")); err != nil {
		t.Fatal(err)
	}
	if _, err := copyEvidence(context.Background(), source, t.TempDir()); err == nil {
		t.Fatal("symlink copied")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := copyEvidence(ctx, source, t.TempDir()); err == nil {
		t.Fatal("cancellation ignored")
	}
}
