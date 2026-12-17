package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"easm/internal/core"
	"easm/internal/store"
	"easm/internal/testutil"
)

func TestPostgresImportPreservesDataEvidenceAndRecovery(t *testing.T) {
	source := testutil.DB(t)
	ctx := context.Background()
	if err := source.Bootstrap(ctx, "admin", "import-test-password", ""); err != nil {
		t.Fatal(err)
	}
	project, root := testutil.Project(t, source)
	scan, err := source.StartScan(ctx, project, "import-test")
	if err != nil {
		t.Fatal(err)
	}
	job, err := source.Claim(ctx, "source-worker")
	if err != nil || job == nil {
		t.Fatal(job, err)
	}
	result := core.Result{Records: []core.Record{{Kind: "domain", Key: "example.com", Source: "import", Data: map[string]any{"domain": "example.com"}}}, Completed: []core.Probe{{Kind: "dns", Key: "example.com"}}}
	if err := source.Finish(ctx, *job, result, nil); err != nil {
		t.Fatal(err)
	}
	running, err := source.Claim(ctx, "source-worker")
	if err != nil || running == nil {
		t.Fatal(running, err)
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := source.DB.Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	var user, asset int64
	if err := source.ReadRow(ctx, "SELECT id FROM users LIMIT 1").Scan(&user); err != nil {
		t.Fatal(err)
	}
	if err := source.ReadRow(ctx, "SELECT id FROM assets LIMIT 1").Scan(&asset); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO asset_reviews(asset_id,status,note,updated_by) VALUES($1,'confirmed','original review',$2)`, asset, user)
	exec(`UPDATE asset_reviews SET status='dependency',note='review changed' WHERE asset_id=$1`, asset)
	exec(`INSERT INTO known_domains(project_id,root_id,name,note,created_by,updated_by) VALUES($1,$2,'api.example.com','original seed',$3,$3)`, project, root, user)
	exec(`INSERT INTO scan_known_domains(scan_id,seed_id,root_id,name,note,created_by) SELECT $1,id,root_id,name,note,created_by FROM known_domains`, scan)
	if err := source.CreateSession(ctx, core.Hash([]byte("import-session")), user); err != nil {
		t.Fatal(err)
	}
	sourceDir := t.TempDir()
	rel := filepath.Join("runs", fmt.Sprint(scan), fmt.Sprint(job.ID), fmt.Sprint(job.Generation), "native.stdout")
	if err := os.MkdirAll(filepath.Dir(filepath.Join(sourceDir, rel)), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sourceDir, rel), []byte("retained raw evidence\n"), 0600); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(t.TempDir(), "imported")
	u, err := url.Parse(os.Getenv("EASM_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", source.DB.Config().ConnConfig.RuntimeParams["search_path"])
	q.Set("default_transaction_read_only", "on")
	u.RawQuery = q.Encode()
	if err := importPostgres(ctx, destination, u.String(), sourceDir); err != nil {
		t.Fatal(err)
	}
	local, err := store.OpenLocal(ctx, destination)
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	count := func(s *store.Store, query string, args ...any) int {
		t.Helper()
		var n int
		if err := s.ReadRow(ctx, query, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for _, table := range []string{"users", "sessions", "dictionaries", "projects", "roots", "scans", "jobs", "job_dependencies", "assets", "observations", "asset_reviews", "asset_review_history", "probe_completions", "known_domains", "scan_known_domains"} {
		if a, b := count(source, "SELECT count(*) FROM "+table), count(local, "SELECT count(*) FROM "+table); a != b {
			t.Fatal("row count", table, a, b)
		}
	}
	if count(local, "SELECT count(*) FROM asset_review_history") != 2 {
		t.Fatal("audit history duplicated")
	}
	if count(local, "SELECT count(*) FROM asset_current WHERE root_id=$1", root) != 1 {
		t.Fatal("current evidence not rebuilt")
	}
	if err := local.ReadRow(ctx, "SELECT id FROM assets WHERE id=$1", asset).Scan(&asset); err != nil {
		t.Fatal("asset IDs changed", err)
	}
	data, err := os.ReadFile(filepath.Join(destination, rel))
	if err != nil || string(data) != "retained raw evidence\n" {
		t.Fatal(string(data), err)
	}
	if _, err := os.Stat(filepath.Join(sourceDir, rel)); err != nil {
		t.Fatal("source evidence changed", err)
	}
	claimed, err := local.Claim(ctx, "local-worker")
	if err != nil || claimed == nil || claimed.ID != running.ID || claimed.Generation <= running.Generation {
		t.Fatal("interrupted work not recovered", claimed, err)
	}
	var sourceGeneration int64
	var sourceStatus string
	if err := source.ReadRow(ctx, "SELECT generation,status FROM jobs WHERE id=$1", running.ID).Scan(&sourceGeneration, &sourceStatus); err != nil || sourceGeneration != running.Generation || sourceStatus != "running" {
		t.Fatal("source modified", sourceGeneration, sourceStatus, err)
	}
	if err := local.Finish(ctx, *running, core.Result{}, nil); err == nil {
		t.Fatal("old owner accepted")
	}
	newProject, err := local.CreateProject(ctx, "after-import", core.DefaultPolicy())
	if err != nil || newProject <= project {
		t.Fatal("identity sequence not advanced", newProject, err)
	}
	if err := importPostgres(ctx, destination, u.String(), sourceDir); err == nil {
		t.Fatal("existing destination overwritten")
	}
	if _, err := local.ImportPostgres(ctx, source); err == nil {
		t.Fatal("non-empty destination accepted")
	}
	raw, err := os.ReadFile(filepath.Join(destination, "import.json"))
	if err != nil {
		t.Fatal(err)
	}
	var report map[string]any
	if err := json.Unmarshal(raw, &report); err != nil || report["evidence_files"] != float64(1) {
		t.Fatal(report, err)
	}
	// A late schema mismatch must roll back every previously copied table and
	// restore the destination's audit triggers as part of that same transaction.
	empty, err := store.OpenLocal(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer empty.Close()
	exec("ALTER TABLE scan_known_domains RENAME COLUMN note TO old_note")
	if _, err := empty.ImportPostgres(ctx, source); err == nil {
		t.Fatal("missing source column accepted")
	}
	if count(empty, "SELECT count(*) FROM users") != 0 || count(empty, "SELECT count(*) FROM assets") != 0 || count(empty, "SELECT count(*) FROM sqlite_master WHERE type='trigger' AND name LIKE 'asset_review_%'") != 2 {
		t.Fatal("partial import committed")
	}
}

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
