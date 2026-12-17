package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"easm/internal/core"
)

func queueProject(t *testing.T, db *DB, name string) (project, root int64) {
	t.Helper()
	ctx := context.Background()
	p := core.DefaultPolicy()
	p.Schedule = "manual"
	err := db.Write(ctx, func(tx *sql.Tx) error {
		now := Timestamp(time.Now())
		if err := tx.QueryRow("INSERT INTO projects(name,policy,created_at) VALUES(?,?,?) RETURNING id", name, string(core.JSON(p)), now).Scan(&project); err != nil {
			return err
		}
		return tx.QueryRow("INSERT INTO roots(project_id,name,created_at) VALUES(?,?,?) RETURNING id", project, name+".test", now).Scan(&root)
	})
	if err != nil {
		t.Fatal(err)
	}
	return
}

func TestQueueSchedulingAndProjectFairness(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	first, _ := queueProject(t, db, "first")
	second, _ := queueProject(t, db, "second")
	policy := core.DefaultPolicy()
	policy.Schedule = "daily"
	if err := db.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.Exec("UPDATE projects SET policy=?,next_run=?", string(core.JSON(policy)), Timestamp(time.Now().Add(-time.Hour)))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Schedule(ctx); err != nil {
		t.Fatal(err)
	}
	for _, want := range []int64{first, second, first, second} {
		job, err := db.ClaimAvailable(ctx, "fair", nil)
		if err != nil || job == nil || job.ProjectID != want {
			t.Fatal("project rotation lost", want, job, err)
		}
	}
	if err := db.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.Exec("UPDATE projects SET next_run=?", Timestamp(time.Now().Add(-time.Hour)))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Schedule(ctx); err != nil {
		t.Fatal(err)
	}
	var scans, skips int
	if err := db.Reader.QueryRow("SELECT count(*) FROM scans").Scan(&scans); err != nil || scans != 2 {
		t.Fatal("overlapping scheduled scan", scans, err)
	}
	if err := db.Reader.QueryRow("SELECT count(*) FROM system_events").Scan(&skips); err != nil || skips != 2 {
		t.Fatal("overlap not recorded", skips, err)
	}
	var overdue int
	if err := db.Reader.QueryRow("SELECT count(*) FROM projects WHERE next_run<=?", Timestamp(time.Now())).Scan(&overdue); err != nil || overdue != 0 {
		t.Fatal("schedule not advanced", overdue, err)
	}
}

func TestQueueConcurrentClaimsAndDAGCompletion(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	project, _ := queueProject(t, db, "pipeline")
	scan, err := db.StartScan(ctx, project, "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.StartScan(ctx, project, "overlap", nil); err == nil {
		t.Fatal("overlapping scan admitted")
	}
	blocked, err := db.ClaimAvailable(ctx, "blocked", []string{"passive", "bruteforce"})
	if err != nil || blocked != nil {
		t.Fatal("blocked stages consumed attempt", blocked, err)
	}
	var wg sync.WaitGroup
	jobs := make(chan *core.Job, 8)
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			j, err := db.ClaimAvailable(ctx, fmt.Sprint(i), nil)
			jobs <- j
			errs <- err
		}(i)
	}
	wg.Wait()
	close(jobs)
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	seen := map[int64]bool{}
	for job := range jobs {
		if job == nil {
			continue
		}
		if seen[job.ID] || job.Attempts != 1 || job.Generation != 1 {
			t.Fatal("duplicate claim or attempt", job)
		}
		seen[job.ID] = true
		if err := db.FinishJob(ctx, *job, core.Result{}, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	if len(seen) != 2 {
		t.Fatal("DAG admitted dependent jobs", seen)
	}
	for {
		job, err := db.ClaimAvailable(ctx, "drain", nil)
		if err != nil {
			t.Fatal(err)
		}
		if job == nil {
			break
		}
		seen[job.ID] = true
		if err := db.FinishJob(ctx, *job, core.Result{}, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	if len(seen) != len(core.Stages) {
		t.Fatal("pipeline incomplete", len(seen))
	}
	if err := db.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	var status string
	if err := db.Reader.QueryRow("SELECT status FROM scans WHERE id=?", scan).Scan(&status); err != nil || status != "succeeded" {
		t.Fatal(status, err)
	}
}

func TestQueueRestartFencingAndAtomicFinish(t *testing.T) {
	ctx := context.Background()
	directory := t.TempDir()
	db, err := Open(ctx, directory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	project, _ := queueProject(t, db, "restart")
	scan, err := db.StartScan(ctx, project, "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	old, err := db.ClaimAvailable(ctx, "before", nil)
	if err != nil || old == nil {
		t.Fatal(old, err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = Open(ctx, directory)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.RecoverInterrupted(ctx); err != nil {
		t.Fatal(err)
	}
	if ok, err := db.Heartbeat(ctx, *old); err != nil || ok {
		t.Fatal("expired lease renewed", ok, err)
	}
	job, err := db.ClaimAvailable(ctx, "after", nil)
	if err != nil || job == nil {
		t.Fatal(job, err)
	}
	if job.ID != old.ID || job.Generation != old.Generation+1 || job.Attempts != old.Attempts+1 {
		t.Fatal("restart reset identity", old, job)
	}
	called := false
	if err := db.FinishJob(ctx, *old, core.Result{}, nil, func(*sql.Tx) error { called = true; return nil }); !errors.Is(err, ErrLeaseLost) || called {
		t.Fatal("old writer admitted", err)
	}
	want := errors.New("late ingest failure")
	result := core.Result{Completed: []core.Probe{{Kind: "passive", Key: "fixture"}}}
	err = db.FinishJob(ctx, *job, result, nil, func(tx *sql.Tx) error {
		if _, err := tx.Exec("INSERT INTO settings VALUES('partial','{}')"); err != nil {
			return err
		}
		return want
	})
	if !errors.Is(err, want) {
		t.Fatal(err)
	}
	var count int
	for _, query := range []string{"SELECT count(*) FROM settings WHERE key='partial'", "SELECT count(*) FROM probe_completions"} {
		if err := db.Reader.QueryRow(query).Scan(&count); err != nil || count != 0 {
			t.Fatal("partial ingest persisted", count, err)
		}
	}
	if err := db.FinishJob(ctx, *job, result, nil, func(tx *sql.Tx) error { _, err := tx.Exec("INSERT INTO settings VALUES('complete','{}')"); return err }); err != nil {
		t.Fatal(err)
	}
	if err := db.Cancel(ctx, scan); err != nil {
		t.Fatal(err)
	}
	if err := db.Retry(ctx, scan); err != nil {
		t.Fatal(err)
	}
	if err := db.Reader.QueryRow("SELECT count(*) FROM jobs WHERE id=? AND status='succeeded'", job.ID).Scan(&count); err != nil || count != 1 {
		t.Fatal("retry reset successful predecessor", count, err)
	}
	if err := db.Reader.QueryRow("SELECT count(*) FROM probe_completions WHERE job_id=?", job.ID).Scan(&count); err != nil || count != 1 {
		t.Fatal("retry erased checkpoint", count, err)
	}
}

func TestTargetedQueueSnapshotsSeedsAndDoesNotBaseline(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	project, root := queueProject(t, db, "targeted")
	var seed int64
	err = db.Write(ctx, func(tx *sql.Tx) error {
		now := Timestamp(time.Now())
		return tx.QueryRow("INSERT INTO known_domains(project_id,root_id,name,note,created_at,updated_at) VALUES(?,?,?,'original',?,?) RETURNING id", project, root, "api.targeted.test", now, now).Scan(&seed)
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.StartScan(ctx, project, "targeted", []int64{}); err == nil {
		t.Fatal("empty target scan admitted")
	}
	if _, err := db.StartScan(ctx, project, "targeted", []int64{seed}); err != nil {
		t.Fatal(err)
	}
	if err := db.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.Exec("UPDATE known_domains SET name='changed.targeted.test',note='changed'")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for {
		job, err := db.ClaimAvailable(ctx, "targeted", nil)
		if err != nil {
			t.Fatal(err)
		}
		if job == nil {
			break
		}
		if !job.Targeted || len(job.KnownDomains) != 1 || job.KnownDomains[0].Name != "api.targeted.test" || job.KnownDomains[0].Note != "original" {
			t.Fatal("seed snapshot changed", job)
		}
		if err := db.FinishJob(ctx, *job, core.Result{}, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	var count int
	if err := db.Reader.QueryRow("SELECT count(*) FROM baselines").Scan(&count); err != nil || count != 0 {
		t.Fatal("targeted scan established full root baseline", count, err)
	}
}
