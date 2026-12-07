package store_test

import (
	"context"
	"errors"
	"testing"

	"easm/internal/core"
	"easm/internal/testutil"
)

func TestProbeCheckpointsResumeFenceAndShareOnlyIPTasks(t *testing.T) {
	s := testutil.DB(t)
	ctx := context.Background()
	pid, _ := testutil.Project(t, s)
	if _, e := s.DB.Exec(ctx, "INSERT INTO roots(project_id,name) VALUES($1,'other.test')", pid); e != nil {
		t.Fatal(e)
	}
	scan, e := s.StartScan(ctx, pid, "test")
	if e != nil {
		t.Fatal(e)
	}
	a := mustClaim(t, s)
	b, e := s.ClaimAvailable(ctx, "other-root", []string{"bruteforce"})
	if e != nil || b == nil {
		t.Fatal(b, e)
	}
	if a.RootID == b.RootID {
		t.Fatal("expected distinct roots")
	}
	task, e := s.AcquireProbeTask(ctx, *a, "ports", "same-policy-and-ip")
	if e != nil || task.State != "claimed" {
		t.Fatal(task, e)
	}
	busy, e := s.AcquireProbeTask(ctx, *b, "ports", "same-policy-and-ip")
	if e != nil || busy.State != "busy" {
		t.Fatal("concurrent probe not deduplicated", busy, e)
	}
	r := core.Result{Records: []core.Record{{Kind: "endpoint", Key: "1.1.1.1:443", Source: "fixture"}}}
	if e = s.FinishProbeTask(ctx, *a, task, r, nil); e != nil {
		t.Fatal(e)
	}
	shared, e := s.AcquireProbeTask(ctx, *b, "ports", "same-policy-and-ip")
	if e != nil || shared.State != "succeeded" || len(shared.Result.Records) != 1 {
		t.Fatal("cross-root IP result not reused", shared, e)
	}
	for _, kind := range []string{"web", "tls"} {
		x, e := s.AcquireProbeTask(ctx, *a, kind, "same-key")
		if e != nil {
			t.Fatal(e)
		}
		y, e := s.AcquireProbeTask(ctx, *b, kind, "same-key")
		if e != nil || x.ID == y.ID || y.State != "claimed" {
			t.Fatal("Host/SNI tasks shared across roots", kind, e)
		}
	}
	failed, e := s.AcquireProbeTask(ctx, *a, "services", "fail-once")
	if e != nil {
		t.Fatal(e)
	}
	if e = s.FinishProbeTask(ctx, *a, failed, r, errors.New("interrupted")); e != nil {
		t.Fatal(e)
	}
	retry, e := s.AcquireProbeTask(ctx, *a, "services", "fail-once")
	if e != nil || retry.State != "claimed" || retry.Token <= failed.Token {
		t.Fatal(retry, e)
	}
	if e = s.FinishProbeTask(ctx, *a, failed, r, nil); e == nil {
		t.Fatal("stale task token committed")
	}
	if e = s.FinishProbeTask(ctx, *a, retry, r, nil); e != nil {
		t.Fatal(e)
	}
	abandoned, e := s.AcquireProbeTask(ctx, *a, "ports", "crashed-child")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.DB.Exec(ctx, "UPDATE jobs SET lease_until=clock_timestamp()-interval '1 second' WHERE id=$1", a.ID); e != nil {
		t.Fatal(e)
	}
	recovered, e := s.AcquireProbeTask(ctx, *b, "ports", "crashed-child")
	if e != nil || recovered.State != "claimed" || recovered.Token <= abandoned.Token {
		t.Fatal(recovered, e)
	}
	if e = s.FinishProbeTask(ctx, *a, abandoned, r, nil); e == nil {
		t.Fatal("expired supervisor committed")
	}
	if e = s.Cancel(ctx, scan); e != nil {
		t.Fatal(e)
	}
	if e = s.FinishProbeTask(ctx, *b, recovered, r, nil); e == nil {
		t.Fatal("cancelled supervisor committed")
	}
	if e = s.Retry(ctx, scan); e != nil {
		t.Fatal(e)
	}
	fresh := mustClaim(t, s)
	checkpoint, e := s.AcquireProbeTask(ctx, *fresh, "ports", "same-policy-and-ip")
	if e != nil || checkpoint.State != "succeeded" {
		t.Fatal("manual retry lost successful checkpoint", checkpoint, e)
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM probe_task_attempts WHERE task_id=$1", retry.ID); n != 2 {
		t.Fatal("attempt evidence lost", n)
	}
	changed, e := s.AcquireProbeTask(ctx, *fresh, "ports", "different-policy-or-input")
	if e != nil || changed.State != "claimed" {
		t.Fatal("changed input reused", changed, e)
	}
}

func TestProbeCheckpointRetryBudgetAndScanIsolation(t *testing.T) {
	s := testutil.DB(t)
	ctx := context.Background()
	pid, _ := testutil.Project(t, s)
	scan, e := s.StartScan(ctx, pid, "test")
	if e != nil {
		t.Fatal(e)
	}
	j := mustClaim(t, s)
	j.Policy.Retries = 0
	task, e := s.AcquireProbeTask(ctx, *j, "ports", "target")
	if e != nil {
		t.Fatal(e)
	}
	if e = s.FinishProbeTask(ctx, *j, task, core.Result{}, errors.New("failed")); e != nil {
		t.Fatal(e)
	}
	failed, e := s.AcquireProbeTask(ctx, *j, "ports", "target")
	if e != nil || failed.State != "failed" {
		t.Fatal("budget exceeded", failed, e)
	}
	if e = s.Cancel(ctx, scan); e != nil {
		t.Fatal(e)
	}
	if _, e = s.StartScan(ctx, pid, "next-day"); e != nil {
		t.Fatal(e)
	}
	next := mustClaim(t, s)
	task2, e := s.AcquireProbeTask(ctx, *next, "ports", "target")
	if e != nil || task2.State != "claimed" || task2.ID == task.ID {
		t.Fatal("checkpoint escaped scan", task2, e)
	}
}
