package store_test

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"easm/internal/core"
	"easm/internal/store"
	"easm/internal/testutil"
)

func mustClaim(t *testing.T, s *store.Store) *core.Job {
	t.Helper()
	j, e := s.Claim(context.Background(), "test-worker")
	if e != nil || j == nil {
		t.Fatalf("claim: %v %v", j, e)
	}
	return j
}
func result(names ...string) core.Result {
	r := core.Result{Meta: map[string]any{}}
	for _, name := range names {
		r.Records = append(r.Records, core.Record{Kind: "domain", Key: name, Source: "fixture", Data: map[string]any{}})
	}
	return r
}
func completeRest(t *testing.T, s *store.Store) {
	t.Helper()
	for {
		j, e := s.Claim(context.Background(), "test-worker")
		if e != nil {
			t.Fatal(e)
		}
		if j == nil {
			break
		}
		if e = s.Finish(context.Background(), *j, core.Result{}, nil); e != nil {
			t.Fatal(e)
		}
	}
	if e := s.Reconcile(context.Background()); e != nil {
		t.Fatal(e)
	}
}
func TestBaselineNewAndIdempotentRetry(t *testing.T) {
	s := testutil.DB(t)
	project, _ := testutil.Project(t, s)
	ctx := context.Background()
	scan, e := s.StartScan(ctx, project, "test")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.StartScan(ctx, project, "test"); e == nil {
		t.Fatal("overlapping scan accepted")
	}
	j := mustClaim(t, s)
	if e = s.Finish(ctx, *j, result("example.com", "www.example.com"), nil); e != nil {
		t.Fatal(e)
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM events WHERE category='initial'"); n != 2 {
		t.Fatal(n)
	}
	if e = s.Finish(ctx, *j, result("rogue.example.com"), nil); e == nil {
		t.Fatal("finished job accepted twice")
	}
	completeRest(t, s)
	var status string
	if err := s.ReadRow(ctx, "SELECT status FROM scans WHERE id=$1", scan).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "succeeded" {
		t.Fatal(status)
	}
	_, e = s.StartScan(ctx, project, "test")
	if e != nil {
		t.Fatal(e)
	}
	j = mustClaim(t, s)
	if e = s.Finish(ctx, *j, result("example.com", "www.example.com", "api.example.com"), fmt.Errorf("source timed out")); e != nil {
		t.Fatal(e)
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM events WHERE category='new'"); n != 1 {
		t.Fatal(n)
	}
	if _, err := testutil.Exec(ctx, s, "UPDATE jobs SET available_at=unixepoch()*1000000 WHERE id=$1", j.ID); err != nil {
		t.Fatal(err)
	}
	j = mustClaim(t, s)
	if e = s.Finish(ctx, *j, result("example.com", "www.example.com", "api.example.com"), nil); e != nil {
		t.Fatal(e)
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM events WHERE category='new'"); n != 1 {
		t.Fatalf("duplicate new event after retry: %d", n)
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM assets"); n != 3 {
		t.Fatal(n)
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM observations WHERE job_id=$1", j.ID); n != 3 {
		t.Fatalf("observations not idempotent: %d", n)
	}
}
func TestLeaseRecoveryAndCancelRetryFencing(t *testing.T) {
	s := testutil.DB(t)
	project, _ := testutil.Project(t, s)
	ctx := context.Background()
	scan, e := s.StartScan(ctx, project, "test")
	if e != nil {
		t.Fatal(e)
	}
	old := mustClaim(t, s)
	if _, err := testutil.Exec(ctx, s, "UPDATE jobs SET lease_until=(unixepoch()-1)*1000000 WHERE id=$1", old.ID); err != nil {
		t.Fatal(err)
	}
	if ok, e := s.Heartbeat(ctx, *old); e != nil || ok {
		t.Fatalf("expired worker revived itself: %v %v", ok, e)
	}
	recovered := mustClaim(t, s)
	if recovered.ID != old.ID || recovered.Generation <= old.Generation {
		t.Fatalf("lease not recovered: %+v", recovered)
	}
	if e = s.Finish(ctx, *old, result("stale.example.com"), nil); e == nil {
		t.Fatal("stale process overwrote recovered job")
	}
	if e = s.Cancel(ctx, scan); e != nil {
		t.Fatal(e)
	}
	if e = s.Retry(ctx, scan); e != nil {
		t.Fatal(e)
	}
	fresh := mustClaim(t, s)
	if fresh.Attempts != 1 || fresh.Generation <= recovered.Generation {
		t.Fatal("manual retry must reset budget but not fencing generation")
	}
	if e = s.Finish(ctx, *recovered, result("cancelled.example.com"), nil); e == nil {
		t.Fatal("cancelled process overwrote retried job")
	}
	if e = s.Finish(ctx, *fresh, result("valid.example.com"), nil); e != nil {
		t.Fatal(e)
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM assets"); n != 1 {
		t.Fatal(n)
	}
}
func TestConcurrentClaimAndPartialBaseline(t *testing.T) {
	s := testutil.DB(t)
	pid, _ := testutil.Project(t, s)
	ctx := context.Background()
	scan, e := s.StartScan(ctx, pid, "test")
	if e != nil {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	claimed := make(chan *core.Job, 8)
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			j, e := s.Claim(ctx, "concurrent")
			if e != nil {
				errs <- e
			}
			if j != nil {
				claimed <- j
			}
		}()
	}
	wg.Wait()
	close(claimed)
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}
	var jobs []*core.Job
	for j := range claimed {
		jobs = append(jobs, j)
	}
	if len(jobs) != 2 {
		t.Fatalf("expected parallel discovery jobs, got: %d", len(jobs))
	}
	if jobs[0].Stage != "passive" {
		jobs[0], jobs[1] = jobs[1], jobs[0]
	}
	if jobs[0].Stage != "passive" || jobs[1].Stage != "bruteforce" || jobs[0].ID == jobs[1].ID {
		t.Fatal("unexpected parallel claims", jobs)
	}
	if e = s.Finish(ctx, *jobs[1], core.Result{}, nil); e != nil {
		t.Fatal(e)
	}
	j := jobs[0]
	j.Policy.Retries = 0
	if e = s.Finish(ctx, *j, result("partial.example.com"), fmt.Errorf("source failure")); e != nil {
		t.Fatal(e)
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM baselines WHERE stage='passive'"); n != 0 {
		t.Fatal("failed stage completed baseline")
	}
	completeRest(t, s)
	if e = s.Retry(ctx, scan); e != nil {
		t.Fatal(e)
	}
	j = mustClaim(t, s)
	if e = s.Finish(ctx, *j, result("partial.example.com", "late.example.com"), nil); e != nil {
		t.Fatal(e)
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM events WHERE category='initial'"); n != 2 {
		t.Fatal(n)
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM events WHERE category='new'"); n != 0 {
		t.Fatal("baseline completion reported as new")
	}
}
func TestScheduleSkipsOverlapAndAdvances(t *testing.T) {
	s := testutil.DB(t)
	pid, _ := testutil.Project(t, s)
	ctx := context.Background()
	p := core.DefaultPolicy()
	if _, err := testutil.Exec(ctx, s, "UPDATE projects SET policy=$2,next_run=(unixepoch()-1)*1000000 WHERE id=$1", pid, core.JSON(p)); err != nil {
		t.Fatal(err)
	}
	if e := s.Schedule(ctx); e != nil {
		t.Fatal(e)
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM scans"); n != 1 {
		t.Fatal(n)
	}
	if _, err := testutil.Exec(ctx, s, "UPDATE projects SET next_run=(unixepoch()-1)*1000000 WHERE id=$1", pid); err != nil {
		t.Fatal(err)
	}
	if e := s.Schedule(ctx); e != nil {
		t.Fatal(e)
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM scans"); n != 1 {
		t.Fatal(n)
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM system_events"); n != 1 {
		t.Fatal(n)
	}
}

func TestRelationshipChangeAndReappearance(t *testing.T) {
	s := testutil.DB(t)
	pid, _ := testutil.Project(t, s)
	ctx := context.Background()
	scan := func(host string) {
		t.Helper()
		if _, e := s.StartScan(ctx, pid, "test"); e != nil {
			t.Fatal(e)
		}
		j := mustClaim(t, s)
		r := result(host)
		r.Records = append(r.Records, core.Record{Kind: "ip", Key: "8.8.8.8", Source: "fixture"})
		r.Edges = append(r.Edges, core.Edge{FromKind: "domain", FromKey: host, ToKind: "ip", ToKey: "8.8.8.8", Type: "resolves_to"})
		if e := s.Finish(ctx, *j, r, nil); e != nil {
			t.Fatal(e)
		}
		completeRest(t, s)
	}
	scan("a.example.com")
	scan("b.example.com")
	scan("b.example.com")
	if n := testutil.Count(t, s, "SELECT count(*) FROM events WHERE after_data->>'relationship'='resolves_to'"); n != 1 {
		t.Fatalf("relationship event count: %d", n)
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM events e JOIN assets a ON a.id=e.asset_id WHERE a.kind='ip' AND category='new'"); n != 0 {
		t.Fatal("known IP counted as new")
	}
	if _, e := testutil.Exec(ctx, s, "UPDATE assets SET inactive=true WHERE kind='domain' AND key='b.example.com'"); e != nil {
		t.Fatal(e)
	}
	scan("b.example.com")
	if n := testutil.Count(t, s, "SELECT count(*) FROM events WHERE category='reappeared'"); n != 1 {
		t.Fatal(n)
	}
}
