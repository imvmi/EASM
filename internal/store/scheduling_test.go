package store_test

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"easm/internal/core"
	"easm/internal/testutil"
)

func TestFairDispatchAcrossProjectsAndRoots(t *testing.T) {
	s := testutil.DB(t)
	ctx := context.Background()
	var projects []int64
	for p := 0; p < 2; p++ {
		var pid int64
		if e := s.DB.QueryRow(ctx, "INSERT INTO projects(name,policy) VALUES($1,$2) RETURNING id", fmt.Sprintf("project-%d", p), core.JSON(core.DefaultPolicy())).Scan(&pid); e != nil {
			t.Fatal(e)
		}
		projects = append(projects, pid)
		for r := 0; r < 3; r++ {
			if _, e := s.DB.Exec(ctx, "INSERT INTO roots(project_id,name) VALUES($1,$2)", pid, fmt.Sprintf("root-%d.example.com", r)); e != nil {
				t.Fatal(e)
			}
		}
		if _, e := s.StartScan(ctx, pid, "test"); e != nil {
			t.Fatal(e)
		}
	}
	seen := map[int64]bool{}
	for i := 0; i < 6; i++ {
		j := mustClaim(t, s)
		if j.ProjectID != projects[i%2] || seen[j.RootID] || j.Stage != "passive" {
			t.Fatalf("unfair dispatch %d: %+v", i, j)
		}
		seen[j.RootID] = true
		if e := s.Finish(ctx, *j, core.Result{}, nil); e != nil {
			t.Fatal(e)
		}
	}
	// Cursors are persisted, not local to a Worker. Migration also preserves them.
	if e := s.Migrate(ctx); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 6; i++ {
		j := mustClaim(t, s)
		if j.ProjectID != projects[i%2] || j.Stage != "bruteforce" {
			t.Fatalf("cursor not preserved: %+v", j)
		}
		if e := s.Finish(ctx, *j, core.Result{}, nil); e != nil {
			t.Fatal(e)
		}
	}
}

func TestConcurrentFairDispatchUsesDifferentRoots(t *testing.T) {
	s := testutil.DB(t)
	ctx := context.Background()
	pid, _ := testutil.Project(t, s)
	for i := 0; i < 3; i++ {
		if _, e := s.DB.Exec(ctx, "INSERT INTO roots(project_id,name) VALUES($1,$2)", pid, fmt.Sprintf("other-%d.example.com", i)); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := s.StartScan(ctx, pid, "test"); e != nil {
		t.Fatal(e)
	}
	type claim struct {
		j *core.Job
		e error
	}
	claims := make(chan claim, 4)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); j, e := s.Claim(ctx, "concurrent-fair"); claims <- claim{j, e} }()
	}
	wg.Wait()
	close(claims)
	seen := map[int64]bool{}
	for c := range claims {
		if c.e != nil || c.j == nil {
			t.Fatalf("claim: %v %+v", c.e, c.j)
		}
		if seen[c.j.RootID] {
			t.Fatal("concurrent claims bypassed root rotation")
		}
		seen[c.j.RootID] = true
	}
}

func TestCapacityFilterLeavesAttemptsUntouched(t *testing.T) {
	s := testutil.DB(t)
	ctx := context.Background()
	pid, _ := testutil.Project(t, s)
	scan, e := s.StartScan(ctx, pid, "test")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.DB.Exec(ctx, "UPDATE jobs SET status='succeeded',finished_at=now() WHERE scan_id=$1 AND position<4", scan); e != nil {
		t.Fatal(e)
	}
	j, e := s.ClaimAvailable(ctx, "capacity", []string{"services", "tls"})
	if e != nil || j == nil || j.Stage != "web" {
		t.Fatalf("ready Web starved by blocked tools: %+v %v", j, e)
	}
	if e = s.Finish(ctx, *j, core.Result{}, nil); e != nil {
		t.Fatal(e)
	}
	if j, e = s.ClaimAvailable(ctx, "capacity", []string{"services", "tls"}); e != nil || j != nil {
		t.Fatal("blocked tool claimed", j, e)
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM jobs WHERE scan_id=$1 AND stage IN ('services','tls') AND status='pending' AND attempts=0 AND generation=0", scan); n != 2 {
		t.Fatal("capacity wait consumed attempts")
	}
	// Feedback uses the same tool filter.
	if _, e = s.DB.Exec(ctx, "UPDATE jobs SET status='succeeded',finished_at=now() WHERE scan_id=$1 AND position<9", scan); e != nil {
		t.Fatal(e)
	}
	j, e = s.ClaimAvailable(ctx, "capacity", []string{"services", "tls"})
	if e != nil || j == nil || j.Stage != "web-feedback" {
		t.Fatalf("feedback filter: %+v %v", j, e)
	}
	if e = s.Finish(ctx, *j, core.Result{}, nil); e != nil {
		t.Fatal(e)
	}
	j = mustClaim(t, s)
	if j.Stage != "services-feedback" || j.Attempts != 1 {
		t.Fatal("capacity release did not resume pending stage", j)
	}
}
