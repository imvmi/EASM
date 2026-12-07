package store_test

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"easm/internal/core"
	"easm/internal/testutil"
)

func TestRootFirstDispatchKeepsProjectFairness(t *testing.T) {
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
	roots := map[int64]int64{}
	order := []string{"passive", "bruteforce", "dns", "ports", "risk", "services", "web", "tls", "dns-feedback", "ports-feedback", "risk-feedback", "services-feedback", "web-feedback", "tls-feedback"}
	for i := 0; i < 2*3*len(core.Stages); i++ {
		j := mustClaim(t, s)
		stageIndex := (i / 2) % len(core.Stages)
		if j.ProjectID != projects[i%2] || j.Stage != order[stageIndex] {
			t.Fatalf("root progression or project fairness lost at %d: %+v", i, j)
		}
		if stageIndex == 0 {
			if roots[j.ProjectID] == j.RootID {
				t.Fatal("finished root was selected again")
			}
			roots[j.ProjectID] = j.RootID
		} else if roots[j.ProjectID] != j.RootID {
			t.Fatal("root pipeline interrupted", j)
		}
		if e := s.Finish(ctx, *j, core.Result{}, nil); e != nil {
			t.Fatal(e)
		}
		if i == 8 {
			if e := s.Migrate(ctx); e != nil {
				t.Fatal(e)
			}
		}
	}
}

func TestConcurrentRootFirstDispatchFillsSlotsWithoutDuplicateClaims(t *testing.T) {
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
	roots := map[int64]int{}
	for c := range claims {
		if c.e != nil || c.j == nil {
			t.Fatalf("claim: %v %+v", c.e, c.j)
		}
		if seen[c.j.ID] {
			t.Fatal("concurrent dispatch claimed a stage twice")
		}
		seen[c.j.ID] = true
		roots[c.j.RootID]++
	}
	if len(roots) != 2 {
		t.Fatal("expected discovery siblings on two roots", roots)
	}
	for _, n := range roots {
		if n != 2 {
			t.Fatal("did not fill independent discovery stages", roots)
		}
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
	j, e := s.ClaimAvailable(ctx, "capacity", []string{"services", "tls", "risk"})
	if e != nil || j == nil || j.Stage != "web" {
		t.Fatalf("ready Web starved by blocked tools: %+v %v", j, e)
	}
	if e = s.Finish(ctx, *j, core.Result{}, nil); e != nil {
		t.Fatal(e)
	}
	if j, e = s.ClaimAvailable(ctx, "capacity", []string{"services", "tls", "risk"}); e != nil || j != nil {
		t.Fatal("blocked tool claimed", j, e)
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM jobs WHERE scan_id=$1 AND stage IN ('services','tls') AND status='pending' AND attempts=0 AND generation=0", scan); n != 2 {
		t.Fatal("capacity wait consumed attempts")
	}
	// Feedback uses the same tool filter.
	if _, e = s.DB.Exec(ctx, "UPDATE jobs SET status='succeeded',finished_at=now() WHERE scan_id=$1 AND position<9", scan); e != nil {
		t.Fatal(e)
	}
	j, e = s.ClaimAvailable(ctx, "capacity", []string{"services", "tls", "risk"})
	if e != nil || j == nil || j.Stage != "web-feedback" {
		t.Fatalf("feedback filter: %+v %v", j, e)
	}
	if e = s.Finish(ctx, *j, core.Result{}, nil); e != nil {
		t.Fatal(e)
	}
	j, e = s.ClaimAvailable(ctx, "capacity", []string{"risk"})
	if e != nil || j == nil || j.Stage != "services-feedback" || j.Attempts != 1 {
		t.Fatal("capacity release did not resume pending stage", j)
	}
}

func TestRootFirstDispatchSkipsBlockedRootAndResumesItsPipeline(t *testing.T) {
	s := testutil.DB(t)
	ctx := context.Background()
	pid, _ := testutil.Project(t, s)
	if _, err := s.DB.Exec(ctx, "INSERT INTO roots(project_id,name) VALUES($1,'other.example.net')", pid); err != nil {
		t.Fatal(err)
	}
	if _, err := s.StartScan(ctx, pid, "test"); err != nil {
		t.Fatal(err)
	}
	a, b := mustClaim(t, s), mustClaim(t, s)
	if a.RootID != b.RootID {
		t.Fatal("discovery siblings split across roots")
	}
	for _, j := range []*core.Job{a, b} {
		if err := s.Finish(ctx, *j, core.Result{}, nil); err != nil {
			t.Fatal(err)
		}
	}
	other, err := s.ClaimAvailable(ctx, "capacity", []string{"dns"})
	if err != nil || other == nil || other.RootID == a.RootID || other.Stage != "passive" {
		t.Fatal("blocked root idled a free lane", other, err)
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM jobs WHERE root_id=$1 AND stage='dns' AND attempts=0 AND status='pending'", a.RootID); n != 1 {
		t.Fatal("blocked DNS consumed attempt", n)
	}
	dns := mustClaim(t, s)
	if dns.RootID != a.RootID || dns.Stage != "dns" {
		t.Fatal("ready DNS waited for another root's discovery", dns)
	}
}
