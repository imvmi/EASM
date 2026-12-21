package worker

import (
	"context"
	"testing"
	"time"

	"easm/internal/core"
	"easm/internal/scanner"
	"easm/internal/testutil"
)

func TestReadyStagesDrainWithoutPerJobPollingDelay(t *testing.T) {
	s := testutil.DB(t)
	pid, _ := testutil.Project(t, s)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	scan, e := s.StartScan(ctx, pid, "test")
	if e != nil {
		t.Fatal(e)
	}
	// Empty feedback is real scanner work but requires no external binaries.
	if _, e = testutil.Exec(ctx, s, "UPDATE jobs SET status='succeeded',finished_at=unixepoch()*1000000 WHERE scan_id=$1 AND position<7", scan); e != nil {
		t.Fatal(e)
	}
	w := Worker{Store: s, Scanner: &scanner.Scanner{Store: s, DataDir: t.TempDir()}, Concurrency: 1}
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx) }()
	defer func() {
		cancel()
		if e := <-done; e != nil {
			t.Error(e)
		}
	}()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			t.Fatal("ready feedback stages did not drain within five seconds")
		case <-tick.C:
			var completed int
			if e = s.ReadRow(ctx, "SELECT count(*) FROM jobs WHERE scan_id=$1 AND status='succeeded'", scan).Scan(&completed); e != nil {
				t.Fatal(e)
			}
			if completed == len(core.Stages) {
				return
			}
		}
	}
}

func TestWorkerSkipsSaturatedToolAndResumesAfterRelease(t *testing.T) {
	for _, kind := range []string{"services", "web"} {
		t.Run(kind, func(t *testing.T) { testWorkerSkipsSaturatedStage(t, kind) })
	}
}

func testWorkerSkipsSaturatedStage(t *testing.T, kind string) {
	s := testutil.DB(t)
	pid, _ := testutil.Project(t, s)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	scan, e := s.StartScan(ctx, pid, "test")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = testutil.Exec(ctx, s, "UPDATE jobs SET status='succeeded',finished_at=unixepoch()*1000000 WHERE scan_id=$1 AND position<7", scan); e != nil {
		t.Fatal(e)
	}
	engine := &scanner.Scanner{Store: s, DataDir: t.TempDir(), ServiceProcesses: 1, TLSProcesses: 1}
	engine.StageConcurrency = core.DefaultStageConcurrency(2)
	engine.StageConcurrency.Web = 1
	held := engine.ReserveAdmission()
	defer held.Release()
	if e = held.Select(kind); e != nil {
		t.Fatal(e)
	}
	w := Worker{Store: s, Scanner: engine, Concurrency: 2}
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx) }()
	defer func() {
		cancel()
		if e := <-done; e != nil {
			t.Error(e)
		}
	}()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	released := false
	for {
		select {
		case <-ctx.Done():
			t.Fatal("capacity-aware Worker did not finish")
		case <-tick.C:
			var completed int
			if e = s.ReadRow(ctx, "SELECT count(*) FROM jobs WHERE scan_id=$1 AND status='succeeded'", scan).Scan(&completed); e != nil {
				t.Fatal(e)
			}
			if !released && completed == len(core.Stages)-1 {
				if n := testutil.Count(t, s, "SELECT count(*) FROM jobs WHERE scan_id=$1 AND stage=$2 AND status='pending' AND attempts=0", scan, kind+"-feedback"); n != 1 {
					t.Fatal("saturated job claimed")
				}
				held.Release()
				released = true
			}
			if completed == len(core.Stages) {
				if !released {
					t.Fatal("ignored reservation")
				}
				return
			}
		}
	}
}
