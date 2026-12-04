package worker

import (
	"context"
	"testing"
	"time"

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
	if _, e = s.DB.Exec(ctx, "UPDATE jobs SET status='succeeded',finished_at=clock_timestamp() WHERE scan_id=$1 AND position<7", scan); e != nil {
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
			if e = s.DB.QueryRow(ctx, "SELECT count(*) FROM jobs WHERE scan_id=$1 AND status='succeeded'", scan).Scan(&completed); e != nil {
				t.Fatal(e)
			}
			if completed == 12 {
				return
			}
		}
	}
}

func TestWorkerSkipsSaturatedToolAndResumesAfterRelease(t *testing.T) {
	s := testutil.DB(t)
	pid, _ := testutil.Project(t, s)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	scan, e := s.StartScan(ctx, pid, "test")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.DB.Exec(ctx, "UPDATE jobs SET status='succeeded',finished_at=clock_timestamp() WHERE scan_id=$1 AND position<7", scan); e != nil {
		t.Fatal(e)
	}
	engine := &scanner.Scanner{Store: s, DataDir: t.TempDir(), ServiceProcesses: 1, TLSProcesses: 1}
	held := engine.ReserveAdmission()
	defer held.Release()
	if e = held.Select("services"); e != nil {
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
			if e = s.DB.QueryRow(ctx, "SELECT count(*) FROM jobs WHERE scan_id=$1 AND status='succeeded'", scan).Scan(&completed); e != nil {
				t.Fatal(e)
			}
			if !released && completed == 11 {
				if n := testutil.Count(t, s, "SELECT count(*) FROM jobs WHERE scan_id=$1 AND stage='services-feedback' AND status='pending' AND attempts=0", scan); n != 1 {
					t.Fatal("saturated job claimed")
				}
				held.Release()
				released = true
			}
			if completed == 12 {
				if !released {
					t.Fatal("ignored reservation")
				}
				return
			}
		}
	}
}
