package store_test

import (
	"context"
	"encoding/json"
	"testing"

	"easm/internal/core"
	"easm/internal/testutil"
)

func TestQueueTimingsSeparateDependenciesAndReadyWait(t *testing.T) {
	s := testutil.DB(t)
	ctx := context.Background()
	pid, _ := testutil.Project(t, s)
	scan, e := s.StartScan(ctx, pid, "test")
	if e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 2; i++ {
		j := mustClaim(t, s)
		if e = s.Finish(ctx, *j, core.Result{}, nil); e != nil {
			t.Fatal(e)
		}
	}
	if _, e = testutil.Exec(ctx, s, `UPDATE jobs SET available_at=CAST((unixepoch('subsec')-20)*1000000 AS INTEGER),
 finished_at=CASE WHEN status='succeeded' THEN CAST((unixepoch('subsec')-5)*1000000 AS INTEGER) ELSE NULL END WHERE scan_id=$1`, scan); e != nil {
		t.Fatal(e)
	}
	j := mustClaim(t, s)
	if j.Stage != "dns" {
		t.Fatal(j)
	}
	if j.Timings.DependencyWaitSeconds < 14 || j.Timings.DependencyWaitSeconds > 16 || j.Timings.QueueWaitSeconds < 4 || j.Timings.QueueWaitSeconds > 7 {
		t.Fatalf("incorrect wait split: %+v", j.Timings)
	}
	r := core.Result{Timings: core.Timings{ScanSeconds: 3, ToolSeconds: 5, SlotWaitSeconds: 1}}
	if e = s.Finish(ctx, *j, r, nil); e != nil {
		t.Fatal(e)
	}
	var raw []byte
	if e = s.ReadRow(ctx, "SELECT result->'timings' FROM jobs WHERE id=$1", j.ID).Scan(&raw); e != nil {
		t.Fatal(e)
	}
	var got core.Timings
	if e = json.Unmarshal(raw, &got); e != nil {
		t.Fatal(e)
	}
	if got.ScanSeconds != 3 || got.ToolSeconds != 5 || got.SlotWaitSeconds != 1 || got.QueueWaitSeconds != j.Timings.QueueWaitSeconds || got.DependencyWaitSeconds != j.Timings.DependencyWaitSeconds || got.IngestPrepareSeconds <= 0 || got.IngestSeconds <= 0 || got.IngestLockWaitSeconds <= 0 {
		t.Fatalf("timings lost at finish: %+v", got)
	}
}

func TestRecoveredLeaseQueueWaitExcludesPreviousExecution(t *testing.T) {
	s := testutil.DB(t)
	ctx := context.Background()
	pid, _ := testutil.Project(t, s)
	if _, e := s.StartScan(ctx, pid, "test"); e != nil {
		t.Fatal(e)
	}
	j := mustClaim(t, s)
	if _, e := testutil.Exec(ctx, s, "UPDATE jobs SET available_at=CAST((unixepoch('subsec')-3600)*1000000 AS INTEGER),lease_until=CAST((unixepoch('subsec')-2)*1000000 AS INTEGER) WHERE id=$1", j.ID); e != nil {
		t.Fatal(e)
	}
	recovered := mustClaim(t, s)
	if recovered.ID != j.ID || recovered.Timings.DependencyWaitSeconds != 0 || recovered.Timings.QueueWaitSeconds < 1 || recovered.Timings.QueueWaitSeconds > 5 {
		t.Fatalf("old execution counted as queue wait: %+v", recovered)
	}
}
