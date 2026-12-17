package scanner

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"easm/internal/core"
	"easm/internal/testutil"
)

func parallelExecution(t *testing.T, s *Scanner) *execution {
	t.Helper()
	return &execution{s: s, j: core.Job{Stage: "services", Policy: core.DefaultPolicy()}, r: &Runner{Dir: t.TempDir()}, result: core.Result{Meta: map[string]any{}}}
}

func TestParallelBoundAcrossJobsAndPartialResults(t *testing.T) {
	s := &Scanner{ServiceProcesses: 2}
	a, b := parallelExecution(t, s), parallelExecution(t, s)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	entered := make(chan struct{}, 8)
	release := make(chan struct{})
	var active, peak atomic.Int32
	run := func(ctx context.Context, x *execution, index int) error {
		n := active.Add(1)
		defer active.Add(-1)
		for old := peak.Load(); n > old; old = peak.Load() {
			if peak.CompareAndSwap(old, n) {
				break
			}
		}
		entered <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
			return ctx.Err()
		}
		if x.j.Policy.Rate != 50 || x.j.Policy.Concurrency != 10 {
			return errors.New("budget not divided")
		}
		_, err := x.r.Run(ctx, "sh", "-c", "echo isolated-output")
		if err != nil {
			return err
		}
		if index == 1 {
			return errors.New("one target failed")
		}
		x.add("service", x.r.Prefix, "fixture", nil)
		x.complete(x.r.Prefix)
		return nil
	}
	done := make(chan error, 2)
	for _, x := range []*execution{a, b} {
		go func(x *execution) { done <- x.parallel(ctx, 4, 2, "services", run) }(x)
	}
	for i := 0; i < 2; i++ {
		select {
		case <-entered:
		case <-ctx.Done():
			t.Fatal("tasks did not run concurrently")
		}
	}
	close(release)
	for i := 0; i < 2; i++ {
		if e := <-done; e == nil {
			t.Fatal("partial failure hidden")
		}
	}
	if peak.Load() != 2 {
		t.Fatalf("process cap: %d", peak.Load())
	}
	for _, x := range []*execution{a, b} {
		if len(x.result.Records) != 3 || len(x.result.Completed) != 3 || len(x.r.Logs) != 4 {
			t.Fatalf("partial results lost: %+v logs=%d", x.result, len(x.r.Logs))
		}
		files := map[string]bool{}
		for _, log := range x.r.Logs {
			if files[log.Stdout] {
				t.Fatal("overlapping output filenames")
			}
			files[log.Stdout] = true
			data, e := os.ReadFile(filepath.Join(x.r.Dir, log.Stdout))
			if e != nil || string(data) != "isolated-output\n" {
				t.Fatal("raw output lost", e, string(data))
			}
		}
	}
}

func TestParallelCancellationDrainsProcesses(t *testing.T) {
	s := &Scanner{ServiceProcesses: 2}
	x := parallelExecution(t, s)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	entered := make(chan struct{}, 2)
	done := make(chan error, 1)
	go func() {
		done <- x.parallel(ctx, 20, 2, "services", func(ctx context.Context, x *execution, index int) error {
			entered <- struct{}{}
			_, e := x.r.Run(ctx, "sh", "-c", "sleep 60 & wait")
			return e
		})
	}()
	for i := 0; i < 2; i++ {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("children did not start")
		}
	}
	cancel()
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("cancelled job succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("children survived cancellation")
	}
	if len(s.serviceSlots) != 0 || len(x.r.Logs) != 2 {
		t.Fatalf("process slots/logs not drained: %d/%d", len(s.serviceSlots), len(x.r.Logs))
	}
}

func TestServicesTimeoutDoesNotCompleteProbe(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	pid, _ := testutil.Project(t, db)
	if _, e := db.StartScan(ctx, pid, "test"); e != nil {
		t.Fatal(e)
	}
	// Prepare two discovered endpoints. One later closes; the other times out.
	for i := 0; i < 4; i++ {
		j, e := db.Claim(ctx, "test")
		if e != nil || j == nil {
			t.Fatal(j, e)
		}
		r := core.Result{}
		if j.Stage == "ports" {
			r.Records = []core.Record{{Kind: "endpoint", Key: "8.8.8.8:443", Source: "fixture"}, {Kind: "endpoint", Key: "1.1.1.1:443", Source: "fixture"}}
		}
		if e = db.Finish(ctx, *j, r, nil); e != nil {
			t.Fatal(e)
		}
	}
	bin := t.TempDir()
	script := `#!/bin/sh
case "$1" in --version) echo fixture; exit 0;; esac
for arg; do ip="$arg"; done
if [ "$ip" = 1.1.1.1 ]; then echo '<nmaprun/>'; else
printf '<nmaprun><host><address addr="%s"/><ports><extraports state="closed" count="1"/></ports></host></nmaprun>\n' "$ip"
fi
`
	if e := os.WriteFile(filepath.Join(bin, "nmap"), []byte(script), 0700); e != nil {
		t.Fatal(e)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	j, e := db.ClaimAvailable(ctx, "test", []string{"risk"})
	if e != nil || j == nil || j.Stage != "services" {
		t.Fatal(j, e)
	}
	s := &Scanner{ExternalTools: true, Store: db, DataDir: t.TempDir()}
	r, e := s.Execute(ctx, *j)
	if e == nil {
		t.Fatal("Nmap host timeout accepted as complete")
	}
	if len(r.Completed) != 1 || r.Completed[0].Key != "8.8.8.8:443" {
		t.Fatalf("closed port or timed-out probe mishandled: %+v", r.Completed)
	}
	if len(r.Meta["commands"].([]CommandLog)) != 2 {
		t.Fatal("a failed IP prevented sibling execution")
	}
}

func TestDynamicQueueDoesNotStrandWorkBehindSlowTarget(t *testing.T) {
	x := parallelExecution(t, &Scanner{ServiceProcesses: 2})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	started := make(chan int, 4)
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- x.parallel(ctx, 4, 2, "services", func(ctx context.Context, x *execution, index int) error {
			started <- index
			if index == 0 {
				select {
				case <-release:
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			x.complete(x.r.Prefix)
			return nil
		})
	}()
	seen := map[int]bool{}
	for len(seen) < 4 {
		select {
		case index := <-started:
			if seen[index] {
				t.Fatal("target executed twice", index)
			}
			seen[index] = true
		case <-ctx.Done():
			t.Fatal("idle worker could not take targets behind slow target")
		}
	}
	close(release)
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	if len(x.result.Completed) != 4 {
		t.Fatal("completion lost")
	}
}

func TestCancelledQuotaWaitIsMeasured(t *testing.T) {
	s := &Scanner{ServiceProcesses: 1}
	slots := s.slots("services")
	slots <- struct{}{}
	defer func() { <-slots }()
	x := parallelExecution(t, s)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	e := x.parallel(ctx, 3, 2, "services", func(context.Context, *execution, int) error { t.Error("started without quota"); return nil })
	if !errors.Is(e, context.DeadlineExceeded) {
		t.Fatal(e)
	}
	if x.result.Timings.SlotWaitSeconds <= 0 || x.result.Meta["subtasks_started"] != int64(0) {
		t.Fatalf("missing wait/cancellation metrics: %+v %+v", x.result.Timings, x.result.Meta)
	}
}
