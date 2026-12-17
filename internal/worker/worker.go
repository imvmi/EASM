package worker

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"easm/internal/core"
	"easm/internal/scanner"
	"easm/internal/store"
)

type Worker struct {
	Store       *store.Store
	Scanner     *scanner.Scanner
	Concurrency int
}

func (w *Worker) Run(ctx context.Context) error {
	fallback := core.ExecutionResources{Workers: w.Concurrency, NmapProcesses: w.Scanner.ServiceProcesses, TLSProcesses: w.Scanner.TLSProcesses, ScreenshotProcesses: w.Scanner.ScreenshotProcesses}
	defaults := core.DefaultExecutionResources()
	if fallback.Workers == 0 {
		fallback.Workers = defaults.Workers
	}
	if fallback.NmapProcesses == 0 {
		fallback.NmapProcesses = defaults.NmapProcesses
	}
	if fallback.TLSProcesses == 0 {
		fallback.TLSProcesses = defaults.TLSProcesses
	}
	if fallback.ScreenshotProcesses == 0 {
		fallback.ScreenshotProcesses = defaults.ScreenshotProcesses
	}
	fallback.StageConcurrency = w.Scanner.StageConcurrency
	if fallback.StageConcurrency == (core.StageConcurrency{}) {
		fallback.StageConcurrency = core.DefaultStageConcurrency(fallback.Workers)
	}
	applied, err := w.Store.InitExecutionResources(ctx, fallback)
	if err != nil {
		return err
	}
	// Keep an existing scanner (and its admission reservations) when startup
	// settings match. A changed configuration gets new quotas only after drain.
	if applied != fallback {
		w.configure(applied)
	}
	w.Concurrency = applied.Workers
	w.Scanner.StageConcurrency = applied.StageConcurrency
	desired := applied
	id := fmt.Sprintf("%s-%d", hostname(), os.Getpid())
	state := "running"
	report := func() {
		c, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		if err := w.Store.ReportWorkerResources(c, id, applied, state); err != nil && ctx.Err() == nil {
			slog.Error("report worker resources", "error", err)
		}
	}
	defer func() {
		c, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		w.Store.ReportWorkerResources(c, id, applied, "stopped")
	}()
	stopClaims, done := w.startJobs(ctx)
	report()
	refresh := time.NewTicker(2 * time.Second)
	defer refresh.Stop()
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	lastCleanup := time.Time{}
	// Only select a completed generation while draining; otherwise a generation
	// is long-lived and is stopped by shutdown or a configuration change.
	var drained <-chan struct{}
	for {
		select {
		case <-ctx.Done():
			stopClaims()
			<-done
			return nil
		case <-refresh.C:
			c, cancel := context.WithTimeout(ctx, 3*time.Second)
			next, _, err := w.Store.ExecutionResources(c)
			cancel()
			if err != nil {
				slog.Error("read execution resources", "error", err)
			} else {
				desired = next
				if desired != applied && state == "running" {
					state = "draining"
					stopClaims()
					drained = done
					slog.Info("execution resources waiting for active stages", "desired", desired, "applied", applied)
				}
			}
			report()
		case <-drained:
			w.configure(desired)
			applied = desired
			state = "running"
			drained = nil
			stopClaims, done = w.startJobs(ctx)
			report()
			slog.Info("execution resources applied", "resources", applied)
		case <-tick.C:
			if e := w.Store.Schedule(ctx); e != nil {
				slog.Error("schedule", "error", e)
			}
			if e := w.Store.Reconcile(ctx); e != nil {
				slog.Error("reconcile", "error", e)
			}
			if time.Since(lastCleanup) > time.Hour {
				if e := w.cleanup(ctx); e != nil {
					slog.Error("cleanup", "error", e)
				}
				lastCleanup = time.Now()
			}
		}
	}
}

// Called only before dispatch starts or after every old job has finished. Never
// replace a channel while active children still hold or wait for its permits.
func (w *Worker) configure(c core.ExecutionResources) {
	w.Concurrency = c.Workers
	w.Scanner = &scanner.Scanner{Store: w.Scanner.Store, DataDir: w.Scanner.DataDir, Resources: w.Scanner.Resources, ExternalTools: w.Scanner.ExternalTools, TLSProbe: w.Scanner.TLSProbe, HTTPProbe: w.Scanner.HTTPProbe, PortProbe: w.Scanner.PortProbe, PassiveProbe: w.Scanner.PassiveProbe, ServiceProcesses: c.NmapProcesses, TLSProcesses: c.TLSProcesses, ScreenshotProcesses: c.ScreenshotProcesses, StageConcurrency: c.StageConcurrency}
}

func (w *Worker) startJobs(ctx context.Context) (context.CancelFunc, <-chan struct{}) {
	claimCtx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	var wg sync.WaitGroup
	var dispatch sync.Mutex
	for i := 0; i < w.Concurrency; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			name := fmt.Sprintf("%s-%d-%d", hostname(), os.Getpid(), index)
			for claimCtx.Err() == nil {
				// Reservation and claim form one local admission decision. Slots
				// are actual scanner permits, not a racy occupancy snapshot.
				dispatch.Lock()
				if claimCtx.Err() != nil {
					dispatch.Unlock()
					return
				}
				admission := w.Scanner.ReserveAdmission()
				j, e := w.Store.ClaimAvailable(ctx, name, admission.BlockedStages())
				if e == nil && j != nil {
					e = admission.Select(j.Stage)
				}
				if e != nil || j == nil {
					admission.Release()
				}
				dispatch.Unlock()
				if e == nil && j != nil {
					w.execute(ctx, *j, admission)
					continue
				}
				if e != nil {
					slog.Error("claim", "error", e)
				}
				// Only idle or failed claims back off. A completed job immediately
				// frees its slot for the next ready stage.
				timer := time.NewTimer(2 * time.Second)
				select {
				case <-claimCtx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
			}
		}(i)
	}
	go func() { wg.Wait(); close(done) }()
	return stop, done
}
func hostname() string { h, _ := os.Hostname(); return h }
func (w *Worker) execute(parent context.Context, j core.Job, admission *scanner.Admission) {
	ctx, cancel := context.WithTimeout(parent, time.Duration(j.Policy.TimeoutMinutes)*time.Minute)
	defer cancel()
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				return
			case <-t.C:
				ok, e := w.Store.Heartbeat(ctx, j)
				if e != nil || !ok {
					cancel()
					return
				}
			}
		}
	}()
	slog.Info("stage started", "job", j.ID, "stage", j.Stage, "root", j.Root, "attempt", j.Attempts)
	result, e := admission.Execute(ctx, j)
	close(done)
	wg.Wait()
	finishCtx, c := context.WithTimeout(context.Background(), 30*time.Second)
	defer c()
	finishStart := time.Now()
	if err := w.Store.Finish(finishCtx, j, result, e); err != nil {
		slog.Error("finish", "job", j.ID, "error", err, "finish_seconds", time.Since(finishStart).Seconds())
		return
	}
	slog.Info("stage completed", "job", j.ID, "records", len(result.Records), "error", e, "timings", result.Meta["timings"], "finish_seconds", time.Since(finishStart).Seconds())
}
func (w *Worker) cleanup(ctx context.Context) error {
	rows, e := w.Store.Query(ctx, w.Store.SQL(`SELECT id FROM scans WHERE finished_at IS NOT NULL AND finished_at < now()-((policy->>'retention_days')::int*interval '1 day') AND status NOT IN ('queued','running')`, `SELECT id FROM scans WHERE finished_at IS NOT NULL AND finished_at < CAST(unixepoch('subsec')*1000000 AS INTEGER)-json_extract(policy,'$.retention_days')*86400000000 AND status NOT IN ('queued','running')`))
	if e != nil {
		return e
	}
	for _, r := range rows {
		if e = os.RemoveAll(filepath.Join(w.Scanner.DataDir, "runs", fmt.Sprint(r["id"]))); e != nil {
			return e
		}
	}
	return w.Store.ExpireSessions(ctx)
}
