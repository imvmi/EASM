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
	var wg sync.WaitGroup
	var dispatch sync.Mutex
	for i := 0; i < w.Concurrency; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			name := fmt.Sprintf("%s-%d-%d", hostname(), os.Getpid(), index)
			for ctx.Err() == nil {
				// Reservation and claim form one local admission decision. Slots
				// are actual scanner permits, not a racy occupancy snapshot.
				dispatch.Lock()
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
				case <-ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
			}
		}(i)
	}
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	lastCleanup := time.Time{}
	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			return nil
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
	rows, e := w.Store.Query(ctx, `SELECT id FROM scans WHERE finished_at IS NOT NULL AND finished_at < now()-((policy->>'retention_days')::int*interval '1 day') AND status NOT IN ('queued','running')`)
	if e != nil {
		return e
	}
	for _, r := range rows {
		if e = os.RemoveAll(filepath.Join(w.Scanner.DataDir, "runs", fmt.Sprint(r["id"]))); e != nil {
			return e
		}
	}
	_, e = w.Store.DB.Exec(ctx, "DELETE FROM sessions WHERE expires_at<now()")
	return e
}
