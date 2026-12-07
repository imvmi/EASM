package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"easm/internal/core"
)

func probeKey(parts ...string) string { b, _ := json.Marshal(parts); return string(b) }
func (x *execution) complete(key string) {
	x.result.Completed = append(x.result.Completed, core.Probe{Kind: core.BaseStage(x.j.Stage), Key: key})
}

func (s *Scanner) slots(kind string) chan struct{} {
	s.once.Do(func() {
		s.serviceSlots = make(chan struct{}, positive(s.ServiceProcesses, 4))
		s.tlsSlots = make(chan struct{}, positive(s.TLSProcesses, 8))
		s.screenshotSlots = make(chan struct{}, positive(s.ScreenshotProcesses, 1))
	})
	if kind == "services" {
		return s.serviceSlots
	}
	if kind == "screenshots" {
		return s.screenshotSlots
	}
	return s.tlsSlots
}
func positive(value, fallback int) int {
	if value < 1 {
		return fallback
	}
	return value
}

// Each child owns its runner, filename prefix and result; only the collector
// mutates the parent. Tool limits are shared across all jobs in this Worker.
// Individual failures don't discard successful siblings or prevent other targets.
func (x *execution) parallel(ctx context.Context, count, limit int, kind string, run func(context.Context, *execution, int) error) error {
	if count == 0 {
		return nil
	}
	slots := x.s.slots(kind)
	admission := x.s.admission(ctx, kind)
	n := min(count, positive(limit, 1), cap(slots), positive(x.j.Policy.Rate, 1), positive(x.j.Policy.Concurrency, 1))
	x.result.Meta["parallelism"] = n
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type item struct {
		child *execution
		err   error
	}
	results := make(chan item, n)
	var next atomic.Int64
	var waitNanos atomic.Int64
	var started atomic.Int64
	defer func() {
		x.result.Timings.SlotWaitSeconds += time.Duration(waitNanos.Load()).Seconds()
		x.result.Meta["subtasks_total"] = count
		x.result.Meta["subtasks_started"] = started.Load()
	}()
	var wg sync.WaitGroup
	for worker := 0; worker < n; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			// One execution unit uses the slot reserved before claiming the job.
			reserved := admission != nil && worker == 0
			if reserved {
				// Return this lane before waiting for siblings: other admitted
				// jobs may hold every remaining slot while their children wait.
				defer admission.ReleaseTools()
			}
			for {
				if ctx.Err() != nil {
					return
				}
				index := int(next.Add(1) - 1)
				if index >= count {
					return
				}
				if !reserved {
					waitStart := time.Now()
					select {
					case slots <- struct{}{}:
					case <-ctx.Done():
						waitNanos.Add(time.Since(waitStart).Nanoseconds())
						return
					}
					waitNanos.Add(time.Since(waitStart).Nanoseconds())
				}
				if ctx.Err() != nil {
					if !reserved {
						<-slots
					}
					return
				}
				started.Add(1)
				child := &execution{s: x.s, j: x.j, r: &Runner{Dir: x.r.Dir, Prefix: fmt.Sprintf("part-%06d-", index)}, result: core.Result{Meta: map[string]any{}}}
				child.j.Policy.Rate = max(1, x.j.Policy.Rate/n)
				child.j.Policy.Concurrency = max(1, x.j.Policy.Concurrency/n)
				err := run(ctx, child, index)
				if !reserved {
					<-slots
				}
				results <- item{child, err}
			}
		}(worker)
	}
	go func() { wg.Wait(); close(results) }()
	var errs []error
	overflow := false
	for item := range results {
		child := item.child
		for _, key := range []string{"probe_tasks_executed", "probe_tasks_reused", "probe_task_wait_seconds"} {
			if v, ok := child.result.Meta[key].(float64); ok {
				x.metric(key, v)
			}
		}
		x.r.Logs = append(x.r.Logs, child.r.Logs...)
		if item.err != nil {
			errs = append(errs, item.err)
		}
		if len(x.result.Records)+len(child.result.Records) > x.j.Policy.MaxCandidates {
			if !overflow {
				errs = append(errs, fmt.Errorf("parallel result limit exceeded (%d)", x.j.Policy.MaxCandidates))
				overflow = true
				cancel()
			}
			continue
		}
		x.result.Records = append(x.result.Records, child.result.Records...)
		x.result.Edges = append(x.result.Edges, child.result.Edges...)
		x.result.Completed = append(x.result.Completed, child.result.Completed...)
	}
	if ctx.Err() != nil {
		errs = append(errs, ctx.Err())
	}
	return errors.Join(errs...)
}
