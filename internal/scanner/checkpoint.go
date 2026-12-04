package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"easm/internal/core"
)

// Version the adapter contract as well as snapshot policy and target parameters.
// Reuse is restricted to one scan by the database key, never a daily-scan cache.
func (x *execution) taskKey(kind string, parts ...string) string {
	version := "probe-contract-v1"
	if kind == "web" {
		version = "probe-contract-v3-bare-host-both-schemes"
	}
	return core.Hash(core.JSON([]any{version, kind, x.j.Policy, parts}))
}

func (x *execution) task(ctx context.Context, kind, key string, run func(context.Context, *execution) error) error {
	if x.s.Store == nil || x.j.ID == 0 {
		return run(ctx, x)
	}
	started := time.Now()
	for {
		t, e := x.s.Store.AcquireProbeTask(ctx, x.j, kind, key)
		if e != nil {
			return e
		}
		if t.State == "busy" {
			timer := time.NewTimer(100 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
			continue
		}
		x.metric("probe_task_wait_seconds", time.Since(started).Seconds())
		if t.State != "claimed" {
			x.metric("probe_tasks_reused", 1)
			if e = x.mergeCheckpoint(t.Result, true); e != nil {
				return e
			}
			if t.State == "failed" {
				return fmt.Errorf("probe task %d: %s", t.ID, t.Error)
			}
			return nil
		}
		work := &execution{s: x.s, j: x.j, r: &Runner{Dir: x.r.Dir, Prefix: fmt.Sprintf("task-%s-%d-", key, t.Token)}, result: core.Result{Meta: map[string]any{}}, completed: x.completed, inputSnapshot: x.inputSnapshot, webHost: x.webHost}
		err := run(ctx, work)
		err = errors.Join(err, work.r.Save())
		work.result.Meta["raw_path"] = work.r.Dir
		work.result.Meta["commands"] = work.r.Logs
		// Persist completed/partial evidence even if the command context timed out;
		// the supervising lease and task token still fence every commit.
		finish, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		e = x.s.Store.FinishProbeTask(finish, x.j, t, work.result, err)
		cancel()
		x.metric("probe_tasks_executed", 1)
		mergeErr := x.mergeCheckpoint(work.result, false)
		return errors.Join(err, e, mergeErr)
	}
}

func (x *execution) metric(key string, value float64) {
	if x.result.Meta == nil {
		x.result.Meta = map[string]any{}
	}
	old, _ := x.result.Meta[key].(float64)
	x.result.Meta[key] = old + value
}

func (x *execution) mergeCheckpoint(r core.Result, cached bool) error {
	x.result.Records = append(x.result.Records, r.Records...)
	x.result.Edges = append(x.result.Edges, r.Edges...)
	x.result.Completed = append(x.result.Completed, r.Completed...)
	var logs []CommandLog
	if e := json.Unmarshal(core.JSON(r.Meta["commands"]), &logs); e != nil {
		return e
	}
	for _, log := range logs {
		if cached {
			log.Cached = true
			log.Duration = 0
			origin, _ := r.Meta["raw_path"].(string)
			for _, name := range []*string{&log.Stdout, &log.Stderr} {
				if *name == "" {
					continue
				}
				if filepath.Base(*name) != *name {
					return fmt.Errorf("invalid checkpoint artifact")
				}
				if origin == x.r.Dir {
					continue
				}
				if e := copyArtifact(filepath.Join(origin, *name), filepath.Join(x.r.Dir, *name)); e != nil {
					if os.IsNotExist(e) {
						*name = ""
						log.Error = "checkpoint artifact expired"
						continue
					}
					return e
				}
			}
		}
		x.r.Logs = append(x.r.Logs, log)
	}
	return nil
}

func copyArtifact(from, to string) error {
	src, e := os.Open(from)
	if e != nil {
		return e
	}
	defer src.Close()
	dst, e := os.OpenFile(to, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	_, e = io.Copy(dst, src)
	return errors.Join(e, dst.Close())
}
