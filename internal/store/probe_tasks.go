package store

import (
	"context"
	"encoding/json"
	"fmt"

	"easm/internal/core"
	"github.com/jackc/pgx/v5"
)

type ProbeTask struct {
	ID, Token int64
	State     string
	Result    core.Result
	Error     string
}

// A task lease is fenced by both its monotonically increasing token and the
// supervising job lease. No successful checkpoint is tied to a later retry's
// generation: the immutable input/policy key determines whether it is reusable.
func probeOwner(ctx context.Context, tx pgx.Tx, j core.Job) error {
	var valid bool
	if e := tx.QueryRow(ctx, `SELECT status='running' AND generation=$2 AND lease_until>clock_timestamp()
 FROM jobs WHERE id=$1 AND scan_id=$3 AND root_id=$4 FOR SHARE`, j.ID, j.Generation, j.ScanID, j.RootID).Scan(&valid); e != nil {
		return e
	}
	if !valid {
		return fmt.Errorf("probe supervisor lease lost")
	}
	return nil
}

func (s *Store) AcquireProbeTask(ctx context.Context, j core.Job, kind, key string) (ProbeTask, error) {
	if s.Local != nil {
		return s.localAcquireProbe(ctx, j, kind, key)
	}
	t := ProbeTask{}
	tx, e := s.DB.Begin(ctx)
	if e != nil {
		return t, e
	}
	defer tx.Rollback(ctx)
	if e = probeOwner(ctx, tx, j); e != nil {
		return t, e
	}
	scope := j.RootID
	if kind == "ports" || kind == "services" {
		scope = 0
	}
	if _, e = tx.Exec(ctx, `INSERT INTO probe_tasks(scan_id,scope_root,kind,task_key) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING`, j.ScanID, scope, kind, key); e != nil {
		return t, e
	}
	var raw []byte
	var attempts int
	var owner *int64
	var generation *int64
	if e = tx.QueryRow(ctx, `SELECT id,token,status,result,error,attempts,owner_job,owner_generation FROM probe_tasks
 WHERE scan_id=$1 AND scope_root=$2 AND kind=$3 AND task_key=$4 FOR UPDATE`, j.ScanID, scope, kind, key).Scan(&t.ID, &t.Token, &t.State, &raw, &t.Error, &attempts, &owner, &generation); e != nil {
		return t, e
	}
	if _, e = tx.Exec(ctx, "INSERT INTO probe_task_consumers(task_id,job_id) VALUES($1,$2) ON CONFLICT DO NOTHING", t.ID, j.ID); e != nil {
		return t, e
	}
	if t.State == "succeeded" || (t.State == "failed" && attempts > j.Policy.Retries) {
		if e = json.Unmarshal(raw, &t.Result); e != nil {
			return t, e
		}
		return t, tx.Commit(ctx)
	}
	if t.State == "running" {
		var alive bool
		if e = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM jobs WHERE id=$1 AND generation=$2 AND status='running' AND lease_until>clock_timestamp())`, owner, generation).Scan(&alive); e != nil {
			return t, e
		}
		if alive {
			t.State = "busy"
			return t, tx.Commit(ctx)
		}
		// A crashed attempt also consumes retry budget.
		if attempts > j.Policy.Retries {
			t.State = "failed"
			t.Error = "probe supervisor lease expired; retry budget exhausted"
			if _, e = tx.Exec(ctx, "UPDATE probe_tasks SET status='failed',error=$2,updated_at=clock_timestamp() WHERE id=$1", t.ID, t.Error); e != nil {
				return t, e
			}
			return t, tx.Commit(ctx)
		}
	}
	t.Token++
	t.State = "claimed"
	_, e = tx.Exec(ctx, `UPDATE probe_tasks SET status='running',owner_job=$2,owner_generation=$3,token=$4,attempts=attempts+1,error='',updated_at=clock_timestamp() WHERE id=$1`, t.ID, j.ID, j.Generation, t.Token)
	if e != nil {
		return t, e
	}
	return t, tx.Commit(ctx)
}

func (s *Store) FinishProbeTask(ctx context.Context, j core.Job, t ProbeTask, r core.Result, runErr error) error {
	if s.Local != nil {
		return s.localFinishProbe(ctx, j, t, r, runErr)
	}
	raw, e := json.Marshal(r)
	if e != nil {
		return e
	}
	tx, e := s.DB.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	if e = probeOwner(ctx, tx, j); e != nil {
		return e
	}
	status, message := "succeeded", ""
	if runErr != nil {
		status, message = "failed", runErr.Error()
	}
	tag, e := tx.Exec(ctx, `UPDATE probe_tasks SET status=$5,result=$6,error=$7,updated_at=clock_timestamp()
 WHERE id=$1 AND token=$2 AND owner_job=$3 AND owner_generation=$4 AND status='running'`, t.ID, t.Token, j.ID, j.Generation, status, raw, message)
	if e != nil {
		return e
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("probe task lease lost")
	}
	if _, e = tx.Exec(ctx, `INSERT INTO probe_task_attempts(task_id,token,job_id,generation,status,result,error) VALUES($1,$2,$3,$4,$5,$6,$7)`, t.ID, t.Token, j.ID, j.Generation, status, raw, message); e != nil {
		return e
	}
	return tx.Commit(ctx)
}
