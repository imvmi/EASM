package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"easm/internal/core"
	"easm/internal/storage/sqlite"
)

func localProbeOwner(ctx context.Context, tx *sql.Tx, j core.Job) error {
	var valid bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM jobs WHERE id=? AND scan_id=? AND root_id=? AND generation=? AND status='running' AND lease_until>?)`, j.ID, j.ScanID, j.RootID, j.Generation, sqlite.Timestamp(time.Now())).Scan(&valid)
	if err != nil {
		return err
	}
	if !valid {
		return fmt.Errorf("probe supervisor lease lost")
	}
	return nil
}

func (s *Store) localAcquireProbe(ctx context.Context, j core.Job, kind, key string) (task ProbeTask, err error) {
	err = s.Local.Write(ctx, func(tx *sql.Tx) error {
		if err := localProbeOwner(ctx, tx, j); err != nil {
			return err
		}
		scope := j.RootID
		if kind == "ports" || kind == "services" {
			scope = 0
		}
		now := sqlite.Timestamp(time.Now())
		if _, err := tx.ExecContext(ctx, `INSERT INTO probe_tasks(scan_id,scope_root,kind,task_key,created_at,updated_at) VALUES(?,?,?,?,?,?) ON CONFLICT DO NOTHING`, j.ScanID, scope, kind, key, now, now); err != nil {
			return err
		}
		var raw string
		var attempts int
		var owner, generation sql.NullInt64
		if err := tx.QueryRowContext(ctx, `SELECT id,token,status,result,error,attempts,owner_job,owner_generation FROM probe_tasks WHERE scan_id=? AND scope_root=? AND kind=? AND task_key=?`, j.ScanID, scope, kind, key).Scan(&task.ID, &task.Token, &task.State, &raw, &task.Error, &attempts, &owner, &generation); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO probe_task_consumers(task_id,job_id) VALUES(?,?) ON CONFLICT DO NOTHING", task.ID, j.ID); err != nil {
			return err
		}
		if task.State == "succeeded" || (task.State == "failed" && attempts > j.Policy.Retries) {
			return json.Unmarshal([]byte(raw), &task.Result)
		}
		if task.State == "running" {
			var alive bool
			if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM jobs WHERE id=? AND generation=? AND status='running' AND lease_until>?)", owner, generation, now).Scan(&alive); err != nil {
				return err
			}
			if alive {
				task.State = "busy"
				return nil
			}
			if attempts > j.Policy.Retries {
				task.State, task.Error = "failed", "probe supervisor lease expired; retry budget exhausted"
				_, err := tx.ExecContext(ctx, "UPDATE probe_tasks SET status='failed',error=?,updated_at=? WHERE id=?", task.Error, now, task.ID)
				return err
			}
		}
		task.Token++
		task.State = "claimed"
		_, err := tx.ExecContext(ctx, "UPDATE probe_tasks SET status='running',owner_job=?,owner_generation=?,token=?,attempts=attempts+1,error='',updated_at=? WHERE id=?", j.ID, j.Generation, task.Token, now, task.ID)
		return err
	})
	return
}

func (s *Store) localFinishProbe(ctx context.Context, j core.Job, task ProbeTask, result core.Result, runErr error) error {
	raw, err := json.Marshal(result)
	if err != nil {
		return err
	}
	return s.Local.Write(ctx, func(tx *sql.Tx) error {
		if err := localProbeOwner(ctx, tx, j); err != nil {
			return err
		}
		status, message := "succeeded", ""
		if runErr != nil {
			status, message = "failed", runErr.Error()
		}
		now := sqlite.Timestamp(time.Now())
		tag, err := tx.ExecContext(ctx, `UPDATE probe_tasks SET status=?,result=?,error=?,updated_at=? WHERE id=? AND token=? AND owner_job=? AND owner_generation=? AND status='running'`, status, string(raw), message, now, task.ID, task.Token, j.ID, j.Generation)
		if err != nil {
			return err
		}
		count, err := tag.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return fmt.Errorf("probe task lease lost")
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO probe_task_attempts(task_id,token,job_id,generation,status,result,error,finished_at) VALUES(?,?,?,?,?,?,?,?)`, task.ID, task.Token, j.ID, j.Generation, status, string(raw), message, now)
		return err
	})
}
