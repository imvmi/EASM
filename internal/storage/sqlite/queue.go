package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"easm/internal/core"
)

var ErrLeaseLost = errors.New("job lease lost")

func (db *DB) Schedule(ctx context.Context) error {
	return db.Write(ctx, func(tx *sql.Tx) error {
		now := time.Now()
		rows, err := tx.QueryContext(ctx, "SELECT id,policy FROM projects WHERE next_run<=? ORDER BY id", Timestamp(now))
		if err != nil {
			return err
		}
		type dueProject struct {
			id     int64
			policy core.Policy
		}
		var due []dueProject
		for rows.Next() {
			var project dueProject
			var raw string
			if err = rows.Scan(&project.id, &raw); err == nil {
				err = json.Unmarshal([]byte(raw), &project.policy)
			}
			if err != nil {
				rows.Close()
				return err
			}
			due = append(due, project)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		for _, project := range due {
			var active bool
			var roots int
			if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM scans WHERE project_id=? AND status IN ('queued','running'))", project.id).Scan(&active); err != nil {
				return err
			}
			if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM roots WHERE project_id=? AND enabled=1", project.id).Scan(&roots); err != nil {
				return err
			}
			if active || roots == 0 {
				_, err = tx.ExecContext(ctx, "INSERT INTO system_events(project_id,message,created_at) VALUES(?,?,?)", project.id, "Scheduled trigger skipped: active scan or no enabled roots", Timestamp(now))
			} else {
				_, err = startScan(ctx, tx, project.id, "schedule", nil)
			}
			if err != nil {
				return err
			}
			var next any
			if scheduled := project.policy.Next(now); scheduled != nil {
				next = Timestamp(*scheduled)
			}
			if _, err = tx.ExecContext(ctx, "UPDATE projects SET next_run=? WHERE id=?", next, project.id); err != nil {
				return err
			}
		}
		return nil
	})
}

func (db *DB) StartScan(ctx context.Context, project int64, trigger string, seedIDs []int64) (id int64, err error) {
	err = db.Write(ctx, func(tx *sql.Tx) error { var e error; id, e = startScan(ctx, tx, project, trigger, seedIDs); return e })
	return
}

func startScan(ctx context.Context, tx *sql.Tx, project int64, trigger string, seedIDs []int64) (int64, error) {
	var policy string
	if err := tx.QueryRowContext(ctx, "SELECT policy FROM projects WHERE id=?", project).Scan(&policy); err != nil {
		return 0, err
	}
	var snapshot core.Policy
	if err := json.Unmarshal([]byte(policy), &snapshot); err != nil {
		return 0, err
	}
	var sources core.SourceConfig
	if len(snapshot.Resolvers) == 0 {
		var setting string
		err := tx.QueryRowContext(ctx, "SELECT value FROM settings WHERE key='sources'").Scan(&setting)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return 0, err
		}
		if err == nil {
			if err = json.Unmarshal([]byte(setting), &sources); err != nil {
				return 0, err
			}
		}
	}
	if err := snapshot.FreezeResolvers(sources); err != nil {
		return 0, err
	}
	policy = string(core.JSON(snapshot))
	var active bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM scans WHERE project_id=? AND status IN ('queued','running'))", project).Scan(&active); err != nil {
		return 0, err
	}
	if active {
		return 0, fmt.Errorf("project already has an active scan")
	}
	targeted := seedIDs != nil
	seeds := string(core.JSON(seedIDs))
	if targeted {
		var count int
		err := tx.QueryRowContext(ctx, `SELECT count(*) FROM known_domains k JOIN roots r ON r.id=k.root_id AND r.project_id=k.project_id
 WHERE k.project_id=? AND k.id IN (SELECT value FROM json_each(?)) AND k.enabled=1 AND r.enabled=1`, project, seeds).Scan(&count)
		if err != nil {
			return 0, err
		}
		if count == 0 || count != len(seedIDs) {
			return 0, fmt.Errorf("selected known domains must be enabled and belong to this project")
		}
	}
	rows, err := tx.QueryContext(ctx, `SELECT id FROM roots WHERE project_id=? AND enabled=1 AND
 (?=0 OR id IN (SELECT root_id FROM known_domains WHERE id IN (SELECT value FROM json_each(?)))) ORDER BY id`, project, targeted, seeds)
	if err != nil {
		return 0, err
	}
	var roots []int64
	for rows.Next() {
		var id int64
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		roots = append(roots, id)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return 0, err
	}
	if len(roots) == 0 {
		return 0, fmt.Errorf("project has no enabled root domains")
	}
	cloud := core.DefaultCloudConfig()
	var raw string
	err = tx.QueryRowContext(ctx, "SELECT value FROM settings WHERE key='cdn' ").Scan(&raw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	if err == nil {
		cloud = core.CDNConfig{}
		if err = json.Unmarshal([]byte(raw), &cloud); err != nil {
			return 0, err
		}
	}
	if err = cloud.Normalize(); err != nil {
		return 0, err
	}
	now := Timestamp(time.Now())
	var scan int64
	if err = tx.QueryRowContext(ctx, `INSERT INTO scans(project_id,policy,trigger,created_at,cdn_config,targeted) VALUES(?,?,?,?,?,?) RETURNING id`, project, policy, trigger, now, string(core.JSON(cloud)), targeted).Scan(&scan); err != nil {
		return 0, err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO scan_known_domains(scan_id,seed_id,root_id,name,note,created_by)
 SELECT ?,k.id,k.root_id,k.name,k.note,k.created_by FROM known_domains k JOIN roots r ON r.id=k.root_id AND r.project_id=k.project_id
 WHERE k.project_id=? AND k.enabled=1 AND r.enabled=1 AND (?=0 OR k.id IN (SELECT value FROM json_each(?)))`, scan, project, targeted, seeds); err != nil {
		return 0, err
	}
	for _, root := range roots {
		ids := map[string]int64{}
		for position, stage := range core.Stages {
			var job int64
			if err = tx.QueryRowContext(ctx, `INSERT INTO jobs(scan_id,root_id,stage,position,available_at) VALUES(?,?,?,?,?) RETURNING id`, scan, root, stage, position, now).Scan(&job); err != nil {
				return 0, err
			}
			ids[stage] = job
		}
		for _, stage := range core.Stages {
			for _, dependency := range core.Dependencies[stage] {
				if _, err = tx.ExecContext(ctx, "INSERT INTO job_dependencies VALUES(?,?)", ids[stage], ids[dependency]); err != nil {
					return 0, err
				}
			}
		}
	}
	return scan, nil
}

func (db *DB) ClaimAvailable(ctx context.Context, worker string, blocked []string) (job *core.Job, err error) {
	if blocked == nil {
		blocked = []string{}
	}
	err = db.Write(ctx, func(tx *sql.Tx) error {
		now := Timestamp(time.Now())
		if _, err := tx.ExecContext(ctx, `UPDATE jobs SET status='failed',error='worker lease expired; retry budget exhausted',finished_at=?
 WHERE status='running' AND lease_until<? AND attempts>(SELECT json_extract(policy,'$.retries') FROM scans WHERE id=jobs.scan_id)`, now, now); err != nil {
			return err
		}
		var j core.Job
		var policy, cloud string
		err := tx.QueryRowContext(ctx, `SELECT j.id,j.scan_id,j.root_id,r.project_id,r.name,j.stage,j.position,j.attempts,j.generation,s.policy,s.cdn_config,s.targeted
 FROM jobs j JOIN scans s ON s.id=j.scan_id JOIN roots r ON r.id=j.root_id JOIN projects p ON p.id=r.project_id
 WHERE s.status IN ('queued','running') AND ((j.status='pending' AND j.available_at<=?) OR (j.status='running' AND j.lease_until<?))
 AND replace(j.stage,'-feedback','') NOT IN (SELECT value FROM json_each(?))
 AND NOT EXISTS(SELECT 1 FROM job_dependencies d JOIN jobs prev ON prev.id=d.depends_on WHERE d.job_id=j.id AND prev.status IN ('pending','running','cancelled'))
 ORDER BY p.last_dispatched_at NULLS FIRST,j.scan_id,
 (SELECT min(progress.started_at) FROM jobs progress WHERE progress.scan_id=j.scan_id AND progress.root_id=j.root_id) NULLS LAST,
 j.root_id,CASE WHEN j.stage='risk' THEN 3 WHEN j.stage='risk-feedback' THEN 8 ELSE j.position END,j.id LIMIT 1`, now, now, string(core.JSON(blocked))).Scan(&j.ID, &j.ScanID, &j.RootID, &j.ProjectID, &j.Root, &j.Stage, &j.Position, &j.Attempts, &j.Generation, &policy, &cloud, &j.Targeted)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if err = json.Unmarshal([]byte(policy), &j.Policy); err != nil {
			return err
		}
		if err = json.Unmarshal([]byte(cloud), &j.CDNConfig); err != nil {
			return err
		}
		if err = j.CDNConfig.Normalize(); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, "SELECT seed_id,name,note,coalesce(created_by,0) FROM scan_known_domains WHERE scan_id=? AND root_id=? ORDER BY name", j.ScanID, j.RootID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var seed core.KnownDomain
			if err = rows.Scan(&seed.ID, &seed.Name, &seed.Note, &seed.CreatedBy); err != nil {
				rows.Close()
				return err
			}
			j.KnownDomains = append(j.KnownDomains, seed)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return err
		}
		var eligible, dependency int64
		if err = tx.QueryRowContext(ctx, `SELECT CASE WHEN status='running' THEN coalesce(lease_until,available_at) ELSE available_at END,
 coalesce((SELECT max(p.finished_at) FROM job_dependencies d JOIN jobs p ON p.id=d.depends_on WHERE d.job_id=j.id),available_at) FROM jobs j WHERE id=?`, j.ID).Scan(&eligible, &dependency); err != nil {
			return err
		}
		ready := max(eligible, dependency)
		j.Timings.DependencyWaitSeconds = float64(max(int64(0), ready-eligible)) / 1e6
		j.Timings.QueueWaitSeconds = float64(max(int64(0), now-ready)) / 1e6
		j.Attempts++
		j.Generation++
		if _, err = tx.ExecContext(ctx, `UPDATE jobs SET status='running',attempts=?,worker=?,generation=?,lease_until=?,started_at=coalesce(started_at,?),finished_at=NULL WHERE id=?`, j.Attempts, worker, j.Generation, now+int64(90*time.Second/time.Microsecond), now, j.ID); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, "UPDATE scans SET status='running' WHERE id=? AND status='queued'", j.ScanID); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, "UPDATE projects SET last_dispatched_at=? WHERE id=?", now, j.ProjectID); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, "UPDATE roots SET last_dispatched_at=? WHERE id=?", now, j.RootID); err != nil {
			return err
		}
		if err = RefreshCurrent(ctx, tx, j.RootID); err != nil {
			return err
		}
		job = &j
		return nil
	})
	return
}

func (db *DB) Heartbeat(ctx context.Context, j core.Job) (valid bool, err error) {
	err = db.Write(ctx, func(tx *sql.Tx) error {
		now := Timestamp(time.Now())
		result, err := tx.ExecContext(ctx, "UPDATE jobs SET lease_until=? WHERE id=? AND generation=? AND status='running' AND lease_until>?", now+int64(90*time.Second/time.Microsecond), j.ID, j.Generation, now)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		valid = count == 1
		return err
	})
	return
}

// RecoverInterrupted is called at startup after acquiring the exclusive data
// directory lock. Existing generations remain fenced until a new claim.
func (db *DB) RecoverInterrupted(ctx context.Context) error {
	return db.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "UPDATE jobs SET lease_until=? WHERE status='running'", Timestamp(time.Now())-1)
		return err
	})
}

// FinishJob commits the caller's prepared asset/evidence writes and the queue
// checkpoint atomically. The callback runs only after the lease is validated.
func (db *DB) FinishJob(ctx context.Context, j core.Job, result core.Result, runErr error, ingest func(*sql.Tx) error) error {
	waitStart := time.Now()
	return db.Write(ctx, func(tx *sql.Tx) error {
		result.Timings.IngestLockWaitSeconds = time.Since(waitStart).Seconds()
		now := Timestamp(time.Now())
		var valid bool
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM jobs WHERE id=? AND generation=? AND status='running' AND lease_until>?)", j.ID, j.Generation, now).Scan(&valid); err != nil {
			return err
		}
		if !valid {
			return ErrLeaseLost
		}
		ingestStart := time.Now()
		if ingest != nil {
			if err := ingest(tx); err != nil {
				return err
			}
		}
		for _, probe := range result.Completed {
			if _, err := tx.ExecContext(ctx, "INSERT INTO probe_completions VALUES(?,?,?,?) ON CONFLICT DO NOTHING", j.ID, j.Generation, probe.Kind, probe.Key); err != nil {
				return err
			}
		}
		status, message, delay := "succeeded", "", time.Duration(0)
		if runErr != nil {
			status, message = "failed", runErr.Error()
			if j.Attempts <= j.Policy.Retries {
				status = "pending"
				delay = time.Duration(10*j.Attempts*j.Attempts) * time.Second
			}
		} else if !j.Targeted {
			if _, err := tx.ExecContext(ctx, "INSERT INTO baselines(root_id,stage,scan_id,completed_at) VALUES(?,?,?,?) ON CONFLICT DO NOTHING", j.RootID, core.BaseStage(j.Stage), j.ScanID, now); err != nil {
				return err
			}
		}
		if result.Meta == nil {
			result.Meta = map[string]any{}
		}
		result.Timings.IngestSeconds = time.Since(ingestStart).Seconds()
		result.Timings.QueueWaitSeconds = j.Timings.QueueWaitSeconds
		result.Timings.DependencyWaitSeconds = j.Timings.DependencyWaitSeconds
		result.Meta["timings"], result.Meta["attempt"], result.Meta["generation"] = result.Timings, j.Attempts, j.Generation
		var finished any = now
		if status == "pending" {
			finished = nil
		}
		_, err := tx.ExecContext(ctx, "UPDATE jobs SET status=?,error=?,result=?,lease_until=NULL,available_at=?,finished_at=? WHERE id=?", status, message, string(core.JSON(result.Meta)), now+delay.Microseconds(), finished, j.ID)
		if err != nil {
			return err
		}
		return RefreshCurrent(ctx, tx, j.RootID)
	})
}

func (db *DB) Reconcile(ctx context.Context) error {
	return db.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `UPDATE scans SET status=CASE WHEN EXISTS(SELECT 1 FROM jobs WHERE scan_id=scans.id AND status='failed') THEN 'partial' ELSE 'succeeded' END,finished_at=?
 WHERE status IN ('queued','running') AND NOT EXISTS(SELECT 1 FROM jobs WHERE scan_id=scans.id AND status IN ('pending','running'))`, Timestamp(time.Now()))
		return err
	})
}

func (db *DB) Cancel(ctx context.Context, id int64) error {
	return db.Write(ctx, func(tx *sql.Tx) error {
		now := Timestamp(time.Now())
		result, err := tx.ExecContext(ctx, "UPDATE scans SET status='cancelled',finished_at=? WHERE id=? AND status IN ('queued','running')", now, id)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count != 1 {
			return fmt.Errorf("scan is not active")
		}
		_, err = tx.ExecContext(ctx, "UPDATE jobs SET status='cancelled',lease_until=NULL,finished_at=? WHERE scan_id=? AND status IN ('pending','running')", now, id)
		if err != nil {
			return err
		}
		return refreshScan(ctx, tx, id)
	})
}

func (db *DB) Retry(ctx context.Context, id int64) error {
	return db.Write(ctx, func(tx *sql.Tx) error {
		var status string
		if err := tx.QueryRowContext(ctx, "SELECT status FROM scans WHERE id=?", id).Scan(&status); err != nil {
			return err
		}
		if status != "partial" && status != "cancelled" {
			return fmt.Errorf("only partial or cancelled scans can be retried")
		}
		now := Timestamp(time.Now())
		if _, err := tx.ExecContext(ctx, `WITH RECURSIVE affected(id) AS (
 SELECT id FROM jobs WHERE scan_id=? AND status IN ('failed','cancelled')
 UNION SELECT d.job_id FROM job_dependencies d JOIN affected a ON a.id=d.depends_on)
 UPDATE jobs SET status='pending',attempts=0,error='',result='{}',available_at=?,lease_until=NULL,started_at=NULL,finished_at=NULL WHERE id IN (SELECT id FROM affected)`, id, now); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE probe_tasks SET status='pending',attempts=0,token=token+1,error='',updated_at=? WHERE scan_id=? AND status<>'succeeded'", now, id); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "UPDATE scans SET status='queued',finished_at=NULL WHERE id=?", id)
		if err != nil {
			return err
		}
		return refreshScan(ctx, tx, id)
	})
}
