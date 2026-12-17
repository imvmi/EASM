package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"easm/internal/core"
	"easm/internal/storage/sqlite"
)

func (s *Store) localReportWorker(ctx context.Context, id string, c core.ExecutionResources, state string) error {
	return s.Local.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO worker_resources(worker_id,resources,state,last_seen) VALUES(?,?,?,?)
 ON CONFLICT(worker_id) DO UPDATE SET resources=excluded.resources,state=excluded.state,last_seen=excluded.last_seen`, id, string(core.JSON(c)), state, sqlite.Timestamp(time.Now()))
		return err
	})
}

func (s *Store) localFinish(ctx context.Context, j core.Job, result core.Result, runErr error) error {
	start := time.Now()
	result = core.FilterWebProtocolMismatches(result)
	records, err := prepareRecords(ctx, result.Records)
	if err != nil {
		return err
	}
	result.Timings.IngestPrepareSeconds = time.Since(start).Seconds()
	return s.Local.FinishJob(ctx, j, result, runErr, func(tx *sql.Tx) error {
		var baseline bool
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM baselines WHERE root_id=? AND stage=? AND scan_id<>?)", j.RootID, core.BaseStage(j.Stage), j.ScanID).Scan(&baseline); err != nil {
			return err
		}
		now := sqlite.Timestamp(time.Now())
		for _, record := range records {
			if err := ctx.Err(); err != nil {
				return err
			}
			var asset int64
			var previous, fingerprint string
			var inactive bool
			err := tx.QueryRowContext(ctx, "SELECT id,data,fingerprint,inactive FROM assets WHERE project_id=? AND kind=? AND key=?", j.ProjectID, record.Kind, record.Key).Scan(&asset, &previous, &fingerprint, &inactive)
			present := err == nil
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			category := ""
			switch {
			case !present:
				category = "initial"
				if baseline {
					category = "new"
					if record.Kind == "certificate" {
						category = "changed"
					}
				}
			case inactive:
				category = "reappeared"
			case fingerprint != record.Fingerprint && record.Kind != "domain" && record.Kind != "ip" && record.Kind != "candidate":
				category = "changed"
			}
			if err = tx.QueryRowContext(ctx, `INSERT INTO assets(project_id,kind,key,data,fingerprint,first_seen,last_seen) VALUES(?,?,?,?,?,?,?)
 ON CONFLICT(project_id,kind,key) DO UPDATE SET data=excluded.data,fingerprint=excluded.fingerprint,last_seen=excluded.last_seen,inactive=0 RETURNING id`, j.ProjectID, record.Kind, record.Key, string(record.Data), record.Fingerprint, now, now).Scan(&asset); err != nil {
				return err
			}
			if _, err = tx.ExecContext(ctx, `INSERT INTO observations(asset_id,job_id,root_id,source,data,generation,observed_at) VALUES(?,?,?,?,?,?,?)
 ON CONFLICT(asset_id,job_id,source) DO UPDATE SET data=excluded.data,generation=excluded.generation,observed_at=excluded.observed_at`, asset, j.ID, j.RootID, record.Source, string(record.Data), j.Generation, now); err != nil {
				return err
			}
			if category != "" {
				var before any
				if present {
					before = previous
				}
				if _, err = tx.ExecContext(ctx, `INSERT INTO events(project_id,asset_id,job_id,category,before_data,after_data,fingerprint,created_at)
 VALUES(?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING`, j.ProjectID, asset, j.ID, category, before, string(record.Data), record.Fingerprint, now); err != nil {
					return err
				}
			}
		}
		for _, edge := range result.Edges {
			if baseline && edge.Type == "resolves_to" {
				raw := string(core.JSON(map[string]any{"relationship": edge.Type, "from": edge.FromKey, "to": edge.ToKey}))
				if _, err := tx.ExecContext(ctx, `INSERT INTO events(project_id,asset_id,job_id,category,after_data,fingerprint,created_at)
 SELECT ?,b.id,?,'changed',?,?,? FROM assets a JOIN assets b ON b.project_id=a.project_id
 WHERE a.project_id=? AND a.kind=? AND a.key=? AND b.kind=? AND b.key=?
 AND EXISTS(SELECT 1 FROM observations o JOIN jobs j ON j.id=o.job_id WHERE o.asset_id=b.id AND j.scan_id<>?)
 AND NOT EXISTS(SELECT 1 FROM relations rel WHERE rel.project_id=? AND rel.from_asset=a.id AND rel.to_asset=b.id AND rel.type='resolves_to')
 ON CONFLICT DO NOTHING`, j.ProjectID, j.ID, raw, core.Hash([]byte(raw)), now, j.ProjectID, edge.FromKind, edge.FromKey, edge.ToKind, edge.ToKey, j.ScanID, j.ProjectID); err != nil {
					return err
				}
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO pending_relations(project_id,root_id,job_id,generation,from_kind,from_key,to_kind,to_key,type,observed_at)
 VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(job_id,from_kind,from_key,to_kind,to_key,type) DO UPDATE SET generation=excluded.generation,observed_at=excluded.observed_at`, j.ProjectID, j.RootID, j.ID, j.Generation, edge.FromKind, edge.FromKey, edge.ToKind, edge.ToKey, edge.Type, now); err != nil {
				return err
			}
		}
		return localResolveRelations(ctx, tx, j.ProjectID)
	})
}

func localResolveRelations(ctx context.Context, tx *sql.Tx, project int64) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO relations(project_id,root_id,from_asset,to_asset,type,job_id,first_seen,last_seen)
 SELECT project_id,root_id,from_asset,to_asset,type,job_id,observed_at,observed_at FROM (
 SELECT p.project_id,p.root_id,a.id from_asset,b.id to_asset,p.type,p.job_id,p.observed_at,
 row_number() OVER(PARTITION BY p.root_id,a.id,b.id,p.type ORDER BY p.observed_at DESC,p.job_id DESC) n
 FROM pending_relations p JOIN jobs j ON j.id=p.job_id AND j.generation=p.generation
 JOIN assets a ON a.project_id=p.project_id AND a.kind=p.from_kind AND a.key=p.from_key
 JOIN assets b ON b.project_id=p.project_id AND b.kind=p.to_kind AND b.key=p.to_key
 WHERE p.project_id=? AND j.status IN ('running','succeeded','failed')) WHERE n=1
 ON CONFLICT(root_id,from_asset,to_asset,type) DO UPDATE SET last_seen=max(relations.last_seen,excluded.last_seen),job_id=CASE WHEN excluded.last_seen>=relations.last_seen THEN excluded.job_id ELSE relations.job_id END`, project)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM pending_relations AS p WHERE p.project_id=? AND EXISTS(SELECT 1 FROM jobs j WHERE j.id=p.job_id AND
 (j.generation<>p.generation OR j.status='cancelled' OR EXISTS(
 SELECT 1 FROM assets a JOIN assets b ON b.project_id=a.project_id WHERE a.project_id=p.project_id AND a.kind=p.from_kind AND a.key=p.from_key AND b.kind=p.to_kind AND b.key=p.to_key)))`, project)
	return err
}
