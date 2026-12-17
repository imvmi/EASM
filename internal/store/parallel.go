package store

import (
	"context"
	"easm/internal/core"
	"github.com/jackc/pgx/v5"
)

// Resolved after every ingest, so TLS finishing before Web cannot drop an edge.
func resolveRelations(ctx context.Context, tx pgx.Tx, project int64) error {
	_, e := tx.Exec(ctx, `INSERT INTO relations(project_id,root_id,from_asset,to_asset,type,job_id,first_seen,last_seen)
 SELECT DISTINCT ON(p.root_id,a.id,b.id,p.type) p.project_id,p.root_id,a.id,b.id,p.type,p.job_id,p.observed_at,p.observed_at
 FROM pending_relations p JOIN jobs j ON j.id=p.job_id AND j.generation=p.generation
 JOIN assets a ON a.project_id=p.project_id AND a.kind=p.from_kind AND a.key=p.from_key
 JOIN assets b ON b.project_id=p.project_id AND b.kind=p.to_kind AND b.key=p.to_key
 WHERE p.project_id=$1 AND j.status IN ('running','succeeded','failed')
 ORDER BY p.root_id,a.id,b.id,p.type,p.observed_at DESC
 ON CONFLICT(root_id,from_asset,to_asset,type) DO UPDATE SET last_seen=GREATEST(relations.last_seen,EXCLUDED.last_seen),job_id=CASE WHEN EXCLUDED.last_seen>=relations.last_seen THEN EXCLUDED.job_id ELSE relations.job_id END`, project)
	if e != nil {
		return e
	}
	_, e = tx.Exec(ctx, `DELETE FROM pending_relations p USING jobs j WHERE p.project_id=$1 AND j.id=p.job_id AND
 (j.generation<>p.generation OR j.status='cancelled' OR EXISTS(
 SELECT 1 FROM assets a,assets b WHERE a.project_id=p.project_id AND a.kind=p.from_kind AND a.key=p.from_key
 AND b.project_id=p.project_id AND b.kind=p.to_kind AND b.key=p.to_key))`, project)
	return e
}

// Feedback reuses only finished attempts in the first round of this root/scan.
// Failed commands don't produce completions; successful no-result attempts do.
func (s *Store) CompletedProbes(ctx context.Context, j core.Job) (map[string]bool, error) {
	if s.Local != nil {
		return s.localCompleted(ctx, j)
	}
	out := map[string]bool{}
	rows, e := s.DB.Query(ctx, `SELECT p.key FROM probe_completions p JOIN jobs x ON x.id=p.job_id AND x.generation=p.generation
 WHERE x.scan_id=$1 AND x.root_id=$2 AND x.stage=$3 AND x.status IN ('succeeded','failed') AND p.kind=$3`, j.ScanID, j.RootID, core.BaseStage(j.Stage))
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	for rows.Next() {
		var key string
		if e = rows.Scan(&key); e != nil {
			return nil, e
		}
		out[key] = true
	}
	return out, rows.Err()
}
