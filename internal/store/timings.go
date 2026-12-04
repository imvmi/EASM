package store

import (
	"context"

	"easm/internal/core"
	"github.com/jackc/pgx/v5"
)

// Use the database clock for queue measurements. Retry backoff and the previous
// execution of an expired lease are excluded from ready-queue wait.
func claimTimings(ctx context.Context, tx pgx.Tx, j *core.Job) error {
	return tx.QueryRow(ctx, `WITH readiness AS (
 SELECT CASE WHEN j.status='running' THEN COALESCE(j.lease_until,j.available_at) ELSE j.available_at END AS eligible,
 COALESCE((SELECT max(p.finished_at) FROM jobs p WHERE p.scan_id=j.scan_id AND p.root_id=j.root_id
 AND (($2=1 AND p.position<j.position) OR ($2=2 AND EXISTS(
 SELECT 1 FROM job_dependencies d WHERE d.job_id=j.id AND d.depends_on=p.id)))),j.available_at) AS dependency_finished
 FROM jobs j WHERE j.id=$1)
 SELECT GREATEST(0,extract(epoch FROM (GREATEST(eligible,dependency_finished)-eligible)))::float8,
 GREATEST(0,extract(epoch FROM (clock_timestamp()-GREATEST(eligible,dependency_finished))))::float8 FROM readiness`, j.ID, j.ExecutionVersion).Scan(&j.Timings.DependencyWaitSeconds, &j.Timings.QueueWaitSeconds)
}
