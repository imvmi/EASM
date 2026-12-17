package sqlite

import (
	"context"
	"database/sql"
)

// RefreshCurrent runs in the same transaction as a job state/generation change.
// Lists never use observations from abandoned or still-retrying generations.
func RefreshCurrent(ctx context.Context, tx *sql.Tx, root int64) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM asset_current WHERE root_id=?", root); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO asset_current(asset_id,root_id,observation_id,data,observed_at)
 SELECT asset_id,root_id,id,data,observed_at FROM (
 SELECT o.*,row_number() OVER(PARTITION BY o.asset_id,o.root_id ORDER BY o.observed_at DESC,o.id DESC) n
 FROM observations o JOIN jobs j ON j.id=o.job_id AND j.generation=o.generation
 WHERE o.root_id=? AND j.status IN ('succeeded','failed')) WHERE n=1`, root)
	return err
}

func refreshScan(ctx context.Context, tx *sql.Tx, scan int64) error {
	rows, err := tx.QueryContext(ctx, "SELECT DISTINCT root_id FROM jobs WHERE scan_id=?", scan)
	if err != nil {
		return err
	}
	var roots []int64
	for rows.Next() {
		var root int64
		if err = rows.Scan(&root); err != nil {
			rows.Close()
			return err
		}
		roots = append(roots, root)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, root := range roots {
		if err := RefreshCurrent(ctx, tx, root); err != nil {
			return err
		}
	}
	return nil
}
