package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"easm/internal/storage/sqlite"
	"github.com/jackc/pgx/v5"
)

// Parent tables precede dependents. Transient PostgreSQL advisory locks are not
// data; local ownership is established by the data-directory lock and leases.
var importTables = []string{
	"users", "sessions", "dictionaries", "projects", "roots", "scans", "jobs",
	"job_dependencies", "baselines", "assets", "observations", "relations", "events",
	"asset_reviews", "asset_review_history", "system_events", "probe_completions",
	"pending_relations", "settings", "worker_resources", "probe_tasks",
	"probe_task_consumers", "probe_task_attempts", "risk_reviews", "risk_review_history",
	"known_domains", "scan_known_domains",
}

// ImportPostgres copies a consistent, read-only source snapshot into an empty
// SQLite Store. One destination transaction preserves IDs, audit history, scan
// snapshots and evidence atomically. Callers copy the source evidence directory
// before publishing the imported data directory; this method never alters it.
func (s *Store) ImportPostgres(ctx context.Context, source *Store) (map[string]int64, error) {
	if s.Local == nil || source == nil || source.DB == nil {
		return nil, fmt.Errorf("import requires a PostgreSQL source and SQLite destination")
	}
	from, err := source.DB.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer from.Rollback(ctx)
	counts := map[string]int64{}
	err = s.Local.Write(ctx, func(to *sql.Tx) error {
		for _, table := range append(append([]string{}, importTables...), "asset_current") {
			var n int64
			if err := to.QueryRowContext(ctx, `SELECT count(*) FROM "`+table+`"`).Scan(&n); err != nil {
				return err
			}
			if n != 0 {
				return fmt.Errorf("destination is not empty: %s has %d rows", table, n)
			}
		}
		// Import the original audit rows exactly, without generating new history.
		var triggers []string
		for _, name := range []string{"asset_review_insert", "asset_review_update"} {
			var definition string
			if err := to.QueryRowContext(ctx, "SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?", name).Scan(&definition); err != nil {
				return err
			}
			triggers = append(triggers, definition)
			if _, err := to.ExecContext(ctx, `DROP TRIGGER "`+name+`"`); err != nil {
				return err
			}
		}
		for _, table := range importTables {
			count, err := importPostgresTable(ctx, from, to, table)
			if err != nil {
				return fmt.Errorf("import %s: %w", table, err)
			}
			counts[table] = count
		}
		for _, definition := range triggers {
			if _, err := to.ExecContext(ctx, definition); err != nil {
				return err
			}
		}
		// Imported workers cannot hold local leases. Keep attempts/generations as
		// evidence, but make interrupted work eligible for the normal recovery path.
		if _, err := to.ExecContext(ctx, `UPDATE worker_resources SET state='stopped'`); err != nil {
			return err
		}
		if _, err := to.ExecContext(ctx, `UPDATE jobs SET lease_until=? WHERE status='running'`, sqlite.Timestamp(time.Now().Add(-time.Second))); err != nil {
			return err
		}
		rows, err := to.QueryContext(ctx, "SELECT id FROM roots")
		if err != nil {
			return err
		}
		roots := []int64{}
		for rows.Next() {
			var root int64
			if err := rows.Scan(&root); err != nil {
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
			if err := sqlite.RefreshCurrent(ctx, to, root); err != nil {
				return err
			}
		}
		// Committing a read-only snapshot changes no source data. Any source or
		// conversion failure still rolls back the entire destination transaction.
		return from.Commit(ctx)
	})
	if err != nil {
		return nil, err
	}
	return counts, nil
}

func importPostgresTable(ctx context.Context, from pgx.Tx, to *sql.Tx, table string) (int64, error) {
	info, err := to.QueryContext(ctx, `PRAGMA table_info("`+table+`")`)
	if err != nil {
		return 0, err
	}
	columns, selects, params := []string{}, []string{}, []string{}
	for info.Next() {
		var index, required, primary int
		var name, kind string
		var defaultValue any
		if err := info.Scan(&index, &name, &kind, &required, &defaultValue, &primary); err != nil {
			info.Close()
			return 0, err
		}
		quoted := pgx.Identifier{name}.Sanitize()
		columns = append(columns, quoted)
		params = append(params, "?")
		if kind == "TEXT" {
			selects = append(selects, "CAST("+quoted+" AS text)")
		} else {
			selects = append(selects, quoted)
		}
	}
	err = info.Err()
	info.Close()
	if err != nil {
		return 0, err
	}
	if len(columns) == 0 {
		return 0, fmt.Errorf("unknown destination table")
	}
	rows, err := from.Query(ctx, "SELECT "+strings.Join(selects, ",")+" FROM "+pgx.Identifier{table}.Sanitize())
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	stmt, err := to.PrepareContext(ctx, `INSERT INTO "`+table+`" (`+strings.Join(columns, ",")+") VALUES ("+strings.Join(params, ",")+")")
	if err != nil {
		return 0, err
	}
	defer stmt.Close()
	var count int64
	for rows.Next() {
		values, err := rows.Values()
		if err != nil {
			return 0, err
		}
		if _, err := stmt.ExecContext(ctx, sqlite.Arguments(values)...); err != nil {
			return 0, err
		}
		count++
	}
	return count, rows.Err()
}
