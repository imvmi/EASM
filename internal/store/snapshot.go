package store

import (
	"context"
	"database/sql"
	"time"

	"easm/internal/storage/sqlite"
	"github.com/jackc/pgx/v5"
)

// Snapshot keeps multi-query API responses on one consistent read view.
type Snapshot struct {
	local    *sql.Tx
	postgres pgx.Tx
}

func (s *Store) Snapshot(ctx context.Context) (*Snapshot, error) {
	if s.Local != nil {
		tx, err := s.Local.Reader.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		return &Snapshot{local: tx}, err
	}
	tx, err := s.DB.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	return &Snapshot{postgres: tx}, err
}
func (s *Snapshot) Query(ctx context.Context, query string, args ...any) ([]map[string]any, error) {
	if s.local != nil {
		rows, err := s.local.QueryContext(ctx, sqlite.Parameters(query), sqlite.Arguments(args)...)
		if err != nil {
			return nil, err
		}
		return sqlite.Maps(rows)
	}
	return Rows(ctx, s.postgres, query, args...)
}
func (s *Snapshot) Now(ctx context.Context) (time.Time, error) {
	if s.local != nil {
		var n int64
		err := s.local.QueryRowContext(ctx, "SELECT CAST(unixepoch('subsec')*1000000 AS INTEGER)").Scan(&n)
		return sqlite.Time(n), err
	}
	var now time.Time
	err := s.postgres.QueryRow(ctx, "SELECT now()").Scan(&now)
	return now, err
}
func (s *Snapshot) Commit(ctx context.Context) error {
	if s.local != nil {
		return s.local.Commit()
	}
	return s.postgres.Commit(ctx)
}
func (s *Snapshot) Rollback(ctx context.Context) error {
	if s.local != nil {
		return s.local.Rollback()
	}
	return s.postgres.Rollback(ctx)
}
