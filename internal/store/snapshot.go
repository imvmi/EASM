package store

import (
	"context"
	"database/sql"
	"time"

	"easm/internal/storage/sqlite"
)

// Snapshot keeps multi-query API responses on one consistent read view.
type Snapshot struct{ tx *sql.Tx }

func (s *Store) Snapshot(ctx context.Context) (*Snapshot, error) {
	tx, err := s.Local.Reader.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	return &Snapshot{tx: tx}, err
}
func (s *Snapshot) Query(ctx context.Context, query string, args ...any) ([]map[string]any, error) {
	rows, err := s.tx.QueryContext(ctx, sqlite.Parameters(query), sqlite.Arguments(args)...)
	if err != nil {
		return nil, err
	}
	return sqlite.Maps(rows)
}
func (s *Snapshot) Now(ctx context.Context) (time.Time, error) {
	var n int64
	err := s.tx.QueryRowContext(ctx, "SELECT CAST(unixepoch('subsec')*1000000 AS INTEGER)").Scan(&n)
	return sqlite.Time(n), err
}
func (s *Snapshot) Commit(ctx context.Context) error   { return s.tx.Commit() }
func (s *Snapshot) Rollback(ctx context.Context) error { return s.tx.Rollback() }
