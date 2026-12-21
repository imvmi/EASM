package testutil

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	"easm/internal/core"
	"easm/internal/storage/sqlite"
	"easm/internal/store"
)

// DB gives each test a fully migrated, isolated on-disk database with WAL and
// the same serialized writer and directory lock used in the application.
func DB(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.OpenLocal(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	return s
}

func Reopen(t *testing.T, s *store.Store) {
	t.Helper()
	var seq int
	var name, path string
	if err := s.ReadRow(context.Background(), "PRAGMA database_list").Scan(&seq, &name, &path); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	opened, err := store.OpenLocal(context.Background(), filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	*s = *opened
}

func Project(t *testing.T, s *store.Store) (int64, int64) {
	t.Helper()
	p := core.DefaultPolicy()
	p.Schedule = "manual"
	ctx := context.Background()
	id, err := s.CreateProject(ctx, "integration", p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.AddRoots(ctx, id, []string{"example.com"}); err != nil {
		t.Fatal(err)
	}
	var root int64
	if err := s.ReadRow(ctx, "SELECT id FROM roots WHERE project_id=?", id).Scan(&root); err != nil {
		t.Fatal(err)
	}
	return id, root
}

func Count(t *testing.T, s *store.Store, query string, args ...any) int {
	t.Helper()
	var n int
	if err := s.ReadRow(context.Background(), query, args...).Scan(&n); err != nil {
		t.Fatal(query, err)
	}
	return n
}

func fixtureArgs(args []any) []any {
	args = sqlite.Arguments(args)
	for i, v := range args {
		if raw, ok := v.([]byte); ok {
			args[i] = string(raw)
		}
	}
	return args
}

// Exec and QueryRow use the production writer for SQL fixtures, including
// INSERT ... RETURNING. Queries use SQLite SQL and numbered parameters.
func Exec(ctx context.Context, s *store.Store, query string, args ...any) (result sql.Result, err error) {
	err = s.Local.Write(ctx, func(tx *sql.Tx) error {
		var e error
		result, e = tx.ExecContext(ctx, sqlite.Parameters(query), fixtureArgs(args)...)
		return e
	})
	return
}

type fixtureRow struct {
	ctx   context.Context
	s     *store.Store
	query string
	args  []any
}

func QueryRow(ctx context.Context, s *store.Store, query string, args ...any) store.Row {
	return fixtureRow{ctx, s, query, args}
}

func (r fixtureRow) Scan(dest ...any) error {
	return r.s.Local.Write(r.ctx, func(tx *sql.Tx) error {
		return tx.QueryRowContext(r.ctx, sqlite.Parameters(r.query), fixtureArgs(r.args)...).Scan(dest...)
	})
}
