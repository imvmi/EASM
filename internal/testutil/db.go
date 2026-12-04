package testutil

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"easm/internal/core"
	"easm/internal/store"
	"github.com/jackc/pgx/v5/pgxpool"
)

func DB(t *testing.T) *store.Store {
	t.Helper()
	url := os.Getenv("EASM_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("set EASM_TEST_DATABASE_URL to run PostgreSQL integration tests")
	}
	ctx := context.Background()
	admin, e := pgxpool.New(ctx, url)
	if e != nil {
		t.Fatal(e)
	}
	schema := fmt.Sprintf("test_%d_%d", os.Getpid(), time.Now().UnixNano())
	if _, e = admin.Exec(ctx, "CREATE SCHEMA "+schema); e != nil {
		t.Fatal(e)
	}
	cfg, e := pgxpool.ParseConfig(url)
	if e != nil {
		t.Fatal(e)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, e := pgxpool.NewWithConfig(ctx, cfg)
	if e != nil {
		t.Fatal(e)
	}
	db := &store.Store{DB: pool}
	t.Cleanup(func() {
		pool.Close()
		admin.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE")
		admin.Close()
	})
	if e = db.Migrate(ctx); e != nil {
		t.Fatal(e)
	}
	// PostgreSQL advisory locks are database-wide, not schema-local. Keep the
	// project-ID lock space distinct across concurrently running test schemas.
	// This admin connection remains alive until cleanup, so its PID is unique
	// among live fixtures; the range leaves room for a million projects per test.
	var projectBase int64
	if e = admin.QueryRow(ctx, "SELECT pg_backend_pid()::bigint * 1000000").Scan(&projectBase); e != nil {
		t.Fatal(e)
	}
	if _, e = pool.Exec(ctx, "SELECT setval('projects_id_seq',$1,false)", projectBase); e != nil {
		t.Fatal(e)
	}
	return db
}
func Project(t *testing.T, s *store.Store) (int64, int64) {
	t.Helper()
	p := core.DefaultPolicy()
	p.Schedule = "manual"
	var id, root int64
	ctx := context.Background()
	if e := s.DB.QueryRow(ctx, "INSERT INTO projects(name,policy) VALUES('integration',$1) RETURNING id", core.JSON(p)).Scan(&id); e != nil {
		t.Fatal(e)
	}
	if e := s.DB.QueryRow(ctx, "INSERT INTO roots(project_id,name) VALUES($1,'example.com') RETURNING id", id).Scan(&root); e != nil {
		t.Fatal(e)
	}
	return id, root
}
func Count(t *testing.T, s *store.Store, query string, args ...any) int {
	t.Helper()
	var n int
	if e := s.DB.QueryRow(context.Background(), query, args...).Scan(&n); e != nil {
		t.Fatal(e)
	}
	return n
}
