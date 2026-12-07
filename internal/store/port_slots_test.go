package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"easm/internal/store"
	"easm/internal/testutil"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestPortSlotsSharedAcrossWorkersAndReleased(t *testing.T) {
	s := testutil.DB(t)
	ctx := context.Background()
	pool, err := pgxpool.NewWithConfig(ctx, s.DB.Config())
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	other := &store.Store{DB: pool}
	first, err := s.AcquirePortSlots(ctx, 1500)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Release()
	second, err := other.AcquirePortSlots(ctx, 1000)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Release()
	if first.Slots != 1500 || second.Slots != 500 {
		t.Fatalf("expected shared 2000 budget, got %d + %d", first.Slots, second.Slots)
	}
	wait, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
	defer cancel()
	if lease, err := other.AcquirePortSlots(wait, 1); !errors.Is(err, context.DeadlineExceeded) {
		if lease != nil {
			lease.Release()
		}
		t.Fatalf("exhausted budget did not cancel: %v", err)
	}
	first.Release()
	third, err := other.AcquirePortSlots(ctx, 2000)
	if err != nil {
		t.Fatal(err)
	}
	defer third.Release()
	if third.Slots != 1500 {
		t.Fatalf("released slots leaked: %d", third.Slots)
	}
	// Simulate losing the lease's DB session. Its command context must be
	// cancelled and PostgreSQL must reclaim the slots automatically.
	var pid int
	err = s.DB.QueryRow(ctx, `SELECT pid FROM pg_locks WHERE locktype='advisory'
	 AND classid=(hashtext(current_schema() || ':easm-port-probes-v1')::bigint & 4294967295)::oid
	 AND objsubid=2 AND granted GROUP BY pid HAVING count(*)=1500`).Scan(&pid)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.DB.Exec(ctx, "SELECT pg_terminate_backend($1)", pid); err != nil {
		t.Fatal(err)
	}
	select {
	case <-third.Context.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("lost lease did not cancel subprocess context")
	}
	third.Release()
	second.Release()
	last, err := s.AcquirePortSlots(ctx, 2000)
	if err != nil {
		t.Fatal(err)
	}
	defer last.Release()
	if last.Slots != 2000 {
		t.Fatalf("budget not fully recovered: %d", last.Slots)
	}
}

func TestPortSlotsConcurrentAllocationNeverExceedsBudget(t *testing.T) {
	s := testutil.DB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	type result struct {
		lease *store.PortLease
		err   error
	}
	results := make(chan result, 8)
	start := make(chan struct{})
	for i := 0; i < 8; i++ {
		go func() {
			<-start
			lease, err := s.AcquirePortSlots(ctx, 700)
			results <- result{lease, err}
		}()
	}
	close(start)
	total := 0
	// Keep every successful lease held until all contenders have returned.
	// Each acquisition uses an independent database session like a Worker.
	for i := 0; i < 8; i++ {
		r := <-results
		if r.lease != nil {
			defer r.lease.Release()
			total += r.lease.Slots
		} else if !errors.Is(r.err, context.DeadlineExceeded) {
			t.Errorf("allocation: %v", r.err)
		}
	}
	if total != 2000 {
		t.Fatalf("concurrent allocations total %d, want exactly 2000", total)
	}
}
