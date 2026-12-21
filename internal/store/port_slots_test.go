package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"easm/internal/store"
	"easm/internal/testutil"
)

func TestPortSlotsSharedAcrossWorkersAndReleased(t *testing.T) {
	s := testutil.DB(t)
	ctx := context.Background()
	other := testutil.DB(t)
	first, err := s.AcquirePortSlots(ctx, 1500)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Release()
	second, err := other.AcquirePortSlots(ctx, 500)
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
	parent, stop := context.WithCancel(ctx)
	defer stop()
	third, err := other.AcquirePortSlots(parent, 1500)
	if err != nil {
		t.Fatal(err)
	}
	defer third.Release()
	if third.Slots != 1500 {
		t.Fatalf("released slots leaked: %d", third.Slots)
	}
	// Cancellation reaches the scanner; release is idempotent and frees slots
	// only after the caller has finished using them.
	stop()
	select {
	case <-third.Context.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("parent cancellation did not reach scan context")
	}
	third.Release()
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
			lease, err := s.AcquirePortSlots(ctx, 500)
			results <- result{lease, err}
		}()
	}
	close(start)
	total := 0
	// Keep every successful lease held until all contenders have returned.
	// Each acquisition represents an independently running scan stage.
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
