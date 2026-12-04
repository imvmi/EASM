package scanner

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestAdmittedStagesProgressUnderSaturatedCapacity(t *testing.T) {
	s := &Scanner{ServiceProcesses: 2, TLSProcesses: 1}
	a, b := s.ReserveAdmission(), s.ReserveAdmission()
	defer a.Release()
	defer b.Release()
	if e := a.Select("services"); e != nil {
		t.Fatal(e)
	}
	if e := b.Select("services-feedback"); e != nil {
		t.Fatal(e)
	}
	probe := s.ReserveAdmission()
	if len(probe.BlockedStages()) != 1 || probe.BlockedStages()[0] != "services" {
		t.Fatal("reservation did not exclude saturated tool", probe.BlockedStages())
	}
	probe.Release()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	entered := make(chan struct{}, 20)
	gate := make(chan struct{})
	done := make(chan error, 2)
	var active, peak, count atomic.Int32
	for _, admission := range []*Admission{a, b} {
		x := parallelExecution(t, s)
		go func() {
			done <- x.parallel(context.WithValue(ctx, admissionKey{}, admission), 8, 2, "services", func(ctx context.Context, _ *execution, _ int) error {
				n := active.Add(1)
				defer active.Add(-1)
				for old := peak.Load(); n > old; old = peak.Load() {
					if peak.CompareAndSwap(old, n) {
						break
					}
				}
				entered <- struct{}{}
				select {
				case <-gate:
					count.Add(1)
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			})
		}()
	}
	// Both stages must enter before any tool returns its slot.
	for i := 0; i < 2; i++ {
		select {
		case <-entered:
		case <-ctx.Done():
			t.Fatal("admitted stage could not make progress")
		}
	}
	close(gate)
	for i := 0; i < 2; i++ {
		if e := <-done; e != nil {
			t.Fatal(e)
		}
	}
	if peak.Load() > 2 || count.Load() != 16 {
		t.Fatal("capacity exceeded or targets lost", peak.Load(), count.Load())
	}
	if len(s.slots("services")) != 0 || len(s.slots("tls")) != 0 {
		t.Fatal("admission leaked slots")
	}
}

func TestAdmissionCancellationReleasesReservedAndWaitingChildren(t *testing.T) {
	s := &Scanner{ServiceProcesses: 2}
	a := s.ReserveAdmission()
	defer a.Release()
	if e := a.Select("services"); e != nil {
		t.Fatal(e)
	}
	s.slots("services") <- struct{}{}
	defer func() { <-s.slots("services") }()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	x := parallelExecution(t, s)
	e := x.parallel(context.WithValue(ctx, admissionKey{}, a), 4, 2, "services", func(ctx context.Context, _ *execution, _ int) error { <-ctx.Done(); return ctx.Err() })
	if !errors.Is(e, context.DeadlineExceeded) {
		t.Fatal(e)
	}
	a.Release()
	if len(s.slots("services")) != 1 || len(s.slots("tls")) != 0 {
		t.Fatal("cancelled admission leaked slots")
	}
}
