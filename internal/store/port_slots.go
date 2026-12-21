package store

import (
	"context"
	"fmt"
	"sync"

	"easm/internal/core"
	"golang.org/x/sync/semaphore"
)

var localPortBudget = semaphore.NewWeighted(core.PortConcurrencyLimit)

// PortLease reserves part of the process-wide probe budget until Release.
type PortLease struct {
	release func()
	Slots   int
	Context context.Context
	cancel  context.CancelFunc
	once    sync.Once
}

func (l *PortLease) Release() {
	l.once.Do(func() {
		l.cancel()
		l.release()
	})
}

func (s *Store) AcquirePortSlots(ctx context.Context, requested int) (*PortLease, error) {
	if requested < 1 || requested > core.PortConcurrencyLimit {
		return nil, fmt.Errorf("port concurrency must be 1–%d", core.PortConcurrencyLimit)
	}
	if err := localPortBudget.Acquire(ctx, int64(requested)); err != nil {
		return nil, err
	}
	c, cancel := context.WithCancel(ctx)
	return &PortLease{Slots: requested, Context: c, cancel: cancel, release: func() { localPortBudget.Release(int64(requested)) }}, nil
}
