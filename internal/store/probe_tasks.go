package store

import (
	"context"
	"easm/internal/core"
)

type ProbeTask struct {
	ID, Token int64
	State     string
	Result    core.Result
	Error     string
}

// A task lease is fenced by both its monotonically increasing token and the
// supervising job lease. The immutable input/policy key determines reuse.
func (s *Store) AcquireProbeTask(ctx context.Context, j core.Job, kind, key string) (ProbeTask, error) {
	return s.localAcquireProbe(ctx, j, kind, key)
}

func (s *Store) FinishProbeTask(ctx context.Context, j core.Job, t ProbeTask, r core.Result, runErr error) error {
	return s.localFinishProbe(ctx, j, t, r, runErr)
}
