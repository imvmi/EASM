package store

import (
	"context"

	"easm/internal/core"
)

// Feedback reuses only finished attempts in the first round of this root/scan.
// Failed commands don't produce completions; successful no-result attempts do.
func (s *Store) CompletedProbes(ctx context.Context, j core.Job) (map[string]bool, error) {
	return s.localCompleted(ctx, j)
}
