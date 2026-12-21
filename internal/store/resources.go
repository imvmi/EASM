package store

import (
	"context"

	"easm/internal/core"
)

func (s *Store) ExecutionResources(ctx context.Context) (core.ExecutionResources, bool, error) {
	c := core.ExecutionResources{}
	found, err := s.localSetting(ctx, "execution_resources", &c)
	if err != nil {
		return c, found, err
	}
	if !found {
		return core.DefaultExecutionResources(), false, nil
	}
	return c, true, c.Validate()
}

// Preserve deployment environment defaults on first startup only. Database
// settings subsequently take precedence, including across Worker restarts.
func (s *Store) InitExecutionResources(ctx context.Context, fallback core.ExecutionResources) (core.ExecutionResources, error) {
	if err := fallback.Validate(); err != nil {
		return fallback, err
	}
	if err := s.SaveLocalSetting(ctx, "execution_resources", fallback, true); err != nil {
		return fallback, err
	}
	c, _, err := s.ExecutionResources(ctx)
	return c, err
}

func (s *Store) SaveExecutionResources(ctx context.Context, c core.ExecutionResources) error {
	if err := c.Validate(); err != nil {
		return err
	}
	return s.SaveLocalSetting(ctx, "execution_resources", c, false)
}

func (s *Store) ReportWorkerResources(ctx context.Context, id string, c core.ExecutionResources, state string) error {
	return s.localReportWorker(ctx, id, c, state)
}
