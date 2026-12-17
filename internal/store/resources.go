package store

import (
	"context"
	"encoding/json"
	"errors"

	"easm/internal/core"
	"github.com/jackc/pgx/v5"
)

func (s *Store) ExecutionResources(ctx context.Context) (core.ExecutionResources, bool, error) {
	if s.Local != nil {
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
	c := core.DefaultExecutionResources()
	var raw []byte
	err := s.DB.QueryRow(ctx, `SELECT value FROM settings WHERE key='execution_resources'`).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, false, nil
	}
	if err != nil {
		return c, false, err
	}
	c = core.ExecutionResources{}
	if err = json.Unmarshal(raw, &c); err != nil {
		return c, true, err
	}
	return c, true, c.Validate()
}

// Preserve deployment environment defaults on first startup only. Database
// settings subsequently take precedence, including across Worker restarts.
func (s *Store) InitExecutionResources(ctx context.Context, fallback core.ExecutionResources) (core.ExecutionResources, error) {
	if err := fallback.Validate(); err != nil {
		return fallback, err
	}
	if s.Local != nil {
		if err := s.SaveLocalSetting(ctx, "execution_resources", fallback, true); err != nil {
			return fallback, err
		}
		c, _, err := s.ExecutionResources(ctx)
		return c, err
	}
	_, err := s.DB.Exec(ctx, `INSERT INTO settings(key,value) VALUES('execution_resources',$1) ON CONFLICT(key) DO NOTHING`, core.JSON(fallback))
	if err != nil {
		return fallback, err
	}
	c, _, err := s.ExecutionResources(ctx)
	return c, err
}

func (s *Store) SaveExecutionResources(ctx context.Context, c core.ExecutionResources) error {
	if err := c.Validate(); err != nil {
		return err
	}
	if s.Local != nil {
		return s.SaveLocalSetting(ctx, "execution_resources", c, false)
	}
	_, err := s.DB.Exec(ctx, `INSERT INTO settings(key,value) VALUES('execution_resources',$1) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value`, core.JSON(c))
	return err
}

func (s *Store) ReportWorkerResources(ctx context.Context, id string, c core.ExecutionResources, state string) error {
	if s.Local != nil {
		return s.localReportWorker(ctx, id, c, state)
	}
	_, err := s.DB.Exec(ctx, `INSERT INTO worker_resources(worker_id,resources,state,last_seen) VALUES($1,$2,$3,clock_timestamp()) ON CONFLICT(worker_id) DO UPDATE SET resources=EXCLUDED.resources,state=EXCLUDED.state,last_seen=EXCLUDED.last_seen`, id, core.JSON(c), state)
	return err
}
