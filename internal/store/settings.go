package store

import (
	"context"
	"easm/internal/core"
)

func (s *Store) Sources(ctx context.Context) (core.SourceConfig, error) {
	var c core.SourceConfig
	_, err := s.localSetting(ctx, "sources", &c)
	return c, err
}
