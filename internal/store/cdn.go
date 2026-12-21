package store

import (
	"context"

	"easm/internal/core"
)

func (s *Store) CDNConfig(ctx context.Context) (core.CDNConfig, error) {
	c := core.CDNConfig{}
	found, err := s.localSetting(ctx, "cdn", &c)
	if err != nil {
		return c, err
	}
	if !found {
		return core.DefaultCloudConfig(), nil
	}
	return c, c.Normalize()
}
