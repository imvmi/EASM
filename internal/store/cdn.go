package store

import (
	"context"
	"encoding/json"
	"errors"

	"easm/internal/core"
	"github.com/jackc/pgx/v5"
)

type cdnReader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func readCDNConfig(ctx context.Context, db cdnReader) (core.CDNConfig, error) {
	c := core.DefaultCloudConfig()
	var raw []byte
	err := db.QueryRow(ctx, `SELECT value FROM settings WHERE key='cdn'`).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	c = core.CDNConfig{}
	if err = json.Unmarshal(raw, &c); err != nil {
		return c, err
	}
	err = c.Normalize()
	return c, err
}

func (s *Store) CDNConfig(ctx context.Context) (core.CDNConfig, error) {
	if s.Local != nil {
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
	return readCDNConfig(ctx, s.DB)
}
