package store

import (
	"context"
	"easm/internal/core"
	"encoding/json"
	"errors"
	"github.com/jackc/pgx/v5"
)

func (s *Store) Sources(ctx context.Context) (core.SourceConfig, error) {
	var c core.SourceConfig
	if s.Local != nil {
		_, err := s.localSetting(ctx, "sources", &c)
		return c, err
	}
	var raw []byte
	e := s.DB.QueryRow(ctx, "SELECT value FROM settings WHERE key='sources'").Scan(&raw)
	if errors.Is(e, pgx.ErrNoRows) {
		return c, nil
	}
	if e != nil {
		return c, e
	}
	e = json.Unmarshal(raw, &c)
	return c, e
}
