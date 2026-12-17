package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"easm/internal/core"
	"easm/internal/storage/sqlite"
	"golang.org/x/crypto/bcrypt"
)

func (s *Store) SQL(postgres, local string) string {
	if s.Local != nil {
		return local
	}
	return postgres
}

func (s *Store) localInitializeAdmin(ctx context.Context, user, password string) error {
	if err := ValidateAdmin(user, password); err != nil {
		return err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	return s.Local.Write(ctx, func(tx *sql.Tx) error {
		var exists bool
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM users)").Scan(&exists); err != nil {
			return err
		}
		if exists {
			return ErrAlreadyInitialized
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO users(username,password_hash,role,created_at) VALUES(?,?,'admin',?)", user, string(hash), sqlite.Timestamp(time.Now()))
		return err
	})
}

func (s *Store) localAddDictionary(ctx context.Context, name string, raw []byte, source string) (id int64, err error) {
	content, metadata := core.CleanDictionary(raw)
	metadata.Source = source
	if metadata.Valid == 0 {
		return 0, fmt.Errorf("dictionary has no valid single-label entries")
	}
	err = s.Local.Write(ctx, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `INSERT INTO dictionaries(name,sha256,content,metadata,created_at) VALUES(?,?,?,?,?)
 ON CONFLICT(sha256) DO UPDATE SET sha256=excluded.sha256 RETURNING id`, name, core.Hash([]byte(content)), content, string(core.JSON(metadata)), sqlite.Timestamp(time.Now())).Scan(&id)
	})
	return
}

func (s *Store) localSetting(ctx context.Context, key string, destination any) (bool, error) {
	var raw string
	err := s.Local.Reader.QueryRowContext(ctx, "SELECT value FROM settings WHERE key=?", key).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, json.Unmarshal([]byte(raw), destination)
}

func (s *Store) SaveLocalSetting(ctx context.Context, key string, value any, initial bool) error {
	query := "INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value"
	if initial {
		query = "INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO NOTHING"
	}
	return s.Local.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, query, key, string(core.JSON(value)))
		return err
	})
}

func (s *Store) SaveSetting(ctx context.Context, key string, value any) error {
	if s.Local != nil {
		return s.SaveLocalSetting(ctx, key, value, false)
	}
	_, err := s.DB.Exec(ctx, "INSERT INTO settings(key,value) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value", key, core.JSON(value))
	return err
}

func (s *Store) localInputs(ctx context.Context, j core.Job, kind string) ([]core.Record, error) {
	rows, err := s.Local.Reader.QueryContext(ctx, `SELECT key,data,source FROM (
 SELECT a.key,o.data,o.source,row_number() OVER(PARTITION BY a.key ORDER BY o.observed_at DESC,o.id DESC) n
 FROM observations o JOIN assets a ON a.id=o.asset_id JOIN jobs x ON x.id=o.job_id
 WHERE x.scan_id=? AND o.root_id=? AND a.kind=? AND x.stage IN (SELECT value FROM json_each(?))
 AND x.id<>? AND x.status IN ('succeeded','failed') AND o.generation=x.generation) WHERE n=1 ORDER BY key`, j.ScanID, j.RootID, kind, string(core.JSON(core.InputStages(j.Stage, kind))), j.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []core.Record{}
	for rows.Next() {
		r := core.Record{Kind: kind}
		var raw string
		if err := rows.Scan(&r.Key, &raw, &r.Source); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(raw), &r.Data); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) localCompleted(ctx context.Context, j core.Job) (map[string]bool, error) {
	rows, err := s.Local.Reader.QueryContext(ctx, `SELECT p.key FROM probe_completions p JOIN jobs x ON x.id=p.job_id AND x.generation=p.generation
 WHERE x.scan_id=? AND x.root_id=? AND x.stage=? AND x.status IN ('succeeded','failed') AND p.kind=?`, j.ScanID, j.RootID, core.BaseStage(j.Stage), core.BaseStage(j.Stage))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			return nil, err
		}
		out[key] = true
	}
	return out, rows.Err()
}

func (s *Store) ExpireSessions(ctx context.Context) error {
	if s.Local != nil {
		return s.Local.Write(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE expires_at<?", sqlite.Timestamp(time.Now()))
			return err
		})
	}
	_, err := s.DB.Exec(ctx, "DELETE FROM sessions WHERE expires_at<now()")
	return err
}
