package store

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"easm/internal/core"
	"easm/internal/storage/sqlite"
	bundled "easm/resources"
)

type Store struct {
	Local *sqlite.DB
}

// OpenLocal opens and migrates the database, then recovers interrupted work.
func OpenLocal(ctx context.Context, directory string) (*Store, error) {
	db, err := sqlite.Open(ctx, directory)
	if err != nil {
		return nil, err
	}
	if err = db.RecoverInterrupted(ctx); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{Local: db}, nil
}

func (s *Store) Close() error { return s.Local.Close() }

func (s *Store) Ping(ctx context.Context) error { return s.Local.Reader.PingContext(ctx) }

func (s *Store) Bootstrap(ctx context.Context, user, password, resources string) error {
	if password != "" {
		required, err := s.SetupRequired(ctx)
		if err != nil {
			return err
		}
		if required {
			if err := s.InitializeAdmin(ctx, user, password); err != nil && !errors.Is(err, ErrAlreadyInitialized) {
				return err
			}
		}
	}
	raw, e := bundled.Read(resources, "subdomains-10000.txt")
	if e != nil {
		return e
	}
	if core.Hash(raw) != "67915c7cd3d824b31d9df85fedaa4403b5dec5e842348753c61518ddba207f5d" {
		return fmt.Errorf("default dictionary checksum mismatch")
	}
	_, e = s.AddDictionary(ctx, "DictionaryHouse / 默认字典", raw, "https://github.com/DictionaryHouse/Subdomain_List (blob 22479af46f439008ade8f00e5704be38b245c7c6)")
	return e
}

func (s *Store) AddDictionary(ctx context.Context, name string, raw []byte, source string) (int64, error) {
	return s.localAddDictionary(ctx, name, raw, source)
}

func (s *Store) Dictionary(ctx context.Context, id int64) (string, string, error) {
	var content, hash string
	err := s.Local.Reader.QueryRowContext(ctx, "SELECT content,sha256 FROM dictionaries WHERE id=?", id).Scan(&content, &hash)
	return content, hash, err
}

func (s *Store) Query(ctx context.Context, query string, args ...any) ([]map[string]any, error) {
	return s.Local.Query(ctx, query, args...)
}

func (s *Store) StartScan(ctx context.Context, project int64, trigger string) (int64, error) {
	return s.Local.StartScan(ctx, project, trigger, nil)
}

func (s *Store) Schedule(ctx context.Context) error { return s.Local.Schedule(ctx) }

func (s *Store) Claim(ctx context.Context, worker string) (*core.Job, error) {
	return s.ClaimAvailable(ctx, worker, nil)
}

// ClaimAvailable leaves capacity-blocked stages pending without consuming an
// attempt. blocked contains base stage names and applies to feedback as well.
func (s *Store) ClaimAvailable(ctx context.Context, worker string, blocked []string) (*core.Job, error) {
	return s.Local.ClaimAvailable(ctx, worker, blocked)
}

func (s *Store) Heartbeat(ctx context.Context, j core.Job) (bool, error) {
	return s.Local.Heartbeat(ctx, j)
}

func (s *Store) Finish(ctx context.Context, j core.Job, result core.Result, runErr error) error {
	return s.localFinish(ctx, j, result, runErr)
}

func (s *Store) Reconcile(ctx context.Context) error        { return s.Local.Reconcile(ctx) }
func (s *Store) Cancel(ctx context.Context, id int64) error { return s.Local.Cancel(ctx, id) }
func (s *Store) Retry(ctx context.Context, id int64) error  { return s.Local.Retry(ctx, id) }

func (s *Store) Inputs(ctx context.Context, j core.Job, kind string) ([]core.Record, error) {
	return s.localInputs(ctx, j, kind)
}

func IsConflict(e error) bool {
	return e != nil && (strings.Contains(e.Error(), "UNIQUE constraint failed") || strings.Contains(e.Error(), "active scan"))
}
