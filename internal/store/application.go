package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"easm/internal/core"
	"easm/internal/storage/sqlite"
)

// Row exposes only Scan, keeping read-only callers independent of the driver.
type Row interface{ Scan(...any) error }

var ErrUserNotFound = errors.New("user not found")

func (s *Store) ReadRow(ctx context.Context, query string, args ...any) Row {
	if s.Local != nil {
		return s.Local.Reader.QueryRowContext(ctx, sqlite.Parameters(query), sqlite.Arguments(args)...)
	}
	return s.DB.QueryRow(ctx, query, args...)
}

func (s *Store) SessionUser(ctx context.Context, hash string) Row {
	if s.Local != nil {
		return s.ReadRow(ctx, `SELECT u.id,u.username,u.role FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>?`, hash, sqlite.Timestamp(time.Now()))
	}
	return s.ReadRow(ctx, `SELECT u.id,u.username,u.role FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=$1 AND s.expires_at>now()`, hash)
}

func (s *Store) CreateSession(ctx context.Context, hash string, user int64) error {
	if s.Local != nil {
		return s.Local.Write(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, "INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)", hash, user, sqlite.Timestamp(time.Now().Add(12*time.Hour)))
			return err
		})
	}
	_, err := s.DB.Exec(ctx, "INSERT INTO sessions(token_hash,user_id,expires_at) VALUES($1,$2,now()+interval '12 hours')", hash, user)
	return err
}

func (s *Store) DeleteSession(ctx context.Context, hash string) error {
	if s.Local != nil {
		return s.Local.Write(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, "DELETE FROM sessions WHERE token_hash=?", hash)
			return err
		})
	}
	_, err := s.DB.Exec(ctx, "DELETE FROM sessions WHERE token_hash=$1", hash)
	return err
}

func localNext(p core.Policy) any {
	if next := p.Next(time.Now()); next != nil {
		return sqlite.Timestamp(*next)
	}
	return nil
}

func (s *Store) CreateProject(ctx context.Context, name string, p core.Policy) (id int64, err error) {
	if s.Local != nil {
		err = s.Local.Write(ctx, func(tx *sql.Tx) error {
			return tx.QueryRowContext(ctx, "INSERT INTO projects(name,policy,next_run,created_at) VALUES(?,?,?,?) RETURNING id", name, string(core.JSON(p)), localNext(p), sqlite.Timestamp(time.Now())).Scan(&id)
		})
		return
	}
	err = s.DB.QueryRow(ctx, "INSERT INTO projects(name,policy,next_run) VALUES($1,$2,$3) RETURNING id", name, core.JSON(p), p.Next(time.Now())).Scan(&id)
	return
}

func (s *Store) UpdateProject(ctx context.Context, id int64, name string, p core.Policy) error {
	if s.Local != nil {
		return s.Local.Write(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, "UPDATE projects SET name=?,policy=?,next_run=? WHERE id=?", name, string(core.JSON(p)), localNext(p), id)
			return err
		})
	}
	_, err := s.DB.Exec(ctx, "UPDATE projects SET name=$2,policy=$3,next_run=$4 WHERE id=$1", id, name, core.JSON(p), p.Next(time.Now()))
	return err
}

func (s *Store) AddRoots(ctx context.Context, project int64, names []string) (count int64, err error) {
	if s.Local != nil {
		err = s.Local.Write(ctx, func(tx *sql.Tx) error {
			for _, name := range core.Unique(names) {
				tag, err := tx.ExecContext(ctx, "INSERT INTO roots(project_id,name,created_at) VALUES(?,?,?) ON CONFLICT(project_id,name) DO UPDATE SET enabled=1", project, name, sqlite.Timestamp(time.Now()))
				if err != nil {
					return err
				}
				n, err := tag.RowsAffected()
				if err != nil {
					return err
				}
				count += n
			}
			return nil
		})
		return
	}
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	for _, name := range core.Unique(names) {
		tag, err := tx.Exec(ctx, "INSERT INTO roots(project_id,name) VALUES($1,$2) ON CONFLICT(project_id,name) DO UPDATE SET enabled=true", project, name)
		if err != nil {
			return 0, err
		}
		count += tag.RowsAffected()
	}
	err = tx.Commit(ctx)
	return
}

func (s *Store) SetRootEnabled(ctx context.Context, id int64, enabled bool) (count int64, err error) {
	if s.Local != nil {
		err = s.Local.Write(ctx, func(tx *sql.Tx) error {
			tag, e := tx.ExecContext(ctx, "UPDATE roots SET enabled=? WHERE id=?", enabled, id)
			if e != nil {
				return e
			}
			count, e = tag.RowsAffected()
			return e
		})
		return
	}
	tag, err := s.DB.Exec(ctx, "UPDATE roots SET enabled=$2 WHERE id=$1", id, enabled)
	return tag.RowsAffected(), err
}

func (s *Store) CreateUser(ctx context.Context, name, hash, role string) error {
	if s.Local != nil {
		return s.Local.Write(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, "INSERT INTO users(username,password_hash,role,created_at) VALUES(?,?,?,?)", name, hash, role, sqlite.Timestamp(time.Now()))
			return err
		})
	}
	_, err := s.DB.Exec(ctx, "INSERT INTO users(username,password_hash,role) VALUES($1,$2,$3)", name, hash, role)
	return err
}

func (s *Store) UpdateUser(ctx context.Context, id int64, hash, role string) error {
	if s.Local != nil {
		return s.Local.Write(ctx, func(tx *sql.Tx) error {
			tag, err := tx.ExecContext(ctx, "UPDATE users SET role=?,password_hash=CASE WHEN ?='' THEN password_hash ELSE ? END WHERE id=?", role, hash, hash, id)
			if err != nil {
				return err
			}
			count, err := tag.RowsAffected()
			if err != nil {
				return err
			}
			if count == 0 {
				return ErrUserNotFound
			}
			_, err = tx.ExecContext(ctx, "DELETE FROM sessions WHERE user_id=?", id)
			return err
		})
	}
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	tag, err := tx.Exec(ctx, "UPDATE users SET role=$2,password_hash=CASE WHEN $3='' THEN password_hash ELSE $3 END WHERE id=$1", id, role, hash)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrUserNotFound
	}
	if _, err = tx.Exec(ctx, "DELETE FROM sessions WHERE user_id=$1", id); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
