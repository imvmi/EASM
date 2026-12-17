package store

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

var ErrAlreadyInitialized = errors.New("administrator already configured")

func (s *Store) SetupRequired(ctx context.Context) (bool, error) {
	if s.Local != nil {
		var exists bool
		err := s.Local.Reader.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM users)").Scan(&exists)
		return !exists, err
	}
	var exists bool
	err := s.DB.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM users)").Scan(&exists)
	return !exists, err
}

func ValidateAdmin(username, password string) error {
	if username == "" || username != strings.TrimSpace(username) || len(username) > 100 {
		return fmt.Errorf("username must contain 1–100 bytes without surrounding whitespace")
	}
	if len(password) < 12 || len(password) > 72 {
		return fmt.Errorf("password must contain 12–72 bytes")
	}
	return nil
}

// InitializeAdmin is an atomic, one-time operation shared by browser setup and
// environment-based unattended deployment.
func (s *Store) InitializeAdmin(ctx context.Context, username, password string) error {
	if s.Local != nil {
		return s.localInitializeAdmin(ctx, username, password)
	}
	if err := ValidateAdmin(username, password); err != nil {
		return err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, "LOCK TABLE users IN EXCLUSIVE MODE"); err != nil {
		return err
	}
	var exists bool
	if err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM users)").Scan(&exists); err != nil {
		return err
	}
	if exists {
		return ErrAlreadyInitialized
	}
	if _, err = tx.Exec(ctx, "INSERT INTO users(username,password_hash,role) VALUES($1,$2,'admin')", username, string(hash)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
