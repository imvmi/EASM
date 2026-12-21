package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

var ErrAlreadyInitialized = errors.New("administrator already configured")

func (s *Store) SetupRequired(ctx context.Context) (bool, error) {
	var exists bool
	err := s.Local.Reader.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM users)").Scan(&exists)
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
	return s.localInitializeAdmin(ctx, username, password)
}
