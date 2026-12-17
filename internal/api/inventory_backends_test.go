package api

import (
	"context"
	"testing"

	"easm/internal/store"
	"easm/internal/testutil"
)

func inventoryBackends(t *testing.T, check func(*testing.T, *store.Store)) {
	t.Helper()
	t.Run("sqlite", func(t *testing.T) {
		s, err := store.OpenLocal(context.Background(), t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		check(t, s)
	})
	t.Run("postgres", func(t *testing.T) { check(t, testutil.DB(t)) })
}
