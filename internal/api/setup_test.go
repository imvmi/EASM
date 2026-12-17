package api

import (
	"bytes"
	"context"
	"fmt"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"easm/internal/core"
	"easm/internal/testutil"
)

func TestFirstRunSetupIsAtomicAndCannotReplaceAdmin(t *testing.T) {
	db := testutil.DB(t)
	if err := db.Bootstrap(context.Background(), "admin", "", ""); err != nil {
		t.Fatal("embedded defaults failed", err)
	}
	if n := testutil.Count(t, db, "SELECT count(*) FROM dictionaries"); n != 1 {
		t.Fatal("default dictionary missing", n)
	}
	handler := (&Server{Store: db}).Handler()
	call := func(method, path string, body any) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, bytes.NewReader(core.JSON(body)))
		r.Header.Set("X-EASM-Request", "1")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	if w := call("GET", "/api/setup", nil); w.Code != 200 || !strings.Contains(w.Body.String(), `"required":true`) {
		t.Fatal("setup not offered", w.Code, w.Body.String())
	}
	if w := call("POST", "/api/setup", map[string]string{"username": "admin", "password": "short"}); w.Code != 400 {
		t.Fatal("weak password accepted", w.Code)
	}
	type outcome struct {
		name string
		code int
	}
	results := make(chan outcome, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			name := fmt.Sprintf("admin%d", i)
			w := call("POST", "/api/setup", map[string]string{"username": name, "password": "first-run-password"})
			results <- outcome{name, w.Code}
		}(i)
	}
	wg.Wait()
	close(results)
	winner := ""
	for result := range results {
		switch result.code {
		case 201:
			if winner != "" {
				t.Fatal("multiple administrators created")
			}
			winner = result.name
		case 409:
		default:
			t.Fatal("unexpected setup response", result.code)
		}
	}
	if winner == "" || testutil.Count(t, db, "SELECT count(*) FROM users") != 1 {
		t.Fatal("initialization not atomic")
	}
	if w := call("POST", "/api/login", map[string]string{"username": winner, "password": "first-run-password"}); w.Code != 200 || len(w.Result().Cookies()) != 1 {
		t.Fatal("new administrator cannot log in", w.Code, w.Body.String())
	}
	if w := call("POST", "/api/setup", map[string]string{"username": "replacement", "password": "different-password"}); w.Code != 409 {
		t.Fatal("setup could overwrite account", w.Code)
	}
	if w := call("GET", "/api/setup", nil); w.Code != 200 || !strings.Contains(w.Body.String(), `"required":false`) {
		t.Fatal("setup still offered", w.Body.String())
	}
}
