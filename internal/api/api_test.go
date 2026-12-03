package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"easm/internal/core"
	"easm/internal/testutil"
	"golang.org/x/crypto/bcrypt"
)

func TestAPIAuthenticationProjectWorkflowAndRoles(t *testing.T) {
	db := testutil.DB(t)
	ctx := context.Background()
	h, _ := bcrypt.GenerateFromPassword([]byte("integration-password"), bcrypt.MinCost)
	db.DB.Exec(ctx, "INSERT INTO users(username,password_hash,role) VALUES('admin',$1,'admin'),('member',$1,'member')", string(h))
	db.AddDictionary(ctx, "test", []byte("www\napi\n"), "fixture")
	s := &Server{Store: db, WebDir: t.TempDir(), DataDir: t.TempDir()}
	handler := s.Handler()
	call := func(method, path string, body any, cookie *http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, bytes.NewReader(core.JSON(body)))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-EASM-Request", "1")
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	if w := call("GET", "/api/projects", nil, nil); w.Code != 401 {
		t.Fatal(w.Code)
	}
	login := func(name string) *http.Cookie {
		w := call("POST", "/api/login", map[string]string{"username": name, "password": "integration-password"}, nil)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		return w.Result().Cookies()[0]
	}
	admin := login("admin")
	member := login("member")
	if w := call("PUT", "/api/source-config", core.SourceConfig{Sources: []string{"crtsh"}}, member); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := call("PUT", "/api/source-config", core.SourceConfig{Resolvers: []string{"invalid:53"}}, admin); w.Code != 400 {
		t.Fatal(w.Code)
	}
	if w := call("PUT", "/api/source-config", core.SourceConfig{Sources: []string{"crtsh"}, Resolvers: []string{"1.1.1.1"}}, admin); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := call("GET", "/api/users", nil, member); w.Code != 403 {
		t.Fatal("member can read users", w.Code)
	}
	if w := call("POST", "/api/dictionaries", map[string]string{"name": "x", "content": "www"}, member); w.Code != 403 {
		t.Fatal(w.Code)
	}
	p := core.DefaultPolicy()
	p.Schedule = "manual"
	w := call("POST", "/api/projects", map[string]any{"name": "Example", "policy": p}, admin)
	if w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	var created map[string]int64
	json.Unmarshal(w.Body.Bytes(), &created)
	pid := created["id"]
	rootPath := "/api/projects/" + strings.TrimSpace(string(core.JSON(pid))) + "/roots"
	w = call("POST", rootPath, map[string]any{"domains": []string{"Example.COM.", "example.com"}}, admin)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if testutil.Count(t, db, "SELECT count(*) FROM roots") != 1 {
		t.Fatal("roots not normalized")
	}
	w = call("POST", rootPath, map[string]any{"domains": []string{"ok.example.com", "https://invalid.example.com"}}, admin)
	if w.Code != 400 || testutil.Count(t, db, "SELECT count(*) FROM roots") != 1 {
		t.Fatal("root import is not atomic")
	}
	p.AllowPrivate = true
	w = call("POST", "/api/projects", map[string]any{"name": "Private", "policy": p}, member)
	if w.Code != 403 {
		t.Fatal("member enabled private scans", w.Code)
	}
	for _, path := range []string{"/api/projects", "/api/assets", "/api/events?timezone=Asia%2FShanghai&date=2026-12-02", "/api/summary", "/api/scans", "/api/system", "/api/dictionaries"} {
		w = call("GET", path, nil, admin)
		if w.Code != 200 {
			t.Fatal(path, w.Code, w.Body.String())
		}
	}
	w = call("GET", "/api/events?timezone=invalid", nil, admin)
	if w.Code != 400 {
		t.Fatal(w.Code)
	}
	if _, e := db.StartScan(ctx, pid, "api-fixture"); e != nil {
		t.Fatal(e)
	}
	j, e := db.Claim(ctx, "api-fixture")
	if e != nil || j == nil {
		t.Fatal(j, e)
	}
	if e = db.Finish(ctx, *j, core.Result{Records: []core.Record{{Kind: "domain", Key: "www.example.com", Source: "fixture"}}}, nil); e != nil {
		t.Fatal(e)
	}
	var assetID int64
	if e = db.DB.QueryRow(ctx, "SELECT id FROM assets LIMIT 1").Scan(&assetID); e != nil {
		t.Fatal(e)
	}
	assetPath := "/api/assets/" + string(core.JSON(assetID))
	if w = call("GET", assetPath, nil, member); w.Code != 200 || !strings.Contains(w.Body.String(), "fixture") {
		t.Fatal(w.Code, w.Body.String())
	}
	if w = call("PUT", assetPath+"/inactive", map[string]string{"reason": "confirmed retired by inventory review"}, member); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if testutil.Count(t, db, "SELECT count(*) FROM assets WHERE inactive") != 1 {
		t.Fatal("inactive state not saved")
	}
	for _, path := range []string{"/api/assets?export=csv", "/api/events?export=csv&category=initial"} {
		w = call("GET", path, nil, admin)
		if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/csv") || !strings.Contains(w.Body.String(), "www.example.com") {
			t.Fatal(path, w.Code, w.Body.String())
		}
	}
	r := httptest.NewRequest("POST", "/api/logout", nil)
	r.AddCookie(admin)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("missing CSRF header accepted")
	}
	r = httptest.NewRequest("POST", "/api/logout", nil)
	r.AddCookie(admin)
	r.Header.Set("X-EASM-Request", "1")
	r.Header.Set("Origin", "https://evil.example")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("foreign origin accepted")
	}
	w = call("POST", "/api/logout", nil, admin)
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	if call("GET", "/api/me", nil, admin).Code != 401 {
		t.Fatal("logged-out token still valid")
	}
}
