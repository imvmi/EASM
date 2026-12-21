package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"easm/internal/core"
	"easm/internal/testutil"
)

func TestKnownDomainImportScopePreviewAndLifecycle(t *testing.T) {
	s := testutil.DB(t)
	ctx := context.Background()
	pid, root := testutil.Project(t, s)
	insert := func(q string, args ...any) int64 {
		t.Helper()
		var id int64
		if e := testutil.QueryRow(ctx, s, q, args...).Scan(&id); e != nil {
			t.Fatal(e)
		}
		return id
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, e := testutil.Exec(ctx, s, q, args...); e != nil {
			t.Fatal(e)
		}
	}
	uid := insert("INSERT INTO users(username,password_hash,role,created_at) VALUES('seed-member','unused','member',1) RETURNING id")
	exec("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES($1,$2,(unixepoch()+3600)*1000000)", core.Hash([]byte("seed-session")), uid)
	nested := insert("INSERT INTO roots(project_id,name,created_at) VALUES($1,'ops.example.com',1) RETURNING id", pid)
	exec("INSERT INTO roots(project_id,name,enabled,created_at) VALUES($1,'disabled.example.com',false,1)", pid)
	otherProject := insert("INSERT INTO projects(name,policy,created_at) VALUES('other',$1,1) RETURNING id", core.JSON(core.DefaultPolicy()))
	otherRoot := insert("INSERT INTO roots(project_id,name,created_at) VALUES($1,'example.com',1) RETURNING id", otherProject)
	exec("INSERT INTO assets(project_id,kind,key,data,fingerprint,first_seen,last_seen) VALUES($1,'domain','admin.example.com','{}','old',1,1)", pid)
	app := (&Server{Store: s, WebDir: t.TempDir()}).Handler()
	base := fmt.Sprintf("/api/projects/%d/known-domains", pid)
	call := func(method, path string, body any, auth, csrf bool) *httptest.ResponseRecorder {
		t.Helper()
		var b []byte
		if body != nil {
			b = core.JSON(body)
		}
		r := httptest.NewRequest(method, path, bytes.NewReader(b))
		if auth {
			r.AddCookie(&http.Cookie{Name: "easm_session", Value: "seed-session"})
		}
		if csrf {
			r.Header.Set("X-EASM-Request", "1")
		}
		w := httptest.NewRecorder()
		app.ServeHTTP(w, r)
		return w
	}
	get := func(method, path string, body any) map[string]any {
		t.Helper()
		w := call(method, path, body, true, true)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		out := map[string]any{}
		if e := json.Unmarshal(w.Body.Bytes(), &out); e != nil {
			t.Fatal(e)
		}
		return out
	}
	for _, tc := range []struct {
		auth, csrf bool
		status     int
	}{{false, true, 401}, {true, false, 403}} {
		if w := call("POST", base+"/preview", map[string]any{"domains": []string{"admin.example.com"}}, tc.auth, tc.csrf); w.Code != tc.status {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	input := map[string]any{"domains": []string{"ADMIN.example.com.", "admin.example.com", "api.ops.example.com", "bad url", "https://example.com", "example.com.evil.test", "x.disabled.example.com", "api.例子.example.com"}, "root_id": 0}
	preview := get("POST", base+"/preview", input)
	if preview["accepted"] != float64(3) {
		t.Fatal(preview)
	}
	rows := preview["rows"].([]any)
	for i, want := range []string{"new", "duplicate", "new", "invalid", "invalid", "unmatched", "root_disabled", "new"} {
		if rows[i].(map[string]any)["status"] != want {
			t.Fatal(i, rows[i])
		}
	}
	if rows[2].(map[string]any)["root_id"] != float64(nested) || rows[0].(map[string]any)["asset_exists"] != true {
		t.Fatal(rows)
	}
	input["token"] = preview["token"]
	input["note"] = "人工核查"
	input["immediate"] = true
	result := get("POST", base, input)
	scan := int64(result["scan_id"].(float64))
	if scan == 0 || result["count"] != float64(3) {
		t.Fatal(result)
	}
	ids := result["ids"].([]any)
	seed := int64(ids[0].(float64))
	if n := testutil.Count(t, s, "SELECT count(*) FROM assets WHERE project_id=$1", pid); n != 1 {
		t.Fatal("import manufactured assets", n)
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM jobs WHERE scan_id=$1", scan); n != 2*len(core.Stages) {
		t.Fatal("targeted scan expanded roots", n)
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM scan_known_domains WHERE scan_id=$1", scan); n != 3 {
		t.Fatal(n)
	}
	var targeted bool
	if e := s.ReadRow(ctx, "SELECT targeted FROM scans WHERE id=$1", scan).Scan(&targeted); e != nil || !targeted {
		t.Fatal(targeted, e)
	}
	// Active batch remains an immutable snapshot. New import succeeds with a clear scan conflict.
	input2 := map[string]any{"domains": []string{"new.example.com"}, "immediate": true}
	p2 := get("POST", base+"/preview", input2)
	input2["token"] = p2["token"]
	r2 := get("POST", base, input2)
	if r2["scan_id"] != float64(0) || r2["scan_error"] == "" {
		t.Fatal(r2)
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM scan_known_domains WHERE scan_id=$1", scan); n != 3 {
		t.Fatal("running snapshot mutated", n)
	}
	// Management edits and disabled state affect later scans, not the current job.
	get("PUT", fmt.Sprintf("%s/%d", base, seed), map[string]any{"enabled": false, "note": "停用后备注"})
	j, e := s.Claim(ctx, "seed-worker")
	if e != nil || j == nil || !j.Targeted {
		t.Fatal(j, e)
	}
	if j.RootID != root || len(j.KnownDomains) != 2 {
		t.Fatal(j)
	}
	for _, k := range j.KnownDomains {
		if k.ID == seed && k.Note != "人工核查" {
			t.Fatal("snapshot metadata changed", k)
		}
	}
	if e = s.Finish(ctx, *j, core.Result{}, nil); e != nil {
		t.Fatal(e)
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM baselines WHERE root_id=$1", root); n != 0 {
		t.Fatal("partial-target scan established full root baseline")
	}
	listed := get("GET", base+"?q=admin&page=1&size=20", nil)
	if listed["total"] != float64(1) {
		t.Fatal(listed)
	}
	row := listed["rows"].([]any)[0].(map[string]any)
	if row["enabled"] != false || row["created_by_name"] != "seed-member" || row["last_scan_id"] != float64(scan) {
		t.Fatal(row)
	}
	if w := call("POST", base+"/preview", map[string]any{"domains": []string{"x.example.com"}, "root_id": otherRoot}, true, true); w.Code != 400 {
		t.Fatal(w.Code)
	}
	if w := call("PUT", fmt.Sprintf("/api/projects/%d/known-domains/%d", otherProject, seed), map[string]any{"enabled": true}, true, true); w.Code != 404 {
		t.Fatal(w.Code)
	}
	// Re-import is explicitly previewed as reenable; duplicate import is idempotent.
	p3 := get("POST", base+"/preview", map[string]any{"domains": []string{"admin.example.com"}})
	if p3["rows"].([]any)[0].(map[string]any)["status"] != "reenable" {
		t.Fatal(p3)
	}
	get("POST", base, map[string]any{"domains": []string{"admin.example.com"}, "token": p3["token"]})
	p4 := get("POST", base+"/preview", map[string]any{"domains": []string{"admin.example.com"}})
	if p4["rows"].([]any)[0].(map[string]any)["status"] != "existing" {
		t.Fatal(p4)
	}
	get("POST", base, map[string]any{"domains": []string{"admin.example.com"}, "token": p4["token"], "note": "不得覆盖原备注"})
	if n := testutil.Count(t, s, "SELECT count(*) FROM known_domains WHERE project_id=$1 AND name='admin.example.com' AND note='停用后备注'", pid); n != 1 {
		t.Fatal(n)
	}
	// A preview is not authority to import into a root disabled since preview.
	p5 := get("POST", base+"/preview", map[string]any{"domains": []string{"changed.example.com"}, "root_id": root})
	exec("UPDATE roots SET enabled=false WHERE id=$1", root)
	if w := call("POST", base, map[string]any{"domains": []string{"changed.example.com"}, "root_id": root, "token": p5["token"]}, true, true); w.Code != 409 {
		t.Fatal(w.Code, w.Body.String())
	}
	exec("UPDATE roots SET enabled=true WHERE id=$1", root)
	if e = s.Cancel(ctx, scan); e != nil {
		t.Fatal(e)
	}
	if w := call("POST", fmt.Sprintf("/api/projects/%d/known-domains/scan", otherProject), map[string]any{"ids": []int64{seed}}, true, true); w.Code != 400 {
		t.Fatal(w.Code, w.Body.String())
	}
	get("PUT", fmt.Sprintf("%s/%d", base, seed), map[string]any{"enabled": false})
	full, e := s.StartScan(ctx, pid, "schedule")
	if e != nil {
		t.Fatal(e)
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM scan_known_domains WHERE scan_id=$1", full); n != 3 {
		t.Fatal("enabled seeds missing from scheduled scan", n)
	}
	if n := testutil.Count(t, s, "SELECT count(*) FROM scan_known_domains WHERE scan_id=$1 AND seed_id=$2", full, seed); n != 0 {
		t.Fatal("disabled seed injected")
	}
}
