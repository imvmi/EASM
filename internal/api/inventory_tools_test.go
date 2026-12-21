package api

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"easm/internal/core"
	"easm/internal/testutil"
)

func TestInventoryFiltersExportReviewAuditAndScreenshots(t *testing.T) {
	s := testutil.DB(t)
	ctx := context.Background()
	pid, root := testutil.Project(t, s)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, e := testutil.Exec(ctx, s, query, args...); e != nil {
			t.Fatal(e)
		}
	}
	insert := func(query string, args ...any) int64 {
		t.Helper()
		var n int64
		if e := testutil.QueryRow(ctx, s, query, args...).Scan(&n); e != nil {
			t.Fatal(e)
		}
		return n
	}
	other := insert("INSERT INTO roots(project_id,name,created_at) VALUES($1,'other.test',1) RETURNING id", pid)
	scan, e := s.StartScan(ctx, pid, "test")
	if e != nil {
		t.Fatal(e)
	}
	job := insert("SELECT id FROM jobs WHERE scan_id=$1 AND root_id=$2 ORDER BY id LIMIT 1", scan, root)
	otherJob := insert("SELECT id FROM jobs WHERE scan_id=$1 AND root_id=$2 ORDER BY id LIMIT 1", scan, other)
	uid := insert("INSERT INTO users(username,password_hash,role,created_at) VALUES('reviewer','unused','member',1) RETURNING id")
	exec("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES($1,$2,(unixepoch()+3600)*1000000)", core.Hash([]byte("inventory-session")), uid)
	asset := func(kind, key string, data any, r, j int64) int64 {
		t.Helper()
		a := insert("INSERT INTO assets(project_id,kind,key,data,fingerprint,first_seen,last_seen) VALUES($1,$2,$3,$4,'test',1,1) RETURNING id", pid, kind, key, core.JSON(data))
		exec("INSERT INTO observations(asset_id,job_id,root_id,source,data,observed_at) VALUES($1,$2,$3,'test',$4,1)", a, j, r, core.JSON(data))
		return a
	}
	web := asset("web", "https://www.example.com", map[string]any{"backends": []any{map[string]any{"ip": "1.1.1.1", "status_code": 200, "tech": []string{"React"}}, map[string]any{"ip": "2.2.2.2", "status_code": 404, "tech": []string{"nginx"}}}}, root, job)
	port := asset("endpoint", "1.1.1.1:443", map[string]any{"port": 443}, root, job)
	asset("service", "1.1.1.1:443", map[string]any{"name": "https"}, root, job)
	outside := asset("web", "https://other.test", map[string]any{}, other, otherJob)
	asset("certificate", "valid", map[string]any{"not_after": "2026-12-20T23:59:59Z"}, root, job)
	asset("certificate", "invalid", map[string]any{"not_after": "2026-02-31T00:00:00Z"}, root, job)
	for n := 0; n < 205; n++ {
		asset("domain", fmt.Sprintf("host-%03d.example.com", n), map[string]any{}, root, job)
	}
	dataDir := t.TempDir()
	app := (&Server{Store: s, DataDir: dataDir, WebDir: t.TempDir()}).Handler()
	request := func(method, path string, body any, auth bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, bytes.NewReader(core.JSON(body)))
		if auth {
			r.AddCookie(&http.Cookie{Name: "easm_session", Value: "inventory-session"})
		}
		r.Header.Set("X-EASM-Request", "1")
		w := httptest.NewRecorder()
		app.ServeHTTP(w, r)
		return w
	}
	get := func(path string) map[string]any {
		t.Helper()
		w := request("GET", path, nil, true)
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
		var m map[string]any
		if e := json.Unmarshal(w.Body.Bytes(), &m); e != nil {
			t.Fatal(e)
		}
		return m
	}
	base := fmt.Sprintf("/api/roots/%d/inventory", root)
	for _, test := range []struct {
		filter string
		total  float64
	}{
		{"kind=web&http_status=200&tech=React", 1}, {"kind=web&http_status=200&tech=nginx", 0},
		{"kind=web&http_status=404&tech=NGINX", 1}, {"kind=ports&port=443&service=https", 1},
		{"kind=ports&port=8443", 0}, {"kind=certificate&expires_from=2026-12-20&expires_to=2026-12-20", 1},
		{"kind=certificate&expires_to=2026-12-19", 0},
	} {
		if m := get(base + "?" + test.filter); m["total"] != test.total {
			t.Fatal(test, m)
		}
	}
	for _, f := range []string{"kind=ports&port=65536", "kind=web&http_status=99", "kind=domain&tech=nginx", "kind=certificate&expires_from=2026-02-31", "kind=certificate&expires_from=2027-01-01&expires_to=2026-01-01"} {
		for _, path := range []string{base + "?" + f, base + "/export?" + f} {
			if w := request("GET", path, nil, true); w.Code != 400 {
				t.Fatal("invalid filter", path, w.Code)
			}
		}
	}
	w := request("GET", base+"/export?kind=domain&size=1&page=9", nil, true)
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	csvRows, e := csv.NewReader(strings.NewReader(strings.TrimPrefix(w.Body.String(), "\ufeff"))).ReadAll()
	if e != nil || len(csvRows) != 206 {
		t.Fatal("export truncated", len(csvRows), e)
	}
	if w := request("GET", base+"/export?kind=web&http_status=200&tech=nginx", nil, true); strings.Contains(w.Body.String(), "https://") {
		t.Fatal("export filter mismatch", w.Body.String())
	}
	if w := request("GET", base+"/export?kind=web", nil, false); w.Code != 401 {
		t.Fatal("export auth", w.Code)
	}

	bulk := fmt.Sprintf("/api/roots/%d/reviews", root)
	for _, ids := range [][]int64{{web, outside}, {web, 99999999}} {
		if w := request("PUT", bulk, map[string]any{"ids": ids, "status": "confirmed"}, true); w.Code != 404 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	if testutil.Count(t, s, "SELECT count(*) FROM asset_reviews") != 0 || testutil.Count(t, s, "SELECT count(*) FROM asset_review_history") != 0 {
		t.Fatal("invalid batch partially committed")
	}
	if w := request("PUT", bulk, map[string]any{"ids": []int64{web, web}, "status": "confirmed"}, true); w.Code != 400 {
		t.Fatal("duplicate batch")
	}
	if w := request("PUT", bulk, map[string]any{"ids": []int64{web, port}, "status": "dependency", "note": "=external"}, true); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := request("GET", base+"/export?kind=web&review=dependency", nil, true); !strings.Contains(w.Body.String(), "'=external") {
		t.Fatal("CSV formula not escaped", w.Body.String())
	}
	// Concurrent edits must form a serial audit chain, with no lost before-state.
	var wg sync.WaitGroup
	responses := make(chan *httptest.ResponseRecorder, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			responses <- request("PUT", fmt.Sprintf("/api/assets/%d/review", web), map[string]any{"status": "confirmed", "note": fmt.Sprint(i)}, true)
		}(i)
	}
	wg.Wait()
	close(responses)
	for w := range responses {
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	history := get(fmt.Sprintf("%s/%d/reviews", base, web))["rows"].([]any)
	if len(history) != 9 {
		t.Fatal("missing audit", len(history))
	}
	for i := 0; i < len(history)-1; i++ {
		a, b := history[i].(map[string]any), history[i+1].(map[string]any)
		if a["before_status"] != b["status"] || a["before_note"] != b["note"] {
			t.Fatal("audit chain broken", a, b)
		}
	}
	if first := history[len(history)-1].(map[string]any); first["before_status"] != "unreviewed" || first["username"] != "reviewer" {
		t.Fatal(first)
	}
	exec("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<51) INSERT INTO asset_review_history(asset_id,before_status,before_note,status,note,updated_by,updated_at) SELECT $1,'confirmed','','confirmed','',$2,1 FROM n", web, uid)
	page := get(fmt.Sprintf("%s/%d/reviews", base, web))
	if len(page["rows"].([]any)) != 50 || page["has_more"] != true {
		t.Fatal("audit page", page)
	}
	last := page["rows"].([]any)[49].(map[string]any)["id"]
	if p := get(fmt.Sprintf("%s/%d/reviews?before=%.0f", base, web, last)); len(p["rows"].([]any)) != 10 || p["has_more"] != false {
		t.Fatal("audit last page", p)
	}
	if w := request("GET", fmt.Sprintf("%s/%d/reviews", base, outside), nil, true); w.Code != 404 {
		t.Fatal("audit scope leaked")
	}

	path := "runs/1/1/1/screenshot-" + strings.Repeat("a", 64) + ".png"
	full := filepath.Join(dataDir, path)
	if e := os.MkdirAll(filepath.Dir(full), 0700); e != nil {
		t.Fatal(e)
	}
	image := []byte("\x89PNG\r\n\x1a\nfixture")
	if e := os.WriteFile(full, image, 0600); e != nil {
		t.Fatal(e)
	}
	shot := map[string]any{"id": "test-shot", "path": path, "ip": "1.1.1.1"}
	exec("UPDATE observations SET data=json_set(data,'$.screenshots',json($2)) WHERE asset_id=$1", web, core.JSON([]any{shot}))
	shotURL := fmt.Sprintf("%s/%d/screenshots/test-shot", base, web)
	if w := request("GET", shotURL, nil, true); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), image) || w.Header().Get("Content-Type") != "image/png" {
		t.Fatal("image response", w.Code, w.Body.String())
	}
	globalShotURL := fmt.Sprintf("/api/inventory/%d/screenshots/test-shot?project_id=%d", web, pid)
	if w := request("GET", globalShotURL, nil, true); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), image) {
		t.Fatal("global image response", w.Code, w.Body.String())
	}
	if w := request("GET", shotURL, nil, false); w.Code != 401 {
		t.Fatal("image auth")
	}
	if w := request("GET", fmt.Sprintf("/api/roots/%d/inventory/%d/screenshots/test-shot", other, web), nil, true); w.Code != 404 {
		t.Fatal("image root scope")
	}
	if e := os.Remove(full); e != nil {
		t.Fatal(e)
	}
	if w := request("GET", shotURL, nil, true); w.Code != 410 {
		t.Fatal("expired image", w.Code)
	}
	if w := request("GET", globalShotURL, nil, true); w.Code != 410 {
		t.Fatal("expired global image", w.Code)
	}
	shot["path"] = "../secret.png"
	exec("UPDATE observations SET data=json_set(data,'$.screenshots',json($2)) WHERE asset_id=$1", web, core.JSON([]any{shot}))
	if w := request("GET", shotURL, nil, true); w.Code != 404 {
		t.Fatal("image traversal accepted")
	}
}
