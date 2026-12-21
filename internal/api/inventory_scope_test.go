package api

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"easm/internal/core"
	"easm/internal/testutil"
)

func TestUnifiedInventoryScope(t *testing.T) {
	s := testutil.DB(t)
	ctx := context.Background()
	pid, r1 := testutil.Project(t, s)
	insert := func(sql string, args ...any) int64 {
		t.Helper()
		var id int64
		if e := testutil.QueryRow(ctx, s, sql, args...).Scan(&id); e != nil {
			t.Fatal(e)
		}
		return id
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, e := testutil.Exec(ctx, s, sql, args...); e != nil {
			t.Fatal(e)
		}
	}
	r2 := insert(`INSERT INTO roots(project_id,name,created_at) VALUES($1,'second.test',1) RETURNING id`, pid)
	p2 := insert(`INSERT INTO projects(name,policy,created_at) VALUES('second project','{}',1) RETURNING id`)
	r3 := insert(`INSERT INTO roots(project_id,name,created_at) VALUES($1,'example.com',1) RETURNING id`, p2)
	scan, e := s.StartScan(ctx, pid, "test")
	if e != nil {
		t.Fatal(e)
	}
	scan2, e := s.StartScan(ctx, p2, "test")
	if e != nil {
		t.Fatal(e)
	}
	job := func(scan, root int64) int64 {
		return insert(`SELECT id FROM jobs WHERE scan_id=$1 AND root_id=$2 ORDER BY id LIMIT 1`, scan, root)
	}
	j1, j2, j3 := job(scan, r1), job(scan, r2), job(scan2, r3)
	asset := func(p int64, kind, key string, data any) int64 {
		return insert(`INSERT INTO assets(project_id,kind,key,data,fingerprint,first_seen,last_seen) VALUES($1,$2,$3,$4,'test',1,1) RETURNING id`, p, kind, key, core.JSON(data))
	}
	obs := func(a, r, j int64, data any) {
		exec(`INSERT INTO observations(asset_id,root_id,job_id,source,data,observed_at) VALUES($1,$2,$3,'fixture',$4,1)`, a, r, j, core.JSON(data))
	}
	edge := func(a, b, r, j, p int64, kind string) {
		exec(`INSERT INTO relations(project_id,root_id,from_asset,to_asset,type,job_id,first_seen,last_seen) VALUES($1,$2,$3,$4,$5,$6,1,1)`, p, r, a, b, kind, j)
	}
	ip := asset(pid, "ip", "1.1.1.1", map[string]any{})
	obs(ip, r1, j1, map[string]any{})
	obs(ip, r2, j2, map[string]any{})
	web := asset(pid, "web", "https://shared.test", map[string]any{})
	webData := func(ip string, status int, tech string) any {
		return map[string]any{"backends": []any{map[string]any{"ip": ip, "status_code": status, "tech": []string{tech}}}}
	}
	obs(web, r1, j1, webData("1.1.1.1", 200, "nginx"))
	obs(web, r2, j2, webData("2.2.2.2", 503, "React"))
	cert := asset(pid, "certificate", "shared-cert", map[string]any{})
	obs(cert, r1, j1, map[string]any{"subject_cn": "first evidence"})
	obs(cert, r2, j2, map[string]any{"subject_cn": "second evidence"})
	edge(web, cert, r1, j1, pid, "presents")
	edge(web, cert, r2, j2, pid, "presents")
	tls := asset(pid, "tls", "shared.test:443@1.1.1.1", map[string]any{})
	obs(tls, r1, j1, map[string]any{"host": "shared.test", "port": 443, "ip": "1.1.1.1", "tls_version": "TLSv1.2"})
	obs(tls, r2, j2, map[string]any{"host": "shared.test", "port": 443, "ip": "1.1.1.1", "tls_version": "TLSv1.3"})
	orphan := asset(pid, "domain", "orphan.example.com", map[string]any{})
	port := asset(pid, "endpoint", "1.1.1.1:443", map[string]any{"port": 443})
	obs(port, r1, j1, map[string]any{"port": 443})
	svc := asset(pid, "service", "1.1.1.1:443", map[string]any{"name": "https"})
	obs(svc, r1, j1, map[string]any{"name": "https"})
	foreign := asset(p2, "service", "1.1.1.1:443", map[string]any{"name": "foreign"})
	obs(foreign, r3, j3, map[string]any{"name": "foreign"})
	// A path cannot be composed from two different roots, even in all-roots mode.
	domain := asset(pid, "domain", "second.test", map[string]any{})
	edge(domain, ip, r2, j2, pid, "resolves_to")
	edge(ip, port, r1, j1, pid, "exposes")
	uid := insert(`INSERT INTO users(username,password_hash,role,created_at) VALUES('scope-member','unused','member',1) RETURNING id`)
	exec(`INSERT INTO sessions(token_hash,user_id,expires_at) VALUES($1,$2,(unixepoch()+3600)*1000000)`, core.Hash([]byte("scope-session")), uid)
	app := (&Server{Store: s, DataDir: t.TempDir(), WebDir: t.TempDir()}).Handler()
	request := func(method, path string, body any) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, bytes.NewReader(core.JSON(body)))
		r.AddCookie(&http.Cookie{Name: "easm_session", Value: "scope-session"})
		r.Header.Set("X-EASM-Request", "1")
		w := httptest.NewRecorder()
		app.ServeHTTP(w, r)
		return w
	}
	get := func(path string) map[string]any {
		t.Helper()
		w := request("GET", path, nil)
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
		var m map[string]any
		if e := json.Unmarshal(w.Body.Bytes(), &m); e != nil {
			t.Fatal(e)
		}
		return m
	}
	base := fmt.Sprintf("/api/inventory?project_id=%d&", pid)
	for _, tc := range []struct {
		url   string
		total float64
	}{
		{base + "kind=ip", 1}, {base + "kind=certificate", 1}, {base + "kind=ports", 1},
		{"/api/inventory?kind=ports", 2}, {base + "kind=domain&association=unlinked", 1},
		{base + "kind=domain&association=linked", 1}, {base + "kind=ports&service=foreign", 0},
		{base + "kind=web&http_status=503&tech=React", 1}, {base + "kind=web&http_status=200&tech=React", 0},
		{fmt.Sprintf("/api/roots/%d/inventory?kind=web&http_status=503", r1), 0},
	} {
		if m := get(tc.url); m["total"] != tc.total {
			t.Fatal(tc, m)
		}
	}
	summary := get(base + "view=summary")
	groups := map[string]float64{}
	for _, v := range summary["groups"].([]any) {
		g := v.(map[string]any)
		groups[g["kind"].(string)] = g["total"].(float64)
	}
	if groups["ip"] != 1 || groups["ports"] != 1 || groups["certificate"] != 1 {
		t.Fatal("summary double counts roots", groups)
	}
	ipRow := get(base + "kind=ip")["rows"].([]any)[0].(map[string]any)
	if len(ipRow["roots"].([]any)) != 2 {
		t.Fatal("shared roots lost", ipRow)
	}
	webDetail := get(fmt.Sprintf("/api/inventory/%d?project_id=%d", web, pid))
	backends := webDetail["asset"].(map[string]any)["data"].(map[string]any)["backends"].([]any)
	if len(backends) != 2 || backends[0].(map[string]any)["root_id"] == backends[1].(map[string]any)["root_id"] {
		t.Fatal("backend provenance lost", backends)
	}
	if len(webDetail["observations"].([]any)) != 2 {
		t.Fatal("global history missing", webDetail)
	}
	certLinks := get(fmt.Sprintf("/api/inventory/%d/links?kind=certificate&project_id=%d", web, pid))["rows"].([]any)
	if len(certLinks) != 2 {
		t.Fatal("certificate evidence missing", certLinks)
	}
	for _, v := range certLinks {
		row := v.(map[string]any)
		want := "first evidence"
		if row["evidence_root_id"] == float64(r2) {
			want = "second evidence"
		}
		if row["data"].(map[string]any)["subject_cn"] != want {
			t.Fatal("relationship attributes mixed across roots", row)
		}
	}
	tlsLinks := get(fmt.Sprintf("/api/inventory/%d/links?kind=tls&project_id=%d", web, pid))["rows"].([]any)
	if len(tlsLinks) != 1 || tlsLinks[0].(map[string]any)["data"].(map[string]any)["tls_version"] != "TLSv1.2" {
		t.Fatal("TLS did not match the same root/backend", tlsLinks)
	}
	get(fmt.Sprintf("/api/inventory/%d?project_id=%d", orphan, pid))
	links := get(fmt.Sprintf("/api/inventory/%d/links?project_id=%d", port, pid))
	for _, v := range links["rows"].([]any) {
		if v.(map[string]any)["relation_type"] == "resolves_via_ip" {
			t.Fatal("cross-root synthetic path", v)
		}
	}
	portRow := get(base + "kind=ports")["rows"].([]any)[0].(map[string]any)
	if _, ok := portRow["related"].(map[string]any)["domain"]; ok {
		t.Fatal("cross-root neighbor", portRow)
	}
	for _, suffix := range []string{"", "/reviews", "/links", "/screenshots/missing"} {
		if w := request("GET", fmt.Sprintf("/api/inventory/%d%s?project_id=%d", foreign, suffix, pid), nil); w.Code != 404 {
			t.Fatal("project scope leak", suffix, w.Code)
		}
	}
	for _, url := range []string{"/api/inventory?kind=ip&project_id=-1", "/api/inventory?kind=ip&association=bad", "/api/inventory/export?kind=ip&project_id=abc"} {
		if w := request("GET", url, nil); w.Code != 400 {
			t.Fatal("invalid scope", url, w.Code)
		}
	}
	w := request("GET", fmt.Sprintf("/api/inventory/export?project_id=%d&kind=ports", pid), nil)
	rows, e := csv.NewReader(strings.NewReader(strings.TrimPrefix(w.Body.String(), "\ufeff"))).ReadAll()
	if e != nil || w.Code != 200 || len(rows) != 2 || strings.Contains(w.Body.String(), "foreign") || !strings.Contains(w.Body.String(), "project_id") {
		t.Fatal("export scope", w.Code, w.Body.String(), e)
	}
	bulk := fmt.Sprintf("/api/inventory/reviews?project_id=%d", pid)
	if w := request("PUT", bulk, map[string]any{"ids": []int64{orphan, foreign}, "status": "confirmed"}); w.Code != 404 {
		t.Fatal("cross-project batch", w.Code, w.Body.String())
	}
	if testutil.Count(t, s, "SELECT count(*) FROM asset_reviews") != 0 {
		t.Fatal("batch not atomic")
	}
	if w := request("PUT", bulk, map[string]any{"ids": []int64{orphan, web}, "status": "confirmed", "note": "scope review"}); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if get(fmt.Sprintf("/api/inventory/%d/reviews?project_id=%d", orphan, pid))["rows"].([]any)[0].(map[string]any)["note"] != "scope review" {
		t.Fatal("missing audit")
	}
	if w := request("PUT", fmt.Sprintf("/api/assets/%d/inactive", orphan), map[string]any{"reason": "manually verified"}); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if m := get(base + "kind=domain&association=unlinked&activity=inactive"); m["total"] != float64(1) {
		t.Fatal("inactive filter", m)
	}
	get(fmt.Sprintf("/api/inventory/changes?project_id=%d", pid))
}
