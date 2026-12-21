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

func TestRootAssetGraphEvidenceScopePaginationAndCycles(t *testing.T) {
	s := testutil.DB(t)
	ctx := context.Background()
	pid, root := testutil.Project(t, s)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, e := testutil.Exec(ctx, s, sql, args...); e != nil {
			t.Fatal(e)
		}
	}
	insert := func(sql string, args ...any) int64 {
		t.Helper()
		var id int64
		if e := testutil.QueryRow(ctx, s, sql, args...).Scan(&id); e != nil {
			t.Fatal(e)
		}
		return id
	}
	other := insert("INSERT INTO roots(project_id,name,created_at) VALUES($1,'other.test',1) RETURNING id", pid)
	empty := insert("INSERT INTO roots(project_id,name,enabled,created_at) VALUES($1,'empty.test',false,1) RETURNING id", pid)
	foreignPID := insert("INSERT INTO projects(name,policy,created_at) VALUES('foreign',$1,1) RETURNING id", core.JSON(core.DefaultPolicy()))
	foreignRoot := insert("INSERT INTO roots(project_id,name,created_at) VALUES($1,'example.com',1) RETURNING id", foreignPID)
	scan, e := s.StartScan(ctx, pid, "graph-test")
	if e != nil {
		t.Fatal(e)
	}
	job := insert("SELECT id FROM jobs WHERE scan_id=$1 AND root_id=$2 ORDER BY id LIMIT 1", scan, root)
	otherJob := insert("SELECT id FROM jobs WHERE scan_id=$1 AND root_id=$2 ORDER BY id LIMIT 1", scan, other)
	asset := func(project int64, kind, key string) int64 {
		return insert("INSERT INTO assets(project_id,kind,key,data,fingerprint,first_seen,last_seen) VALUES($1,$2,$3,'{}','fixture',1,1) RETURNING id", project, kind, key)
	}
	observe := func(a, j, r int64) {
		exec("INSERT INTO observations(asset_id,job_id,root_id,source,data,observed_at) VALUES($1,$2,$3,'fixture','{}',1)", a, j, r)
	}
	edge := func(from, to, r, j int64, kind string) int64 {
		return insert("INSERT INTO relations(project_id,root_id,from_asset,to_asset,type,job_id,first_seen,last_seen) VALUES($1,$2,$3,$4,$5,$6,1,1) RETURNING id", pid, r, from, to, kind, j)
	}
	domain := asset(pid, "domain", "www.example.com")
	otherDomain := asset(pid, "domain", "www.other.test")
	ip := asset(pid, "ip", "1.1.1.1")
	endpoint := asset(pid, "endpoint", "1.1.1.1:443")
	certificate := asset(pid, "certificate", "shared-certificate")
	candidate := asset(pid, "candidate", "outside.test")
	foreignAsset := asset(foreignPID, "domain", "foreign.example.com")
	orphan := asset(pid, "domain", "no-observation.example.com")
	observe(domain, job, root)
	observe(otherDomain, otherJob, other)
	observe(ip, job, root)
	observe(ip, otherJob, other)
	firstEdge := edge(domain, ip, root, job, "resolves_to")
	edge(otherDomain, ip, other, otherJob, "resolves_to")
	edge(ip, endpoint, root, job, "exposes")
	edge(domain, certificate, root, job, "presents")
	edge(certificate, domain, root, job, "names")       // A graph cycle must stay a single edge per expansion.
	edge(certificate, candidate, root, job, "names")    // Relation-only assets belong in the root inventory.
	edge(ip, otherDomain, other, otherJob, "hosts_web") // Never cross into another root through a shared IP.
	exec("UPDATE assets SET inactive=true WHERE id=$1", endpoint)
	exec("UPDATE assets SET data='{\"transport\":\"tcp\",\"port\":443}' WHERE id=$1", endpoint)
	uid := insert("INSERT INTO users(username,password_hash,role,created_at) VALUES('reader','unused','member',1) RETURNING id")
	exec("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES($1,$2,(unixepoch()+3600)*1000000)", core.Hash([]byte("graph-session")), uid)
	server := (&Server{Store: s, WebDir: t.TempDir()}).Handler()
	get := func(path string, authenticated bool) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest("GET", path, nil)
		if authenticated {
			req.AddCookie(&http.Cookie{Name: "easm_session", Value: "graph-session"})
		}
		w := httptest.NewRecorder()
		server.ServeHTTP(w, req)
		return w
	}
	decode := func(path string) map[string]any {
		t.Helper()
		w := get(path, true)
		if w.Code != 200 {
			t.Fatal(path, w.Code, w.Body.String())
		}
		var data map[string]any
		if e := json.Unmarshal(w.Body.Bytes(), &data); e != nil {
			t.Fatal(e)
		}
		return data
	}
	base := fmt.Sprintf("/api/roots/%d/asset-graph", root)
	if w := get(base, false); w.Code != 401 {
		t.Fatal("unauthenticated graph exposed", w.Code)
	}
	if w := get("/api/asset-roots", false); w.Code != 401 {
		t.Fatal("unauthenticated roots exposed", w.Code)
	}
	rootResponse := get(fmt.Sprintf("/api/asset-roots?project_id=%d&q=example", pid), true)
	if rootResponse.Code != 200 {
		t.Fatal(rootResponse.Code, rootResponse.Body.String())
	}
	var rootRows []map[string]any
	json.Unmarshal(rootResponse.Body.Bytes(), &rootRows)
	if len(rootRows) != 1 || int64(rootRows[0]["id"].(float64)) != root {
		t.Fatal("project root isolation", rootRows, foreignRoot)
	}
	summary := decode(base)
	counts := map[string]int{}
	for _, v := range summary["groups"].([]any) {
		g := v.(map[string]any)
		counts[g["kind"].(string)] = int(g["total"].(float64))
	}
	if counts["domain"] != 1 || counts["candidate"] != 1 || counts["ip"] != 1 || counts["certificate"] != 1 {
		t.Fatal("membership not evidence-scoped or deduplicated", counts)
	}
	rows := decode(base + "?kind=domain")["rows"].([]any)
	if len(rows) != 1 || int64(rows[0].(map[string]any)["id"].(float64)) != domain {
		t.Fatal(rows)
	}
	children := decode(fmt.Sprintf("%s?asset_id=%d&limit=1", base, domain))
	first := children["rows"].([]any)[0].(map[string]any)
	if first["relation_type"] != "resolves_to" || first["root_count"].(float64) != 2 || first["has_children"] != true || children["has_more"] != true {
		t.Fatal(children)
	}
	if int64(children["next_cursor"].(float64)) != firstEdge {
		t.Fatal("wrong cursor", children)
	}
	next := decode(fmt.Sprintf("%s?asset_id=%d&limit=1&cursor=%d", base, domain, firstEdge))
	if next["has_more"] != false || len(next["rows"].([]any)) != 1 {
		t.Fatal("cursor pagination", next)
	}
	ipChildren := decode(fmt.Sprintf("%s?asset_id=%d", base, ip))["rows"].([]any)
	if len(ipChildren) != 1 || ipChildren[0].(map[string]any)["inactive"] != true {
		t.Fatal("shared IP leaked other root edges", ipChildren)
	}
	cycle := decode(fmt.Sprintf("%s?asset_id=%d", base, certificate))["rows"].([]any)
	if len(cycle) != 2 {
		t.Fatal("expected bounded direct edges including back-reference", cycle)
	}
	search := decode(base + "?q=outside")["rows"].([]any)
	if filtered := decode(base + "?kind=domain&q=outside")["rows"].([]any); len(filtered) != 0 {
		t.Fatal("type-scoped search leaked candidate into domain tab", filtered)
	}
	endpoints := decode(base + "?kind=endpoint&q=443")["rows"].([]any)
	if len(endpoints) != 1 || endpoints[0].(map[string]any)["data"].(map[string]any)["transport"] != "tcp" {
		t.Fatal("typed entry lost endpoint attributes", endpoints)
	}
	if len(search) != 1 || search[0].(map[string]any)["kind"] != "candidate" {
		t.Fatal("relation-only candidate not searchable", search)
	}
	for _, a := range []int64{otherDomain, foreignAsset, orphan} {
		if w := get(fmt.Sprintf("%s?asset_id=%d", base, a), true); w.Code != 404 {
			t.Fatal("unrelated asset accessible", a, w.Code)
		}
	}
	for _, suffix := range []string{"?asset_id=bad", "?asset_id=-1", "?kind=ip&limit=101", "?kind=ip&cursor=-1"} {
		if w := get(base+suffix, true); w.Code != 400 {
			t.Fatal(suffix, w.Code)
		}
	}
	if groups := decode(fmt.Sprintf("/api/roots/%d/asset-graph", empty))["groups"].([]any); len(groups) != 0 {
		t.Fatal("empty disabled root", groups)
	}

	// The workbench folds services into ports without losing unrecognized ports,
	// and uses root observations rather than another root's newer attributes.
	service := asset(pid, "service", "1.1.1.1:443")
	exec("UPDATE assets SET data='{\"name\":\"wrong-project-latest\"}' WHERE id=$1", service)
	observe(service, job, root)
	exec("UPDATE observations SET data='{\"name\":\"https\",\"product\":\"nginx\"}' WHERE asset_id=$1", service)
	edge(endpoint, service, root, job, "runs")
	unknownPort := asset(pid, "endpoint", "1.1.1.1:8443")
	edge(ip, unknownPort, root, job, "exposes")
	orphanService := asset(pid, "service", "1.1.1.1:22")
	observe(orphanService, job, root)
	inv := fmt.Sprintf("/api/roots/%d/inventory", root)
	if w := get(inv+"?kind=ip", false); w.Code != 401 {
		t.Fatal("unauthenticated inventory", w.Code)
	}
	ports := decode(inv + "?kind=ports&sort=key")
	if ports["total"].(float64) != 3 || len(ports["rows"].([]any)) != 3 {
		t.Fatal("port folding lost or duplicated a port", ports)
	}
	filtered := decode(inv + "?kind=ports&q=nginx")
	if filtered["total"].(float64) != 1 || filtered["rows"].([]any)[0].(map[string]any)["service_data"].(map[string]any)["name"] != "https" {
		t.Fatal("wrong scoped service attributes", filtered)
	}
	if rows := decode(inv + "?kind=ports&q=wrong-project-latest")["rows"].([]any); len(rows) != 0 {
		t.Fatal("other root attributes leaked", rows)
	}
	if page := decode(inv + "?kind=ports&size=1&page=9"); page["total"].(float64) != 3 || len(page["rows"].([]any)) != 0 {
		t.Fatal("empty page lost count", page)
	}
	ipDetail := decode(fmt.Sprintf("%s/%d", inv, ip))
	if n := ipDetail["asset"].(map[string]any)["related"].(map[string]any)["domain"].(map[string]any)["total"]; n.(float64) != 1 {
		t.Fatal("neighbor scope leaked", ipDetail)
	}
	for _, aid := range []int64{otherDomain, foreignAsset, orphan} {
		if w := get(fmt.Sprintf("%s/%d", inv, aid), true); w.Code != 404 {
			t.Fatal("detail scope leaked", aid, w.Code)
		}
	}
	if rows := decode(fmt.Sprintf("%s/%d/links?kind=domain", inv, ip))["rows"].([]any); len(rows) != 1 {
		t.Fatal("inbound relation missing or leaked", rows)
	}
	for _, suffix := range []string{"?kind=bad", "?kind=ip&sort=invalid", "?kind=ip&review=bad"} {
		if w := get(inv+suffix, true); w.Code != 400 {
			t.Fatal("invalid filter accepted", suffix, w.Code)
		}
	}

	// Multiple CDN backends retain their own SNI+IP+port contexts. Wrong ports,
	// SNI names and evidence belonging to a different root must not join.
	web := asset(pid, "web", "https://www.example.com")
	observe(web, job, root)
	exec("UPDATE observations SET data=$2 WHERE asset_id=$1", web, core.JSON(map[string]any{"host": "www.example.com", "backends": []any{map[string]any{"ip": "1.1.1.1"}, map[string]any{"ip": "2.2.2.2"}}}))
	edge(domain, web, root, job, "serves")
	for i, fixture := range []struct {
		host, ip, port string
		root, job      int64
	}{
		{"www.example.com", "1.1.1.1", "443", root, job}, {"www.example.com", "2.2.2.2", "443", root, job},
		{"www.example.com", "1.1.1.1", "8443", root, job}, {"other.test", "1.1.1.1", "443", root, job},
		{"www.example.com", "1.1.1.1", "443", other, otherJob},
	} {
		tls := asset(pid, "tls", fmt.Sprintf("tls-fixture-%d", i))
		observe(tls, fixture.job, fixture.root)
		exec("UPDATE observations SET data=$2 WHERE asset_id=$1", tls, core.JSON(map[string]any{"host": fixture.host, "ip": fixture.ip, "port": fixture.port}))
	}
	if tls := decode(fmt.Sprintf("%s/%d/links?kind=tls", inv, web)); tls["total"].(float64) != 2 {
		t.Fatal("web TLS contexts mixed", tls)
	}

	exec("INSERT INTO events(project_id,asset_id,job_id,category,after_data,fingerprint,created_at) VALUES($1,$2,$3,'changed','{}','root',unixepoch()*1000000),($1,$2,$4,'new','{}','other',unixepoch()*1000000)", pid, ip, job, otherJob)
	changes := decode(fmt.Sprintf("/api/roots/%d/changes", root))
	if len(changes["rows"].([]any)) != 1 || changes["rows"].([]any)[0].(map[string]any)["category"] != "changed" {
		t.Fatal("root changes scope", changes)
	}
	decode(inv + "?view=summary")
	put := func(status string, csrf bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest("PUT", fmt.Sprintf("/api/assets/%d/review", ip), bytes.NewReader(core.JSON(map[string]any{"status": status, "note": "CDN dependency evidence"})))
		r.AddCookie(&http.Cookie{Name: "easm_session", Value: "graph-session"})
		if csrf {
			r.Header.Set("X-EASM-Request", "1")
		}
		w := httptest.NewRecorder()
		server.ServeHTTP(w, r)
		return w
	}
	if w := put("dependency", false); w.Code != 403 {
		t.Fatal("review CSRF check", w.Code)
	}
	if w := put("invalid", true); w.Code != 400 {
		t.Fatal("review validation", w.Code)
	}
	if w := put("dependency", true); w.Code != 200 {
		t.Fatal("member review", w.Code, w.Body.String())
	}
	if rows := decode(inv + "?kind=ip&review=dependency")["rows"].([]any); len(rows) != 1 {
		t.Fatal("review filter", rows)
	}
	if a := decode(fmt.Sprintf("/api/roots/%d/inventory/%d", other, ip))["asset"].(map[string]any); a["review_status"] != "dependency" {
		t.Fatal("review identity should be project-wide", a)
	}
	if links := decode(fmt.Sprintf("%s/%d/links?kind=domain", inv, endpoint)); links["total"].(float64) != 1 || links["rows"].([]any)[0].(map[string]any)["relation_type"] != "resolves_via_ip" {
		t.Fatal("port DNS path was missing or crossed root", links)
	}
	if links := decode(fmt.Sprintf("%s/%d/links?kind=service", inv, ip)); links["total"].(float64) != 1 {
		t.Fatal("IP service path", links)
	}
	exec(`WITH RECURSIVE n(g) AS (SELECT 1 UNION ALL SELECT g+1 FROM n WHERE g<51)
 INSERT INTO events(project_id,asset_id,job_id,category,after_data,fingerprint,created_at)
 SELECT $1,$2,$3,'changed','{}','page-'||g,unixepoch()*1000000 FROM n`, pid, ip, job)
	firstChanges := decode(fmt.Sprintf("/api/roots/%d/changes", root))
	firstRows := firstChanges["rows"].([]any)
	if len(firstRows) != 50 || firstChanges["has_more"] != true {
		t.Fatal("changes first page", firstChanges)
	}
	before := int64(firstRows[49].(map[string]any)["id"].(float64))
	lastChanges := decode(fmt.Sprintf("/api/roots/%d/changes?before=%d", root, before))
	if len(lastChanges["rows"].([]any)) != 2 || lastChanges["has_more"] != false {
		t.Fatal("changes last page", lastChanges)
	}
	exec(`WITH RECURSIVE n(g) AS (SELECT 1 UNION ALL SELECT g+1 FROM n WHERE g<51)
 INSERT INTO observations(asset_id,job_id,root_id,source,data,observed_at)
 SELECT $1,$2,$3,'page-'||g,'{}',unixepoch()*1000000 FROM n`, ip, job, root)
	firstObs := decode(fmt.Sprintf("%s/%d", inv, ip))
	if len(firstObs["observations"].([]any)) != 50 || firstObs["has_more"] != true {
		t.Fatal("observation first page", firstObs)
	}
	before = int64(firstObs["observations"].([]any)[49].(map[string]any)["id"].(float64))
	lastObs := decode(fmt.Sprintf("%s/%d?before=%d", inv, ip, before))
	if len(lastObs["observations"].([]any)) != 2 || lastObs["has_more"] != false {
		t.Fatal("observation last page", lastObs)
	}
}
