package api

import (
	"context"
	"encoding/csv"
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"easm/internal/core"
)

func TestLocalInventoryScopeFiltersSortingAndExport(t *testing.T) {
	f := newLocalEvidenceFixture(t)
	asset := func(kind, key, data string) int64 {
		a := f.asset(kind, key)
		f.exec("UPDATE assets SET data=? WHERE id=?", data, a)
		f.observe(a, f.job, f.root, data)
		return a
	}
	edge := func(a, b, root, job int64, kind string) {
		f.exec(`INSERT INTO relations(project_id,root_id,from_asset,to_asset,type,job_id,first_seen,last_seen) VALUES(?,?,?,?,?,?,1,1)`, f.project, root, a, b, kind, job)
	}
	ip := asset("ip", "8.8.8.8", `{}`)
	f.observe(ip, f.otherJob, f.otherRoot, `{}`)
	domain := asset("domain", "first.test", `{}`)
	other := f.asset("domain", "second.test")
	f.observe(other, f.otherJob, f.otherRoot, `{}`)
	port := asset("endpoint", "8.8.8.8:443", `{"port":443,"transport":"tcp"}`)
	svc := asset("service", "8.8.8.8:443", `{"name":"https","product":"nginx","version":"1.2"}`)
	edge(ip, port, f.root, f.job, "exposes")
	edge(port, svc, f.root, f.job, "runs")
	edge(other, ip, f.otherRoot, f.otherJob, "resolves_to")
	web := asset("web", "https://shared.test", `{"backends":[{"ip":"8.8.8.8","status_code":200,"tech":["nginx"]}]}`)
	f.observe(web, f.otherJob, f.otherRoot, `{"backends":[{"ip":"10.1.1.1","status_code":503,"tech":["React"]}]}`)
	cert := asset("certificate", "shared-cert", `{"subject_cn":"first evidence","not_after":"2028-01-01T00:00:00Z"}`)
	f.observe(cert, f.otherJob, f.otherRoot, `{"subject_cn":"second evidence","not_after":"2028-01-01T00:00:00Z"}`)
	edge(web, cert, f.root, f.job, "presents")
	edge(web, cert, f.otherRoot, f.otherJob, "presents")
	tls := asset("tls", "shared.test:443@8.8.8.8", `{"host":"shared.test","ip":"8.8.8.8","port":443,"tls_version":"TLSv1.2"}`)
	f.observe(tls, f.otherJob, f.otherRoot, `{"host":"shared.test","ip":"8.8.8.8","port":443,"tls_version":"TLSv1.3"}`)
	asset("dns", "first.test", `{"a":["8.8.8.8"],"cname":["edge.example"]}`)
	asset("candidate", "candidate.test", `{"reason":"certificate"}`)
	asset("risk", "risk:first.test", `{"risk_type":"dns","status":"suspected"}`)
	orphan := f.asset("domain", "=unlinked.test")
	base := fmt.Sprintf("/api/inventory?project_id=%d&", f.project)
	get := func(path string) map[string]any { return decodeLocalResponse(t, f.call("GET", path, nil, 200)) }
	for _, tc := range []struct {
		query string
		total float64
	}{
		{"kind=ip", 1}, {"kind=ports", 1}, {"kind=ports&port=443&service=https", 1},
		{"kind=domain&association=unlinked", 1}, {"kind=domain&association=linked", 2},
		{"kind=web&http_status=503&tech=React", 1}, {"kind=web&http_status=200&tech=React", 0},
		{"kind=web&network=external", 1}, {"kind=web&network=internal", 1},
		{"kind=certificate&expires_from=2027-12-31&expires_to=2028-01-01", 1},
	} {
		if m := get(base + tc.query); m["total"] != tc.total {
			t.Fatalf("%s: %v", tc.query, m)
		}
	}
	if get(fmt.Sprintf("/api/roots/%d/inventory?kind=web&http_status=503", f.root))["total"] != float64(0) {
		t.Fatal("root backend leak")
	}
	if get(fmt.Sprintf("/api/roots/%d/inventory?kind=certificate&network=internal", f.root))["total"] != float64(0) {
		t.Fatal("certificate network leak")
	}
	if get(base + "kind=web")["rows"].([]any)[0].(map[string]any)["network_scope"] != "mixed" {
		t.Fatal("network aggregation")
	}
	if len(get(base + "kind=ip")["rows"].([]any)[0].(map[string]any)["roots"].([]any)) != 2 {
		t.Fatal("shared roots")
	}
	detail := get(fmt.Sprintf("/api/inventory/%d?project_id=%d", web, f.project))
	backends := detail["asset"].(map[string]any)["data"].(map[string]any)["backends"].([]any)
	if len(backends) != 2 || backends[0].(map[string]any)["root_id"] == backends[1].(map[string]any)["root_id"] {
		t.Fatal("backend provenance", backends)
	}
	links := get(fmt.Sprintf("/api/inventory/%d/links?kind=certificate", web))["rows"].([]any)
	if len(links) != 2 {
		t.Fatal(links)
	}
	for _, v := range links {
		r := v.(map[string]any)
		want := "first evidence"
		if r["evidence_root_id"] == float64(f.otherRoot) {
			want = "second evidence"
		}
		if r["data"].(map[string]any)["subject_cn"] != want {
			t.Fatal("certificate evidence leak", r)
		}
	}
	tlsLinks := get(fmt.Sprintf("/api/inventory/%d/links?kind=tls", web))["rows"].([]any)
	if len(tlsLinks) != 1 || tlsLinks[0].(map[string]any)["data"].(map[string]any)["tls_version"] != "TLSv1.2" {
		t.Fatal("TLS backend/root mismatch", tlsLinks)
	}
	for _, v := range get(fmt.Sprintf("/api/inventory/%d/links", port))["rows"].([]any) {
		if v.(map[string]any)["relation_type"] == "resolves_via_ip" {
			t.Fatal("cross-root path")
		}
	}
	if _, ok := get(base + "kind=ports")["rows"].([]any)[0].(map[string]any)["related"].(map[string]any)["domain"]; ok {
		t.Fatal("cross-root neighbor")
	}
	// Evaluate every column against real evidence in one statement per kind.
	// Ordering, pagination and export are checked separately below; batching the
	// column checks avoids hundreds of repeated compilations of the same CTEs.
	for _, kind := range []string{"domain", "ip", "ports", "web", "certificate", "candidate", "dns", "tls", "risk"} {
		srv := &Server{Store: f.s}
		r := httptest.NewRequest("GET", base+"kind="+kind, nil)
		filter, _, args, err := srv.filterInventory(r)
		if err != nil {
			t.Fatal(err)
		}
		columns := []string{}
		for key, expr := range localSortFields(kind) {
			columns = append(columns, expr+` AS "`+key+`"`)
		}
		slices.Sort(columns)
		query := localInventoryCTE + `, sort_nodes AS MATERIALIZED (SELECT * FROM catalog` + filter + `)` + strings.NewReplacer("neighbors", "sort_neighbors", "nodes", "sort_nodes").Replace(localInventoryNeighborRows) + ` SELECT ` + strings.Join(columns, ",") + ` FROM sort_nodes n`
		rows, err := f.s.Query(context.Background(), query, append([]any{int64(0), f.project}, args...)...)
		if err != nil || len(rows) == 0 {
			t.Fatalf("%s sort expressions: rows=%v err=%v", kind, rows, err)
		}
	}
	edge(domain, ip, f.root, f.job, "resolves_to")
	if get(base + "kind=ports&sort=domains")["rows"].([]any)[0].(map[string]any)["sort_value"] != "first.test" {
		t.Fatal("associated domain sort")
	}
	get(base + "view=summary")
	get(fmt.Sprintf("/api/inventory/changes?project_id=%d", f.project))
	f.call("PUT", fmt.Sprintf("/api/assets/%d/inactive", orphan), map[string]string{"reason": "verified retired"}, 200)
	if get(base + "kind=domain&association=unlinked&activity=inactive")["total"] != float64(1) {
		t.Fatal("inactive filter")
	}
	w := f.call("GET", fmt.Sprintf("/api/inventory/export?kind=domain&association=unlinked&project_id=%d", f.project), nil, 200)
	rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(w.Body.String(), "\ufeff"))).ReadAll()
	if err != nil || len(rows) != 2 || rows[1][1] != "'=unlinked.test" {
		t.Fatal("export scope and formula escaping", w.Body.String(), err)
	}
	// Export order is the same full-evidence order as the table.
	w = f.call("GET", fmt.Sprintf("/api/inventory/export?kind=ports&sort=domains&project_id=%d", f.project), nil, 200)
	if !strings.Contains(w.Body.String(), "8.8.8.8:443") {
		t.Fatal(w.Body.String())
	}
	f.call("GET", fmt.Sprintf("/api/roots/%d/inventory/%d", f.otherRoot, orphan), nil, 404)
	f.call("GET", "/api/inventory?kind=ip&project_id=-1", nil, 400)
	f.call("GET", "/api/inventory?kind=ip&sort=invalid", nil, 400)
}

func TestLocalInventoryRedirectEvidenceAndScreenshots(t *testing.T) {
	f := newLocalEvidenceFixture(t)
	data := func(status int, location, ip string) string {
		return string(core.JSON(map[string]any{"backends": []any{map[string]any{"ip": ip, "status_code": status, "location": location}}}))
	}
	add := func(key string, root, job int64, status int, location, ip string) int64 {
		a := f.asset("web", key)
		f.observe(a, job, root, data(status, location, ip))
		return a
	}
	target := add("https://app.first.test", f.root, f.job, 200, "", "8.8.8.8")
	source := add("http://app.first.test", f.root, f.job, 301, "https://APP.first.test:443/", "8.8.8.8")
	get := func(path string) map[string]any { return decodeLocalResponse(t, f.call("GET", path, nil, 200)) }
	base := fmt.Sprintf("/api/roots/%d/inventory", f.root)
	redirect := func(prefix string, a int64) any {
		return get(fmt.Sprintf("%s/%d", prefix, a))["asset"].(map[string]any)["redirect_target_id"]
	}
	if redirect(base, source) != float64(target) || redirect("/api/inventory", source) != float64(target) {
		t.Fatal("scheme redirect not grouped")
	}
	for _, suffix := range []string{"", "&include_redirects=true"} {
		list := get(base + "?kind=web" + suffix)
		w := f.call("GET", base+"/export?kind=web"+suffix, nil, 200)
		rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(w.Body.String(), "\ufeff"))).ReadAll()
		if err != nil || float64(len(rows)-1) != list["total"] {
			t.Fatal("redirect export mismatch", err)
		}
	}
	if len(get(fmt.Sprintf("%s/%d", base, target))["redirects"].([]any)) != 1 {
		t.Fatal("missing redirect evidence")
	}
	for _, tc := range []struct {
		name, location, target string
		status                 int
	}{
		{"path", "https://path.first.test/login", "https://path.first.test/login", 200},
		{"external", "https://other.test/", "https://other.test", 200},
		{"loop", "https://loop.first.test/", "https://loop.first.test", 302},
	} {
		a := add("http://"+tc.name+".first.test", f.root, f.job, 301, tc.location, "8.8.8.8")
		add(tc.target, f.root, f.job, tc.status, "", "8.8.8.8")
		if redirect(base, a) != nil {
			t.Fatal("unsafe redirect folded", tc.name)
		}
	}
	// An observation in a second root cannot borrow the first root's target.
	f.observe(source, f.otherJob, f.otherRoot, data(301, "https://app.first.test/", "8.8.8.8"))
	if redirect("/api/inventory", source) != nil || redirect(base, source) != float64(target) {
		t.Fatal("cross-root folding")
	}
	f.observe(target, f.otherJob, f.otherRoot, data(200, "", "1.1.1.1"))
	if redirect("/api/inventory", source) != nil {
		t.Fatal("backend mismatch folded")
	}
	f.exec("UPDATE observations SET data=? WHERE asset_id=? AND root_id=?", data(404, "", "8.8.8.8"), target, f.otherRoot)
	if redirect("/api/inventory", source) != float64(target) {
		t.Fatal("target arrival not reflected")
	}
	bare := add("http://first.test", f.root, f.job, 301, "https://www.first.test/", "8.8.8.8")
	www := add("https://www.first.test", f.root, f.job, 200, "", "8.8.8.8")
	if redirect(base, bare) != float64(www) {
		t.Fatal("canonical host folding")
	}
	f.observe(bare, f.otherJob, f.otherRoot, data(301, "https://www.first.test/", "8.8.8.8"))
	f.observe(www, f.otherJob, f.otherRoot, data(200, "", "8.8.8.8"))
	if redirect("/api/inventory", bare) != nil {
		t.Fatal("canonical host escaped evidence root")
	}
	sub := add("http://sub.first.test", f.root, f.job, 301, "https://www.sub.first.test/", "8.8.8.8")
	add("https://www.sub.first.test", f.root, f.job, 200, "", "8.8.8.8")
	if redirect(base, sub) != nil {
		t.Fatal("arbitrary subdomain folded")
	}
	// Screenshots are authorized by the selected root's evidence, including the
	// distinction between missing evidence (404) and expired files (410).
	shot := strings.Repeat("a", 64)
	f.exec("UPDATE observations SET data=? WHERE asset_id=? AND root_id=?", string(core.JSON(map[string]any{"screenshots": []any{map[string]any{"id": shot, "path": fmt.Sprintf("runs/%d/%d/1/screenshot-%s.png", f.scan, f.job, shot)}}})), www, f.root)
	f.call("GET", fmt.Sprintf("%s/%d/screenshots/%s", base, www, shot), nil, 410)
	f.call("GET", fmt.Sprintf("/api/roots/%d/inventory/%d/screenshots/%s", f.otherRoot, www, shot), nil, 404)
}

func TestLocalInventorySortUsesAllEvidenceAndStablePages(t *testing.T) {
	f := newLocalEvidenceFixture(t)
	add := func(kind, key string, root, job int64) int64 {
		a := f.asset(kind, key)
		f.observe(a, job, root, `{}`)
		return a
	}
	edge := func(a, b, root, job int64, kind string) {
		f.exec(`INSERT INTO relations(project_id,root_id,from_asset,to_asset,type,job_id,first_seen,last_seen) VALUES(?,?,?,?,?,?,1,1)`, f.project, root, a, b, kind, job)
	}
	a := add("domain", "a.first.test", f.root, f.job)
	b := add("domain", "b.first.test", f.root, f.job)
	add("domain", "empty.first.test", f.root, f.job)
	for i := 10; i < 16; i++ {
		edge(a, add("ip", fmt.Sprintf("8.8.8.%d", i), f.root, f.job), f.root, f.job, "resolves_to")
	}
	edge(a, add("ip", "8.8.8.2", f.root, f.job), f.root, f.job, "resolves_to")
	edge(b, add("ip", "8.8.8.3", f.root, f.job), f.root, f.job, "resolves_to")
	edge(b, add("ip", "1.1.1.1", f.otherRoot, f.otherJob), f.otherRoot, f.otherJob, "resolves_to")
	base := fmt.Sprintf("/api/roots/%d/inventory", f.root)
	keys := func(path string) []string {
		m := decodeLocalResponse(t, f.call("GET", path, nil, 200))
		out := []string{}
		for _, v := range m["rows"].([]any) {
			out = append(out, v.(map[string]any)["key"].(string))
		}
		return out
	}
	for _, tc := range []struct {
		path string
		want []string
	}{
		{base + "?kind=domain&sort=ips&direction=asc", []string{"a.first.test", "b.first.test", "empty.first.test"}},
		{base + "?kind=domain&sort=ips&direction=desc", []string{"b.first.test", "a.first.test", "empty.first.test"}},
		{"/api/inventory?kind=domain&sort=ips", []string{"b.first.test", "a.first.test", "empty.first.test"}},
	} {
		if got := keys(tc.path); !slices.Equal(got, tc.want) {
			t.Fatalf("%s: %v != %v", tc.path, got, tc.want)
		}
	}
	// The smallest domain is outside the five-sample preview; the port sort must
	// use every same-root resolves_to/exposes path before applying pagination.
	shared := add("ip", "9.9.9.9", f.root, f.job)
	port := add("endpoint", "9.9.9.9:443", f.root, f.job)
	edge(shared, port, f.root, f.job, "exposes")
	for i := 0; i < 7; i++ {
		d := add("domain", fmt.Sprintf("z%d.first.test", i), f.root, f.job)
		edge(d, shared, f.root, f.job, "resolves_to")
	}
	edge(a, shared, f.root, f.job, "resolves_to")
	portRow := decodeLocalResponse(t, f.call("GET", base+"?kind=ports&sort=domains", nil, 200))["rows"].([]any)[0].(map[string]any)
	if portRow["sort_value"] != "a.first.test" || portRow["related"].(map[string]any)["domain"].(map[string]any)["total"] != float64(8) {
		t.Fatal("port domain evidence truncated", portRow)
	}
	for i := 0; i < 9; i++ {
		d := add("domain", fmt.Sprintf("count-%02d.first.test", i), f.root, f.job)
		for j := 0; j < i; j++ {
			w := add("web", fmt.Sprintf("https://count-%02d.first.test/%d", i, j), f.root, f.job)
			edge(d, w, f.root, f.job, "serves")
		}
	}
	for _, dir := range []string{"asc", "desc"} {
		filter := "kind=domain&q=count-&sort=webs&direction=" + dir
		paged := []string{}
		want := []string{}
		for page := 1; page <= 3; page++ {
			paged = append(paged, keys(base+"?"+filter+fmt.Sprintf("&size=3&page=%d", page))...)
		}
		for i := 0; i < 9; i++ {
			want = append(want, fmt.Sprintf("count-%02d.first.test", i))
		}
		if dir == "desc" {
			slices.Reverse(want)
		}
		if !slices.Equal(paged, want) {
			t.Fatal("unstable numeric pagination", paged, want)
		}
		w := f.call("GET", base+"/export?"+filter+"&page=3&size=1", nil, 200)
		rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(w.Body.String(), "\ufeff"))).ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		exported := []string{}
		for _, row := range rows[1:] {
			exported = append(exported, row[1])
		}
		if !slices.Equal(exported, paged) {
			t.Fatal("export differs from table", exported, paged)
		}
	}
}
