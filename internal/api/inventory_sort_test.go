package api

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"easm/internal/core"
	"easm/internal/testutil"
)

func TestInventorySortingAcrossPagesExportAndScopes(t *testing.T) {
	s := testutil.DB(t)
	ctx := context.Background()
	pid, root := testutil.Project(t, s)
	insert := func(query string, args ...any) int64 {
		t.Helper()
		var id int64
		if err := testutil.QueryRow(ctx, s, query, args...).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := testutil.Exec(ctx, s, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	other := insert(`INSERT INTO roots(project_id,name,created_at) VALUES($1,'other.test',1) RETURNING id`, pid)
	scan, err := s.StartScan(ctx, pid, "test")
	if err != nil {
		t.Fatal(err)
	}
	job := insert(`SELECT id FROM jobs WHERE scan_id=$1 AND root_id=$2 ORDER BY id LIMIT 1`, scan, root)
	otherJob := insert(`SELECT id FROM jobs WHERE scan_id=$1 AND root_id=$2 ORDER BY id LIMIT 1`, scan, other)
	uid := insert(`INSERT INTO users(username,password_hash,role,created_at) VALUES('sorter','unused','member',1) RETURNING id`)
	exec(`INSERT INTO sessions(token_hash,user_id,expires_at) VALUES($1,$2,(unixepoch()+3600)*1000000)`, core.Hash([]byte("sorting-session")), uid)
	asset := func(kind, key string, data any, r, j int64) int64 {
		t.Helper()
		a := insert(`INSERT INTO assets(project_id,kind,key,data,fingerprint,first_seen,last_seen) VALUES($1,$2,$3,$4,'test',1,1) RETURNING id`, pid, kind, key, core.JSON(data))
		exec(`INSERT INTO observations(asset_id,job_id,root_id,source,data,observed_at) VALUES($1,$2,$3,'test',$4,1)`, a, j, r, core.JSON(data))
		return a
	}
	link := func(from, to, r int64, typ string) {
		j := job
		if r == other {
			j = otherJob
		}
		exec(`INSERT INTO relations(project_id,root_id,from_asset,to_asset,type,job_id,first_seen,last_seen) VALUES($1,$2,$3,$4,$5,$6,1,1)`, pid, r, from, to, typ, j)
	}
	a := asset("domain", "a.example.com", map[string]any{}, root, job)
	b := asset("domain", "b.example.com", map[string]any{}, root, job)
	asset("domain", "empty.example.com", map[string]any{}, root, job)
	// The minimum is beyond the five-item preview, and IPv4 must sort numerically.
	for i := 10; i < 16; i++ {
		link(a, asset("ip", fmt.Sprintf("8.8.8.%d", i), map[string]any{}, root, job), root, "resolves_to")
	}
	link(a, asset("ip", "8.8.8.2", map[string]any{}, root, job), root, "resolves_to")
	link(b, asset("ip", "8.8.8.3", map[string]any{}, root, job), root, "resolves_to")
	// Smaller evidence on another root must not leak into a root-scoped sort.
	link(b, asset("ip", "1.1.1.1", map[string]any{}, other, otherJob), other, "resolves_to")
	for i := 0; i < 12; i++ {
		domain := asset("domain", fmt.Sprintf("count-%02d.example.com", i), map[string]any{}, root, job)
		for j := 0; j < i; j++ {
			web := asset("web", fmt.Sprintf("https://count-%02d.example.com/%d", i, j), map[string]any{"backends": []any{map[string]any{"ip": "8.8.8.2", "status_code": 200, "title": "Title", "tech": []string{"React"}}}}, root, job)
			link(domain, web, root, "serves")
		}
	}
	dns := asset("dns", "a.example.com", map[string]any{"a": []string{"8.8.8.10", "8.8.8.2"}, "cname": []string{"z.example.net", "a.example.net"}}, root, job)
	link(a, dns, root, "dns_record")
	for _, port := range []int{443, 80} {
		key := fmt.Sprintf("8.8.8.2:%d", port)
		asset("endpoint", key, map[string]any{"port": port, "transport": "tcp"}, root, job)
		asset("service", key, map[string]any{"name": "https", "product": "nginx", "version": "1.2", "tunnel": "ssl"}, root, job)
	}
	asset("certificate", "valid", map[string]any{"subject_cn": "example.com", "subject_an": []string{"example.com"}, "issuer_dn": "issuer", "not_after": "2027-01-01T00:00:00Z"}, root, job)
	asset("certificate", "invalid", map[string]any{"not_after": "2026-02-31"}, root, job)
	asset("candidate", "outside.test", map[string]any{"reason": "outside root scope"}, root, job)
	asset("tls", "example.com@8.8.8.2:443", map[string]any{"host": "example.com", "ip": "8.8.8.2", "tls_version": "tls13"}, root, job)
	app := (&Server{Store: s, WebDir: t.TempDir()}).Handler()
	request := func(path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		r.AddCookie(&http.Cookie{Name: "easm_session", Value: "sorting-session"})
		w := httptest.NewRecorder()
		app.ServeHTTP(w, r)
		return w
	}
	readKeys := func(t *testing.T, path string) []string {
		t.Helper()
		w := request(path)
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
		var result struct {
			Rows []struct {
				Key string `json:"key"`
			} `json:"rows"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		out := []string{}
		for _, row := range result.Rows {
			out = append(out, row.Key)
		}
		return out
	}
	keys := func(path string) []string { return readKeys(t, path) }
	base := fmt.Sprintf("/api/roots/%d/inventory", root)
	unified := fmt.Sprintf("/api/inventory?project_id=%d&", pid)
	// Each kind reads the same immutable fixture through the production WAL
	// reader pool. Keep exhaustive column coverage without serializing requests.
	t.Run("columns", func(t *testing.T) {
		for _, kind := range []string{"domain", "ip", "ports", "web", "certificate", "candidate", "dns", "tls"} {
			t.Run(kind, func(t *testing.T) {
				t.Parallel()
				for field := range localSortFields(kind) {
					for _, direction := range []string{"asc", "desc"} {
						filter := "kind=" + kind + "&sort=" + field + "&direction=" + direction
						readKeys(t, base+"?"+filter)
						readKeys(t, unified+filter)
						w := request(base + "/export?" + filter)
						if w.Code != 200 {
							t.Fatalf("export %s: %s", filter, w.Body.String())
						}
					}
				}
			})
		}
	})
	for _, test := range []struct {
		path string
		want []string
	}{
		{base + "?kind=domain&q=.example.com&sort=ips&direction=asc&size=2", []string{"a.example.com", "b.example.com"}},
		{base + "?kind=domain&q=.example.com&sort=ips&direction=desc&size=2", []string{"b.example.com", "a.example.com"}},
		{unified + "kind=domain&q=.example.com&sort=ips&direction=asc&size=2", []string{"b.example.com", "a.example.com"}},
		{base + "?kind=ports&sort=key&direction=asc", []string{"8.8.8.2:80", "8.8.8.2:443"}},
		{base + "?kind=certificate&sort=expires&direction=desc", []string{"valid", "invalid"}},
		{base + "?kind=certificate&sort=expires&direction=asc", []string{"valid", "invalid"}},
	} {
		if got := keys(test.path); !slices.Equal(got, test.want) {
			t.Fatalf("%s: got %v want %v", test.path, got, test.want)
		}
	}
	for _, dir := range []string{"asc", "desc"} {
		filter := "kind=domain&q=count-&sort=webs&direction=" + dir
		var paged []string
		for page := 1; page <= 4; page++ {
			paged = append(paged, keys(base+"?"+filter+fmt.Sprintf("&size=3&page=%d", page))...)
		}
		want := []string{}
		for i := 0; i < 12; i++ {
			want = append(want, fmt.Sprintf("count-%02d.example.com", i))
		}
		if dir == "desc" {
			slices.Reverse(want)
		}
		if !slices.Equal(paged, want) {
			t.Fatal("numeric count pagination", dir, paged)
		}
		w := request(base + "/export?" + filter + "&size=1&page=3")
		csvRows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(w.Body.String(), "\ufeff"))).ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		var exported []string
		for _, row := range csvRows[1:] {
			exported = append(exported, row[1])
		}
		if !slices.Equal(exported, paged) {
			t.Fatal("export order differs from table", exported, paged)
		}
	}
	for _, bad := range []string{"sort=bogus", "sort=key&direction=sideways", "sort=title", "sort=key%3BDROP+TABLE+assets", "direction=desc%3BSELECT+1"} {
		for _, path := range []string{base + "?kind=domain&", base + "/export?kind=domain&"} {
			if w := request(path + bad); w.Code != 400 {
				t.Fatal("invalid sorting accepted", bad, w.Code)
			}
		}
	}
}
