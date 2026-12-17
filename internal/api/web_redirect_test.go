package api

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"easm/internal/core"
	"easm/internal/store"
	"easm/internal/testutil"
)

func TestWebRedirectInventoryGroupingAndScope(t *testing.T) {
	s := testutil.DB(t)
	ctx := context.Background()
	pid, root := testutil.Project(t, s)
	insert := func(q string, args ...any) int64 {
		t.Helper()
		var id int64
		if err := s.DB.QueryRow(ctx, q, args...).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.DB.Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	other := insert("INSERT INTO roots(project_id,name) VALUES($1,'other.test') RETURNING id", pid)
	scan, err := s.StartScan(ctx, pid, "test")
	if err != nil {
		t.Fatal(err)
	}
	jobs := map[int64]int64{}
	for _, r := range []int64{root, other} {
		jobs[r] = insert("SELECT id FROM jobs WHERE scan_id=$1 AND root_id=$2 AND stage='web'", scan, r)
	}
	backend := func(status int, location string) map[string]any {
		return map[string]any{"ip": "8.8.8.8", "status_code": status, "location": location}
	}
	observe := func(a, r int64, data any) {
		exec("INSERT INTO observations(asset_id,job_id,root_id,source,data) VALUES($1,$2,$3,'fixture',$4)", a, jobs[r], r, core.JSON(data))
	}
	add := func(key string, r int64, bs ...map[string]any) int64 {
		data := map[string]any{"backends": bs}
		a := insert("INSERT INTO assets(project_id,kind,key,data,fingerprint) VALUES($1,'web',$2,$3,'fixture') RETURNING id", pid, key, core.JSON(data))
		observe(a, r, data)
		return a
	}
	target := add("https://app.example.com", root, backend(200, ""))
	first := add("http://app.example.com", root, backend(301, "https://app.example.com/"))
	second := add("http://app.example.com:443", root, backend(301, "https://APP.example.com:443/"))
	// These are independent endpoints, not safe scheme-only upgrades.
	add("http://missing.example.com", root, backend(301, "https://missing.example.com/"))
	add("http://external.example.com", root, backend(301, "https://login.other.test/"))
	add("http://path.example.com", root, backend(301, "https://path.example.com/login"))
	add("https://path.example.com/login", root, backend(200, ""))
	add("http://query.example.com/?a=1", root, backend(301, "https://query.example.com/?a=2"))
	add("https://query.example.com/?a=2", root, backend(200, ""))
	add("http://mixed.example.com", root, backend(301, "https://mixed.example.com/"), backend(200, ""))
	add("https://mixed.example.com", root, backend(200, ""))
	add("http://loop.example.com", root, backend(301, "https://loop.example.com/"))
	add("https://loop.example.com", root, backend(301, "http://loop.example.com/"))
	add("http://empty.example.com", root, backend(301, ""))
	add("http://ips.example.com", root, backend(301, "https://ips.example.com/"))
	different := backend(200, "")
	different["ip"] = "1.1.1.1"
	add("https://ips.example.com", root, different)
	cross := add("http://cross.example.com", root, backend(301, "https://cross.example.com/"))
	crossTarget := add("https://cross.example.com", other, backend(200, ""))
	uid := insert("INSERT INTO users(username,password_hash,role) VALUES('redirect-reviewer','unused','member') RETURNING id")
	exec("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES($1,$2,now()+interval '1 hour')", core.Hash([]byte("redirect-session")), uid)
	app := (&Server{Store: s, WebDir: t.TempDir()}).Handler()
	call := func(path string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest("GET", path, nil)
		r.AddCookie(&http.Cookie{Name: "easm_session", Value: "redirect-session"})
		w := httptest.NewRecorder()
		app.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatal(path, w.Code, w.Body.String())
		}
		return w
	}
	get := func(path string) map[string]any {
		t.Helper()
		var out map[string]any
		if err := json.Unmarshal(call(path).Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	base := fmt.Sprintf("/api/roots/%d/inventory", root)
	all := get(base + "?kind=web&include_redirects=true&size=100")
	main := get(base + "?kind=web&size=100&sort=redirects")
	if all["total"].(float64)-main["total"].(float64) != 2 {
		t.Fatal("unexpected grouping", main, all)
	}
	for _, raw := range main["rows"].([]any) {
		r := raw.(map[string]any)
		if r["id"] == float64(first) || r["id"] == float64(second) {
			t.Fatal("alias visible by default")
		}
	}
	for _, prefix := range []string{base, "/api/inventory"} {
		detail := get(fmt.Sprintf("%s/%d", prefix, target))
		if len(detail["redirects"].([]any)) != 2 {
			t.Fatal("redirect evidence missing", detail)
		}
		src := get(fmt.Sprintf("%s/%d", prefix, first))["asset"].(map[string]any)
		if src["redirect_target_id"] != float64(target) {
			t.Fatal(src)
		}
		unverified := get(fmt.Sprintf("%s/%d", prefix, cross))["asset"].(map[string]any)
		if unverified["redirect_target_id"] != nil {
			t.Fatal("cross-root target accepted", unverified)
		}
	}
	for _, suffix := range []string{"", "&include_redirects=true"} {
		rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(call(base+"/export?kind=web"+suffix).Body.String(), "\ufeff"))).ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		want := main["total"]
		if suffix != "" {
			want = all["total"]
		}
		if len(rows) != int(want.(float64))+1 {
			t.Fatal("export/list mismatch", len(rows), want)
		}
	}
	groups := get(base + "?view=summary")["groups"].([]any)
	for _, raw := range groups {
		g := raw.(map[string]any)
		if g["kind"] == "web" && (g["total"] != main["total"] || g["redirect_total"] != float64(2)) {
			t.Fatal(g)
		}
	}
	// Target arrival in the same root enables grouping without rewriting assets.
	// Bare-root -> www is allowed only inside the corresponding evidence root,
	// with the same verified backend coverage as HTTPS-only upgrades.
	bareHTTP := add("http://example.com", root, backend(301, "https://www.example.com/"))
	bareHTTPS := add("https://example.com", root, backend(301, "https://www.example.com/"))
	if a := get(fmt.Sprintf("%s/%d", base, bareHTTP))["asset"].(map[string]any); a["redirect_target_id"] != nil {
		t.Fatal("unobserved www destination accepted", a)
	}
	www := add("https://www.example.com", root, different)
	if a := get(fmt.Sprintf("%s/%d", base, bareHTTP))["asset"].(map[string]any); a["redirect_target_id"] != nil {
		t.Fatal("unverified source backend accepted", a)
	}
	exec("UPDATE observations SET data=$2 WHERE asset_id=$1", www, core.JSON(map[string]any{"backends": []map[string]any{backend(200, "")}}))
	for _, prefix := range []string{base, "/api/inventory"} {
		for _, source := range []int64{bareHTTP, bareHTTPS} {
			if a := get(fmt.Sprintf("%s/%d", prefix, source))["asset"].(map[string]any); a["redirect_target_id"] != float64(www) {
				t.Fatal("bare-root redirect not grouped", a)
			}
		}
		detail := get(fmt.Sprintf("%s/%d", prefix, www))
		if len(detail["redirects"].([]any)) != 2 {
			t.Fatal("missing canonical-host aliases", detail)
		}
	}
	wwwList := get(base + "?kind=web&q=example.com&size=100")
	for _, raw := range wwwList["rows"].([]any) {
		a := raw.(map[string]any)
		if a["id"] == float64(bareHTTP) || a["id"] == float64(bareHTTPS) {
			t.Fatal("bare-root alias visible by default", a)
		}
	}
	subdomain := add("http://sub.example.com", root, backend(301, "https://www.sub.example.com/"))
	add("https://www.sub.example.com", root, backend(200, ""))
	if a := get(fmt.Sprintf("%s/%d", base, subdomain))["asset"].(map[string]any); a["redirect_target_id"] != nil {
		t.Fatal("arbitrary subdomain treated as bare root", a)
	}
	observe(bareHTTP, other, map[string]any{"backends": []map[string]any{backend(301, "https://www.example.com/")}})
	observe(www, other, map[string]any{"backends": []map[string]any{backend(200, "")}})
	if a := get(fmt.Sprintf("/api/inventory/%d", bareHTTP))["asset"].(map[string]any); a["redirect_target_id"] != nil {
		t.Fatal("canonical host escaped evidence-root boundary", a)
	}
	if a := get(fmt.Sprintf("%s/%d", base, bareHTTP))["asset"].(map[string]any); a["redirect_target_id"] != float64(www) {
		t.Fatal("valid root-scoped grouping lost", a)
	}
	// Target arrival in the same root enables grouping without rewriting assets.
	observe(crossTarget, root, map[string]any{"backends": []map[string]any{backend(404, "")}})
	if a := get(fmt.Sprintf("%s/%d", base, cross))["asset"].(map[string]any); a["redirect_target_id"] != float64(crossTarget) {
		t.Fatal("target arrival not reflected", a)
	}
	// A source in another root without target evidence prevents global folding.
	observe(first, other, map[string]any{"backends": []map[string]any{backend(301, "https://app.example.com/")}})
	if a := get(fmt.Sprintf("/api/inventory/%d", first))["asset"].(map[string]any); a["redirect_target_id"] != nil {
		t.Fatal("global view mixed root evidence", a)
	}
	if a := get(fmt.Sprintf("%s/%d", base, first))["asset"].(map[string]any); a["redirect_target_id"] != float64(target) {
		t.Fatal("root view lost valid grouping", a)
	}
	exec("UPDATE observations SET data=$2 WHERE asset_id=$1 AND root_id=$3", target, core.JSON(map[string]any{"backends": []map[string]any{backend(302, "http://app.example.com/")}}), root)
	if a := get(fmt.Sprintf("%s/%d", base, second))["asset"].(map[string]any); a["redirect_target_id"] != nil {
		t.Fatal("target became redirect but stayed grouped", a)
	}
}

func TestWebCanonicalHostRedirectIdentity(t *testing.T) {
	inventoryBackends(t, func(t *testing.T, s *store.Store) {
		for _, tc := range []struct{ source, location, want string }{
			{"http://example.com", "https://www.example.com/", "https://www.example.com"},
			{"https://example.com", "https://WWW.example.com:443/", "https://www.example.com"},
			{"http://example.com:80/", "http://www.example.com/", "http://www.example.com"},
			{"http://example.com:443/", "https://www.example.com/", "https://www.example.com"},
			{"https://example.com/a?q=1", "https://www.example.com/a?q=1", "https://www.example.com/a?q=1"},
			{"http://example.com:8443/a", "https://www.example.com:8443/a", "https://www.example.com:8443/a"},
			{"https://example.com", "http://www.example.com/", ""},
			{"http://www.example.com", "https://example.com/", ""},
			{"http://example.com", "https://www.example.com.evil.test/", ""},
			{"http://example.com", "https://www.other.test/", ""},
			{"http://example.com", "https://www.example.com/login", ""},
			{"http://example.com?q=1", "https://www.example.com/?q=2", ""},
			{"http://example.com/A", "https://www.example.com/a", ""},
			{"http://example.com", "https://www.example.com/#fragment", ""},
			{"http://example.com", "https://www.example.com@other.test/", ""},
			{"http://example.com:8080", "https://www.example.com/", ""},
			{"http://www.example.com", "https://www.www.example.com/", ""},
		} {
			var got string
			data := core.JSON(map[string]any{"backends": []map[string]any{{"status_code": 301, "location": tc.location}}})
			if err := s.ReadRow(context.Background(), s.SQL("SELECT COALESCE(web_primary_redirect_target($1,$2),'')", "SELECT COALESCE(easm_redirect($1,$2),'')"), tc.source, string(data)).Scan(&got); err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("%+v: got %s", tc, got)
			}
		}
		for _, bs := range [][]map[string]any{
			{{"status_code": 301, "location": "https://www.example.com/"}, {"status_code": 200}},
			{{"status_code": 301, "location": "https://www.example.com/"}, {"status_code": 301, "location": "https://example.com/"}},
			{{"status_code": 302, "location": "https://www.example.com/"}},
		} {
			var rejected bool
			if err := s.ReadRow(context.Background(), s.SQL("SELECT web_primary_redirect_target('http://example.com',$1) IS NULL", "SELECT easm_redirect('http://example.com',$1) IS NULL"), string(core.JSON(map[string]any{"backends": bs}))).Scan(&rejected); err != nil {
				t.Fatal(err)
			}
			if !rejected {
				t.Fatal("inconsistent or non-301 backends accepted", bs)
			}
		}
	})
}

func TestWebRedirectConservativeURLIdentity(t *testing.T) {
	inventoryBackends(t, func(t *testing.T, s *store.Store) {
		for _, tc := range []struct{ source, location, want string }{
			{"http://App.example.com:80/", "https://APP.example.com:443/", "https://app.example.com"},
			{"http://app.example.com:443/", "https://app.example.com/", "https://app.example.com"},
			{"http://app.example.com:8443/a?b=1", "https://app.example.com:8443/a?b=1", "https://app.example.com:8443/a?b=1"},
			{"http://[2001:db8::1]:443/", "https://[2001:db8::1]/", "https://[2001:db8::1]"},
			{"http://app.example.com/A", "https://app.example.com/a", ""},
			{"http://app.example.com/a", "https://app.example.com/a/", ""},
			{"http://app.example.com?a=1", "https://app.example.com/?a=2", ""},
			{"http://app.example.com", "https://app.example.com/#login", ""},
			{"http://app.example.com", "https://app.example.com.evil.test/", ""},
			{"http://app.example.com", "https://app.example.com@evil.test/", ""},
			{"http://app.example.com", "/login", ""},
			{"http://app.example.com", "//app.example.com/", ""},
			{"http://app.example.com:8080", "https://app.example.com/", ""},
			{"https://app.example.com", "https://app.example.com/", ""},
		} {
			var got string
			data := core.JSON(map[string]any{"backends": []map[string]any{{"status_code": 301, "location": tc.location}}})
			if err := s.ReadRow(context.Background(), s.SQL("SELECT COALESCE(web_https_upgrade_target($1,$2),'')", "SELECT COALESCE(easm_upgrade($1,$2),'')"), tc.source, string(data)).Scan(&got); err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("%+v: %s", tc, got)
			}
		}
	})
}
