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

func TestIPNetworkClassification(t *testing.T) {
	inventoryBackends(t, func(t *testing.T, s *store.Store) {
		for want, ips := range map[string][]string{
			"external": {"8.8.8.8", "1.1.1.1", "172.32.0.1", "100.128.0.1", "2606:4700:4700::1111", "::ffff:8.8.8.8"},
			"internal": {"10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.1", "100.64.0.1", "100.127.255.255", "127.0.0.1", "169.254.1.1", "::1", "fd00::1", "fc00::1", "fe80::1", "::ffff:192.168.1.1"},
			"unknown":  {"", "not-ip", "example.com", "8.8.8.8/24", "fe80::1%en0", "0.0.0.0", "192.0.2.1", "198.18.0.1", "198.51.100.1", "203.0.113.1", "224.0.0.1", "255.255.255.255", "::", "2001:db8::1", "ff02::1", "64:ff9b::808:808", "2002:808:808::1", "3fff::1"},
		} {
			for _, ip := range ips {
				var got string
				if err := s.ReadRow(context.Background(), s.SQL("SELECT COALESCE(asset_ip_network($1),'unknown')", "SELECT COALESCE(easm_ip_network($1),'unknown')"), ip).Scan(&got); err != nil {
					t.Fatal(ip, err)
				}
				if got != want {
					t.Errorf("%s: got %s, want %s", ip, got, want)
				}
			}
		}
	})
}

func TestInventoryNetworkScopeAndExport(t *testing.T) {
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
	observe := func(a, r int64, data any) {
		exec("INSERT INTO observations(asset_id,job_id,root_id,source,data) VALUES($1,$2,$3,'network-test',$4)", a, jobs[r], r, core.JSON(data))
	}
	add := func(kind, key string, r int64, data any) int64 {
		a := insert("INSERT INTO assets(project_id,kind,key,data,fingerprint) VALUES($1,$2,$3,$4,'network') RETURNING id", pid, kind, key, core.JSON(data))
		if r != 0 {
			observe(a, r, data)
		}
		return a
	}
	link := func(from, to, r int64, kind string) {
		exec("INSERT INTO relations(project_id,root_id,from_asset,to_asset,type,job_id) VALUES($1,$2,$3,$4,$5,$6)", pid, r, from, to, kind, jobs[r])
	}
	web := func(ips ...string) map[string]any {
		bs := []map[string]any{}
		for _, ip := range ips {
			bs = append(bs, map[string]any{"ip": ip, "status_code": 200})
		}
		return map[string]any{"backends": bs}
	}
	public := add("web", "https://public.example.com", root, web("8.8.8.8"))
	private := add("web", "https://private.example.com", root, web("10.0.0.8"))
	mixed := add("web", "https://mixed.example.com", root, web("8.8.8.8", "10.0.0.8"))
	unknown := add("web", "https://unknown.example.com", root, web("203.0.113.1"))
	shared := add("web", "https://shared.example.com", root, web("8.8.4.4"))
	observe(shared, other, web("192.168.1.2"))
	domain := add("domain", "app.example.com", root, map[string]any{})
	dns := add("dns", "app.example.com", root, map[string]any{"a": []string{"10.1.2.3"}})
	link(domain, dns, root, "dns_record")
	// Old address relations do not override the latest DNS evidence.
	old := add("ip", "9.9.9.9", root, map[string]any{})
	link(domain, old, root, "resolves_to")
	cert := add("certificate", "cert-hash", root, map[string]any{"subject_an": []string{"8.8.8.8"}})
	link(private, cert, root, "presents")
	link(shared, cert, other, "presents")
	risk := add("risk", "missing.example.com|dangling_cname", root, map[string]any{"evidence": map[string]any{"dns": []any{map[string]any{"resolver": "8.8.8.8", "ips": []string{}}}}})
	ip := add("ip", "::ffff:10.1.1.1", root, map[string]any{})
	port := add("endpoint", "[fd00::1]:443", root, map[string]any{})
	unlinked := add("ip", "1.0.0.1", 0, map[string]any{})
	uid := insert("INSERT INTO users(username,password_hash,role) VALUES('network-reviewer','unused','member') RETURNING id")
	exec("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES($1,$2,now()+interval '1 hour')", core.Hash([]byte("network-session")), uid)
	app := (&Server{Store: s, WebDir: t.TempDir()}).Handler()
	call := func(path string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest("GET", path, nil)
		r.AddCookie(&http.Cookie{Name: "easm_session", Value: "network-session"})
		w := httptest.NewRecorder()
		app.ServeHTTP(w, r)
		return w
	}
	get := func(path string) map[string]any {
		t.Helper()
		w := call(path)
		if w.Code != 200 {
			t.Fatal(path, w.Code, w.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	base := fmt.Sprintf("/api/roots/%d/inventory", root)
	check := func(prefix string, id int64, want string) {
		t.Helper()
		a := get(fmt.Sprintf("%s/%d", prefix, id))["asset"].(map[string]any)
		if a["network_scope"] != want {
			t.Fatalf("%s/%d: %v want %s", prefix, id, a, want)
		}
	}
	for _, tc := range []struct {
		id    int64
		scope string
	}{{public, "external"}, {private, "internal"}, {mixed, "mixed"}, {unknown, "unknown"}, {shared, "external"}, {domain, "internal"}, {cert, "internal"}, {risk, "unknown"}, {ip, "internal"}, {port, "internal"}} {
		check(base, tc.id, tc.scope)
	}
	check("/api/inventory", shared, "mixed")
	check("/api/inventory", unlinked, "external")
	check(fmt.Sprintf("/api/roots/%d/inventory", other), shared, "internal")
	for network, want := range map[string]int{"all": 5, "external": 3, "internal": 2, "unknown": 1} {
		url := base + "?kind=web&network=" + network
		list := get(url)
		if list["total"] != float64(want) {
			t.Fatal(network, list)
		}
		groups := get(base + "?view=summary&network=" + network)["groups"].([]any)
		for _, raw := range groups {
			g := raw.(map[string]any)
			if g["kind"] == "web" && g["total"] != list["total"] {
				t.Fatal("summary mismatch", g)
			}
		}
		w := call(base + "/export?kind=web&network=" + network)
		if w.Code != 200 {
			t.Fatal(w.Body.String())
		}
		rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(w.Body.String(), "\ufeff"))).ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != want+1 {
			t.Fatal("export mismatch", network, len(rows))
		}
		if !strings.Contains(strings.Join(rows[0], ","), "network_evidence") {
			t.Fatal("missing exported evidence")
		}
	}
	for _, url := range []string{base + "?kind=web&network=bad", base + "?view=summary&network=bad", base + "/export?kind=web&network=bad"} {
		if w := call(url); w.Code != 400 {
			t.Fatal(url, w.Code)
		}
	}
	// Changing current DNS evidence updates the classification without rewriting identity.
	exec("UPDATE observations SET data=$2 WHERE asset_id=$1", dns, core.JSON(map[string]any{"a": []string{"1.1.1.1"}}))
	check(base, domain, "external")
}
