package api

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"easm/internal/core"
	"easm/internal/storage/sqlite"
	"easm/internal/store"
	"easm/internal/testutil"
)

// Run identical domain evidence through both independently implemented query
// plans. Timestamp fixtures and IDs are fixed so differences are attributable
// to query semantics rather than insertion order or clock resolution.
func TestInventoryBackendParity(t *testing.T) {
	pg := testutil.DB(t)
	ctx := context.Background()
	local, err := store.OpenLocal(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	fixture := func(s *store.Store) http.Handler {
		t.Helper()
		exec := func(q string, args ...any) {
			t.Helper()
			var err error
			if s.Local != nil {
				err = s.Local.Write(ctx, func(tx *sql.Tx) error {
					_, err := tx.ExecContext(ctx, sqlite.Parameters(q), sqlite.Arguments(args)...)
					return err
				})
			} else {
				_, err = s.DB.Exec(ctx, q, args...)
			}
			if err != nil {
				t.Fatal(q, err)
			}
		}
		stamp := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		exec(`INSERT INTO projects(id,name,policy,created_at) VALUES(1,'parity',$1,$2)`, string(core.JSON(core.DefaultPolicy())), stamp)
		exec(`INSERT INTO roots(id,project_id,name,created_at) VALUES(1,1,'first.test',$1),(2,1,'second.test',$1)`, stamp)
		scan, err := s.StartScan(ctx, 1, "parity")
		if err != nil {
			t.Fatal(err)
		}
		var job, otherJob int64
		if err := s.ReadRow(ctx, `SELECT id FROM jobs WHERE scan_id=$1 AND root_id=1 AND stage='passive'`, scan).Scan(&job); err != nil {
			t.Fatal(err)
		}
		if err := s.ReadRow(ctx, `SELECT id FROM jobs WHERE scan_id=$1 AND root_id=2 AND stage='passive'`, scan).Scan(&otherJob); err != nil {
			t.Fatal(err)
		}
		observe := func(id, root int64, data string) {
			j := job
			if root == 2 {
				j = otherJob
			}
			exec(`INSERT INTO observations(asset_id,root_id,job_id,source,data,generation,observed_at) VALUES($1,$2,$3,'parity',$4,1,$5)`, id, root, j, data, stamp)
		}
		for i, a := range []struct{ kind, key, data string }{
			{"domain", "first.test", `{}`},
			{"domain", "second.test", `{}`},
			{"ip", "8.8.8.8", `{}`},
			{"endpoint", "8.8.8.8:443", `{"port":443,"transport":"tcp"}`},
			{"service", "8.8.8.8:443", `{"name":"https","product":"nginx"}`},
			{"web", "https://shared.test", `{"backends":[{"ip":"8.8.8.8","status_code":200,"tech":["nginx"],"webserver":"nginx"}]}`},
			{"certificate", "hash", `{"subject_cn":"shared.test","subject_an":["shared.test"],"not_after":"2028-01-01T00:00:00Z"}`},
			{"tls", "shared.test:443@8.8.8.8", `{"host":"shared.test","ip":"8.8.8.8","port":443,"tls_version":"TLSv1.2"}`},
			{"dns", "first.test", `{"a":["8.8.8.8"],"cname":["edge.test"]}`},
			{"candidate", "external.test", `{"reason":"certificate"}`},
			{"risk", "first.test|dns", `{"risk_type":"dns","status":"suspected"}`},
			{"web", "http://shared.test", `{"backends":[{"ip":"8.8.8.8","status_code":301,"location":"https://shared.test/"}]}`},
		} {
			id := int64(i + 1)
			exec(`INSERT INTO assets(id,project_id,kind,key,data,fingerprint,first_seen,last_seen) VALUES($1,1,$2,$3,$4,'parity',$5,$5)`, id, a.kind, a.key, a.data, stamp)
			root := int64(1)
			if id == 2 {
				root = 2
			}
			observe(id, root, a.data)
		}
		observe(3, 2, `{}`)
		observe(6, 2, `{"backends":[{"ip":"10.1.1.1","status_code":503,"tech":["React"]}]}`)
		observe(7, 2, `{"subject_cn":"second evidence","not_after":"2028-01-01T00:00:00Z"}`)
		observe(8, 2, `{"host":"shared.test","ip":"8.8.8.8","port":443,"tls_version":"TLSv1.3"}`)
		for _, e := range []struct {
			from, to, root int64
			kind           string
		}{{1, 3, 1, "resolves_to"}, {2, 3, 2, "resolves_to"}, {3, 4, 1, "exposes"}, {4, 5, 1, "runs"}, {1, 6, 1, "serves"}, {6, 7, 1, "presents"}, {6, 7, 2, "presents"}, {1, 9, 1, "dns_record"}} {
			j := job
			if e.root == 2 {
				j = otherJob
			}
			exec(`INSERT INTO relations(project_id,root_id,from_asset,to_asset,type,job_id,first_seen,last_seen) VALUES(1,$1,$2,$3,$4,$5,$6,$6)`, e.root, e.from, e.to, e.kind, j, stamp)
		}
		exec(`INSERT INTO users(id,username,password_hash,role,created_at) VALUES(1,'parity','unused','member',$1)`, stamp)
		if err := s.CreateSession(ctx, core.Hash([]byte("parity")), 1); err != nil {
			t.Fatal(err)
		}
		return (&Server{Store: s, DataDir: t.TempDir()}).Handler()
	}
	apps := []http.Handler{fixture(pg), fixture(local)}
	read := func(app http.Handler, path string) any {
		r := httptest.NewRequest("GET", path, nil)
		r.AddCookie(&http.Cookie{Name: "easm_session", Value: "parity"})
		w := httptest.NewRecorder()
		app.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
		var out any
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return normalizeInventoryParity(out, "")
	}
	paths := []string{"/api/inventory/6/links?kind=certificate", "/api/inventory/6/links?kind=tls", "/api/inventory/4/links", "/api/roots/1/inventory/6", "/api/roots/2/inventory/7", "/api/inventory/12"}
	for _, kind := range []string{"domain", "ip", "ports", "web", "certificate", "candidate", "dns", "tls", "risk"} {
		for _, prefix := range []string{"/api/inventory", "/api/roots/1/inventory"} {
			paths = append(paths, prefix+"?kind="+kind+"&sort=key")
		}
	}
	for _, path := range paths {
		t.Run(strings.ReplaceAll(path, "/", "_"), func(t *testing.T) {
			a, b := read(apps[0], path), read(apps[1], path)
			if !reflect.DeepEqual(a, b) {
				t.Fatalf("PostgreSQL: %s\nSQLite: %s", core.JSON(a), core.JSON(b))
			}
		})
	}
}

func normalizeInventoryParity(v any, key string) any {
	switch v := v.(type) {
	case string:
		if strings.HasSuffix(key, "_at") || strings.HasSuffix(key, "_seen") || key == "next_run" {
			if stamp, err := time.Parse(time.RFC3339Nano, v); err == nil {
				return stamp.UTC().Format(time.RFC3339Nano)
			}
		}
		return v
	case map[string]any:
		out := map[string]any{}
		for k, item := range v {
			// SQL ordering keys can be inet, packed text or timestamps. Compare
			// the resulting row order rather than that internal representation.
			if k == "sort_value" {
				continue
			}
			out[k] = normalizeInventoryParity(item, k)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = normalizeInventoryParity(item, "")
		}
		// SQL aggregation does not promise an order for set-valued evidence.
		if key == "network_evidence" {
			sort.Slice(out, func(i, j int) bool { return bytes.Compare(core.JSON(out[i]), core.JSON(out[j])) < 0 })
		}
		return out
	default:
		return v
	}
}
