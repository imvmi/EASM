package api

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"easm/internal/core"
	"easm/internal/storage/sqlite"
	"easm/internal/store"
)

type localEvidenceFixture struct {
	s                                                              *store.Store
	dir                                                            string
	project, root, otherRoot, scan, otherScan, job, otherJob, user int64
	call                                                           func(string, string, any, int) *httptest.ResponseRecorder
	exec                                                           func(string, ...any)
	insert                                                         func(string, ...any) int64
}

func newLocalEvidenceFixture(t testing.TB) *localEvidenceFixture {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	s, err := store.OpenLocal(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	f := &localEvidenceFixture{s: s, dir: dir}
	f.exec = func(q string, args ...any) {
		t.Helper()
		if err := s.Local.Write(ctx, func(tx *sql.Tx) error { _, err := tx.ExecContext(ctx, q, args...); return err }); err != nil {
			t.Fatal(q, err)
		}
	}
	f.insert = func(q string, args ...any) int64 {
		t.Helper()
		var id int64
		if err := s.Local.Write(ctx, func(tx *sql.Tx) error { return tx.QueryRowContext(ctx, q, args...).Scan(&id) }); err != nil {
			t.Fatal(q, err)
		}
		return id
	}
	p := core.DefaultPolicy()
	p.Schedule = "manual"
	f.project, err = s.CreateProject(ctx, "evidence", p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddRoots(ctx, f.project, []string{"first.test", "second.test"}); err != nil {
		t.Fatal(err)
	}
	if err := s.ReadRow(ctx, "SELECT id FROM roots WHERE name='first.test'").Scan(&f.root); err != nil {
		t.Fatal(err)
	}
	if err := s.ReadRow(ctx, "SELECT id FROM roots WHERE name='second.test'").Scan(&f.otherRoot); err != nil {
		t.Fatal(err)
	}
	f.scan, err = s.StartScan(ctx, f.project, "test")
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.CreateProject(ctx, "unrelated", p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddRoots(ctx, other, []string{"unrelated.test"}); err != nil {
		t.Fatal(err)
	}
	f.otherScan, err = s.StartScan(ctx, other, "test")
	if err != nil {
		t.Fatal(err)
	}
	for root, dest := range map[int64]*int64{f.root: &f.job, f.otherRoot: &f.otherJob} {
		if err := s.ReadRow(ctx, "SELECT id FROM jobs WHERE scan_id=$1 AND root_id=$2 AND stage='passive'", f.scan, root).Scan(dest); err != nil {
			t.Fatal(err)
		}
	}
	f.user = f.insert("INSERT INTO users(username,password_hash,role,created_at) VALUES('reader','unused','member',1) RETURNING id")
	if err := s.CreateSession(ctx, core.Hash([]byte("local-evidence")), f.user); err != nil {
		t.Fatal(err)
	}
	app := (&Server{Store: s, DataDir: dir}).Handler()
	f.call = func(method, path string, body any, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, bytes.NewReader(core.JSON(body)))
		r.Header.Set("X-EASM-Request", "1")
		r.AddCookie(&http.Cookie{Name: "easm_session", Value: "local-evidence"})
		w := httptest.NewRecorder()
		app.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s %s = %d: %s", method, path, w.Code, w.Body.String())
		}
		return w
	}
	return f
}

func decodeLocalResponse(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func (f *localEvidenceFixture) asset(kind, key string) int64 {
	return f.insert(`INSERT INTO assets(project_id,kind,key,data,fingerprint,first_seen,last_seen) VALUES(?,?,?,'{"scope":"project"}','test',1,1) RETURNING id`, f.project, kind, key)
}
func (f *localEvidenceFixture) observe(asset, job, root int64, data string) int64 {
	return f.insert(`INSERT INTO observations(asset_id,job_id,root_id,source,data,generation,observed_at) VALUES(?,?,?,'test',?,1,1) RETURNING id`, asset, job, root, data)
}

func TestLocalEvidenceGraphVersionsPaginationAndArtifactScope(t *testing.T) {
	f := newLocalEvidenceFixture(t)
	base := fmt.Sprintf("/api/scans/%d", f.scan)
	f.exec("UPDATE jobs SET generation=2,status='succeeded',result=? WHERE id=?", `{"timings":{"scan_seconds":1.5},"generation":1}`, f.job)
	var observation int64
	for i := 0; i < 12; i++ {
		asset := f.asset("domain", fmt.Sprintf("host-%d.first.test", i))
		o := f.observe(asset, f.job, f.root, fmt.Sprintf(`{"observed":%d}`, i))
		if i == 0 {
			observation = o
		}
	}
	f.exec("UPDATE jobs SET status='running',lease_until=? WHERE id=?", sqlite.Timestamp(time.Now().Add(-time.Minute)), f.otherJob)
	get := func(path string) map[string]any { return decodeLocalResponse(t, f.call("GET", path, nil, 200)) }
	graph := get(base + "/graph")
	if len(graph["nodes"].([]any)) != 3+2*len(core.Stages) || len(graph["edges"].([]any)) != 68 {
		t.Fatal("graph topology", graph)
	}
	for _, raw := range graph["nodes"].([]any) {
		node := raw.(map[string]any)
		if node["type"] != "stage" {
			continue
		}
		d := node["data"].(map[string]any)
		if d["id"] == float64(f.job) {
			if d["current_observation_count"] != float64(0) || d["observation_count"] != float64(12) || d["timings"].(map[string]any)["scan_seconds"] != 1.5 {
				t.Fatal(d)
			}
		}
		if d["id"] == float64(f.otherJob) && d["lease_expired"] != true {
			t.Fatal(d)
		}
	}
	evidenceURL := fmt.Sprintf("%s/jobs/%d/evidence", base, f.job)
	first := get(evidenceURL + "?size=5")["rows"].([]any)
	second := get(evidenceURL + "?size=5&page=2")["rows"].([]any)
	if len(first) != 5 || len(second) != 5 || first[0].(map[string]any)["id"] == second[0].(map[string]any)["id"] {
		t.Fatal("pagination")
	}
	row := first[0].(map[string]any)
	if row["current_generation"] != false {
		t.Fatal("old generation mislabeled", row)
	}
	refURL := "/api" + row["ref"].(map[string]any)["url"].(string)
	if get(refURL)["id"] != float64(observation) {
		t.Fatal("reference identity")
	}
	f.exec(`UPDATE observations SET data='{"observed":"changed"}' WHERE id=?`, observation)
	f.call("GET", refURL, nil, 409)
	probe := f.insert(`INSERT INTO probe_tasks(scan_id,scope_root,kind,task_key,status,owner_job,owner_generation,token,attempts,created_at,updated_at) VALUES(?,0,'ports','shared','succeeded',?,1,1,1,1,1) RETURNING id`, f.scan, f.job)
	f.exec("INSERT INTO probe_task_consumers VALUES(?,?),(?,?)", probe, f.job, probe, f.otherJob)
	result := core.Result{Records: []core.Record{{Kind: "endpoint", Key: "8.8.8.8:443", Data: map[string]any{"port": 443}}}, Meta: map[string]any{"commands": []any{map[string]any{"tool": "fixture", "stdout": "probe.stdout", "stderr": "gone.stderr"}}}}
	f.exec(`INSERT INTO probe_task_attempts(task_id,token,job_id,generation,status,result,error,finished_at) VALUES(?,1,?,1,'succeeded',?,'',1),(?,2,?,2,'failed','{}','empty',2)`, probe, f.job, string(core.JSON(result)), probe, f.job)
	probeURL := fmt.Sprintf("%s/probes/%d", base, probe)
	if len(get(probeURL + "?view=consumers")["rows"].([]any)) != 2 || len(get(probeURL)["rows"].([]any)) != 2 {
		t.Fatal("shared consumers or attempts missing")
	}
	shared := get(fmt.Sprintf("%s/jobs/%d/evidence?view=probes", base, f.otherJob))["rows"].([]any)
	if shared[0].(map[string]any)["consumer_count"] != float64(2) {
		t.Fatal(shared)
	}
	attempt := get(probeURL + "/attempts/1")
	records := attempt["rows"].([]any)
	if len(records) != 1 || records[0].(map[string]any)["index"] != float64(1) || records[0].(map[string]any)["record"].(map[string]any)["key"] != "8.8.8.8:443" {
		t.Fatal(attempt)
	}
	if len(get(probeURL + "/attempts/2")["rows"].([]any)) != 0 {
		t.Fatal("empty records")
	}
	dir := filepath.Join(f.dir, "runs", fmt.Sprint(f.scan), fmt.Sprint(f.job), "1")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "probe.stdout"), []byte("old generation"), 0600); err != nil {
		t.Fatal(err)
	}
	artifact := fmt.Sprintf("%s/jobs/%d/artifacts/1/probe.stdout", base, f.job)
	if f.call("GET", artifact, nil, 200).Body.String() != "old generation" {
		t.Fatal("artifact contents")
	}
	f.call("GET", fmt.Sprintf("%s/jobs/%d/artifacts/2/probe.stdout", base, f.job), nil, 404)
	f.call("GET", fmt.Sprintf("%s/jobs/%d/artifacts/1/gone.stderr", base, f.job), nil, 410)
	for _, suffix := range []string{fmt.Sprintf("/jobs/%d/evidence", f.job), fmt.Sprintf("/probes/%d", probe), fmt.Sprintf("/probes/%d/attempts/1", probe), fmt.Sprintf("/observations/%d", observation), fmt.Sprintf("/jobs/%d/artifacts/1/probe.stdout", f.job)} {
		f.call("GET", fmt.Sprintf("/api/scans/%d", f.otherScan)+suffix, nil, 404)
	}
}

func TestLocalRootGraphAndAtomicReviewScope(t *testing.T) {
	f := newLocalEvidenceFixture(t)
	a := f.asset("domain", "first.test")
	b := f.asset("domain", "second.test")
	shared := f.asset("ip", "8.8.8.8")
	f.observe(a, f.job, f.root, `{"name":"first.test"}`)
	f.observe(b, f.otherJob, f.otherRoot, `{"name":"second.test"}`)
	f.observe(shared, f.job, f.root, `{"scope":"first"}`)
	f.observe(shared, f.otherJob, f.otherRoot, `{"scope":"second"}`)
	for root, domain := range map[int64]int64{f.root: a, f.otherRoot: b} {
		f.exec(`INSERT INTO relations(project_id,root_id,from_asset,to_asset,type,job_id,first_seen,last_seen) VALUES(?,?,?,?,'resolves_to',?,1,1)`, f.project, root, domain, shared, f.job)
	}
	for root, scope := range map[int64]string{f.root: "first", f.otherRoot: "second"} {
		graph := decodeLocalResponse(t, f.call("GET", fmt.Sprintf("/api/roots/%d/asset-graph?kind=ip", root), nil, 200))
		rows := graph["rows"].([]any)
		if len(rows) != 1 || rows[0].(map[string]any)["data"].(map[string]any)["scope"] != scope || rows[0].(map[string]any)["root_count"] != float64(2) {
			t.Fatal("root evidence leak", graph)
		}
	}
	f.call("GET", fmt.Sprintf("/api/roots/%d/asset-graph?asset_id=%d", f.root, b), nil, 404)
	url := fmt.Sprintf("/api/roots/%d/reviews", f.root)
	f.call("PUT", url, map[string]any{"ids": []int64{a, b}, "status": "confirmed", "note": "invalid batch"}, 404)
	var count int
	if err := f.s.ReadRow(context.Background(), "SELECT count(*) FROM asset_review_history").Scan(&count); err != nil || count != 0 {
		t.Fatal("partial review committed", count, err)
	}
	f.call("PUT", url, map[string]any{"ids": []int64{a, shared}, "status": "confirmed", "note": "verified"}, 200)
	f.call("PUT", fmt.Sprintf("/api/assets/%d/review", a), map[string]any{"status": "dependency", "note": "external supplier"}, 200)
	history := decodeLocalResponse(t, f.call("GET", fmt.Sprintf("/api/roots/%d/inventory/%d/reviews", f.root, a), nil, 200))["rows"].([]any)
	if len(history) != 2 || history[0].(map[string]any)["before_status"] != "confirmed" || history[0].(map[string]any)["status"] != "dependency" {
		t.Fatal("audit history", history)
	}
	f.call("GET", fmt.Sprintf("/api/roots/%d/inventory/%d/reviews", f.otherRoot, a), nil, 404)
	f.call("PUT", fmt.Sprintf("/api/assets/%d/inactive", a), map[string]string{"reason": "retired service"}, 200)
	risk := f.asset("risk", "dns:first.test")
	f.call("PUT", fmt.Sprintf("/api/assets/%d/risk-review", risk), map[string]string{"status": "false_positive", "note": "provider verified"}, 200)
	r := decodeLocalResponse(t, f.call("GET", fmt.Sprintf("/api/assets/%d/risk-review", risk), nil, 200))
	if len(r["history"].([]any)) != 1 || r["review"].([]any)[0].(map[string]any)["status"] != "false_positive" {
		t.Fatal(r)
	}
	f.call("PUT", fmt.Sprintf("/api/assets/%d/risk-review", a), map[string]string{"status": "fixed", "note": "not a risk"}, 404)
}
