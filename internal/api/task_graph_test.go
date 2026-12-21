package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"easm/internal/core"
	"easm/internal/testutil"
)

func TestTaskGraphEvidenceScopeVersionsAndArtifacts(t *testing.T) {
	s := testutil.DB(t)
	ctx := context.Background()
	pid, root := testutil.Project(t, s)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := testutil.Exec(ctx, s, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	insert := func(q string, args ...any) int64 {
		t.Helper()
		var n int64
		if err := testutil.QueryRow(ctx, s, q, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	otherRoot := insert(`INSERT INTO roots(project_id,name,created_at) VALUES($1,'other.test',1) RETURNING id`, pid)
	scan, err := s.StartScan(ctx, pid, "test")
	if err != nil {
		t.Fatal(err)
	}
	otherProject := insert(`INSERT INTO projects(name,policy,created_at) VALUES('other-project',$1,1) RETURNING id`, core.JSON(core.DefaultPolicy()))
	exec(`INSERT INTO roots(project_id,name,created_at) VALUES($1,'isolated.test',1)`, otherProject)
	otherScan, err := s.StartScan(ctx, otherProject, "test")
	if err != nil {
		t.Fatal(err)
	}
	job := func(r int64, stage string) int64 {
		return insert(`SELECT id FROM jobs WHERE scan_id=$1 AND root_id=$2 AND stage=$3`, scan, r, stage)
	}
	passive, brute, dns, ports := job(root, "passive"), job(root, "bruteforce"), job(root, "dns"), job(root, "ports")
	consumer := job(otherRoot, "ports")
	uid := insert(`INSERT INTO users(username,password_hash,role,created_at) VALUES('graph-reader','unused','member',1) RETURNING id`)
	exec(`INSERT INTO sessions(token_hash,user_id,expires_at) VALUES($1,$2,(unixepoch()+3600)*1000000)`, core.Hash([]byte("graph-session")), uid)
	exec(`UPDATE jobs SET status='succeeded',generation=2 WHERE id=$1`, passive)
	exec(`UPDATE jobs SET status='failed' WHERE id=$1`, brute)
	exec(`UPDATE jobs SET status='running',generation=3,lease_until=(unixepoch()-1)*1000000 WHERE id=$1`, ports)
	var obs int64
	for i := 0; i < 23; i++ {
		a := insert(`INSERT INTO assets(project_id,kind,key,data,fingerprint,first_seen,last_seen) VALUES($1,'domain',$2,'{"latest":"different"}','test',1,1) RETURNING id`, pid, fmt.Sprintf("host-%02d.example.com", i))
		id := insert(`INSERT INTO observations(asset_id,job_id,root_id,generation,source,data,observed_at) VALUES($1,$2,$3,1,'fixture',$4,1) RETURNING id`, a, passive, root, core.JSON(map[string]any{"observed": i}))
		if i == 0 {
			obs = id
		}
	}
	probe := insert(`INSERT INTO probe_tasks(scan_id,scope_root,kind,task_key,status,owner_job,owner_generation,token,attempts,created_at,updated_at) VALUES($1,0,'ports','fixture-key','succeeded',$2,2,1,1,1,1) RETURNING id`, scan, ports)
	exec(`INSERT INTO probe_task_consumers(task_id,job_id) VALUES($1,$2),($1,$3)`, probe, ports, consumer)
	result := core.Result{Records: []core.Record{{Kind: "endpoint", Key: "8.8.8.8:443", Source: "fixture", Data: map[string]any{"port": 443}}}, Meta: map[string]any{"commands": []any{map[string]any{"tool": "naabu", "stdout": "probe.stdout", "stderr": "missing.stderr"}}}}
	exec(`INSERT INTO probe_task_attempts(task_id,token,job_id,generation,status,result,error,finished_at) VALUES($1,1,$2,2,'succeeded',$3,'',1)`, probe, ports, core.JSON(result))
	exec(`INSERT INTO probe_task_attempts(task_id,token,job_id,generation,status,result,error,finished_at) VALUES($1,2,$2,3,'failed',$3,'no results',2)`, probe, ports, core.JSON(core.Result{}))
	dataDir := t.TempDir()
	path := filepath.Join(dataDir, "runs", fmt.Sprint(scan), fmt.Sprint(ports), "2")
	if err := os.MkdirAll(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "probe.stdout"), []byte("generation two evidence"), 0600); err != nil {
		t.Fatal(err)
	}
	app := (&Server{Store: s, WebDir: t.TempDir(), DataDir: dataDir}).Handler()
	call := func(path string, auth bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		if auth {
			r.AddCookie(&http.Cookie{Name: "easm_session", Value: "graph-session"})
		}
		w := httptest.NewRecorder()
		app.ServeHTTP(w, r)
		return w
	}
	get := func(path string) map[string]any {
		t.Helper()
		w := call(path, true)
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	base := fmt.Sprintf("/api/scans/%d", scan)
	graph := get(base + "/graph")
	if graph["schema_version"] != taskGraphVersion || len(graph["nodes"].([]any)) != 3+2*len(core.Stages) {
		t.Fatal("graph node contract", graph)
	}
	states := map[int64]map[string]any{}
	edges := map[string]bool{}
	for _, raw := range graph["nodes"].([]any) {
		n := raw.(map[string]any)
		if n["type"] == "stage" {
			d := n["data"].(map[string]any)
			states[int64(d["id"].(float64))] = d
		}
	}
	for _, raw := range graph["edges"].([]any) {
		e := raw.(map[string]any)
		if e["type"] == "depends_on" {
			edges[e["source"].(string)+">"+e["target"].(string)] = true
		}
	}
	if !edges[fmt.Sprintf("stage:%d>stage:%d", passive, dns)] || !edges[fmt.Sprintf("stage:%d>stage:%d", brute, dns)] || len(edges) != 38 {
		t.Fatal("persisted dependency graph differs", edges)
	}
	if states[dns]["wait_reason"] != "ready" || states[ports]["lease_expired"] != true || states[passive]["observation_count"] != float64(23) || states[passive]["current_observation_count"] != float64(0) {
		t.Fatal("incorrect state or evidence generations", states)
	}
	exec(`UPDATE jobs SET status='pending',available_at=(unixepoch()+3600)*1000000 WHERE id=$1`, passive)
	graph = get(base + "/graph")
	for _, raw := range graph["nodes"].([]any) {
		n := raw.(map[string]any)
		if n["type"] == "stage" {
			d := n["data"].(map[string]any)
			if d["id"] == float64(passive) && d["wait_reason"] != "retry_backoff" {
				t.Fatal(d)
			}
			if d["id"] == float64(dns) && d["wait_reason"] != "dependencies" {
				t.Fatal(d)
			}
		}
	}
	url := fmt.Sprintf("%s/jobs/%d/evidence", base, passive)
	first := get(url + "?size=10")
	second := get(url + "?size=10&page=2")
	if len(first["rows"].([]any)) != 10 || len(second["rows"].([]any)) != 10 {
		t.Fatal("evidence pagination")
	}
	row := first["rows"].([]any)[0].(map[string]any)
	if row["current_generation"] != false || row["data"].(map[string]any)["observed"] != float64(0) {
		t.Fatal("current asset data replaced historical evidence", row)
	}
	ref := row["ref"].(map[string]any)
	refURL := "/api" + ref["url"].(string)
	if get(refURL)["id"] != float64(obs) {
		t.Fatal("reference resolution")
	}
	exec(`UPDATE observations SET data='{"observed":"updated"}' WHERE id=$1`, obs)
	if w := call(refURL, true); w.Code != 409 {
		t.Fatal("stale evidence silently resolved", w.Code)
	}
	probes := get(fmt.Sprintf("%s/jobs/%d/evidence?view=probes", base, consumer))["rows"].([]any)
	if len(probes) != 1 || probes[0].(map[string]any)["consumer_count"] != float64(2) {
		t.Fatal("shared probe consumers lost", probes)
	}
	probeURL := fmt.Sprintf("%s/probes/%d", base, probe)
	if rows := get(probeURL + "?view=consumers")["rows"].([]any); len(rows) != 2 {
		t.Fatal("consumer drilldown", rows)
	}
	if rows := get(probeURL)["rows"].([]any); len(rows) != 2 {
		t.Fatal("attempts missing", rows)
	}
	attempt := get(probeURL + "/attempts/1")
	if len(attempt["rows"].([]any)) != 1 || attempt["attempt"].(map[string]any)["generation"] != float64(2) {
		t.Fatal("historical attempt changed", attempt)
	}
	if len(get(probeURL + "/attempts/2")["rows"].([]any)) != 0 {
		t.Fatal("null record list handling")
	}
	artifact := fmt.Sprintf("%s/jobs/%d/artifacts/2/probe.stdout", base, ports)
	if w := call(artifact, true); w.Code != 200 || w.Body.String() != "generation two evidence" {
		t.Fatal("generation-pinned output", w.Code, w.Body.String())
	}
	if w := call(fmt.Sprintf("%s/jobs/%d/artifacts/3/probe.stdout", base, ports), true); w.Code != 404 {
		t.Fatal("wrong generation allowed", w.Code)
	}
	if w := call(fmt.Sprintf("%s/jobs/%d/artifacts/2/missing.stderr", base, ports), true); w.Code != 410 {
		t.Fatal("expired artifact not reported", w.Code)
	}
	exec(`UPDATE jobs SET result=$2 WHERE id=$1`, passive, core.JSON(map[string]any{"generation": 1, "commands": []any{map[string]any{"tool": "subfinder", "stdout": "stage.stdout"}}}))
	stageData := get(url)
	if artifacts := stageData["job"].(map[string]any)["artifacts"].([]any); len(artifacts) != 1 || artifacts[0].(map[string]any)["url"] != fmt.Sprintf("/scans/%d/jobs/%d/artifacts/1/stage.stdout", scan, passive) {
		t.Fatal("stage result must link to producing generation", artifacts)
	}
	for _, suffix := range []string{"/graph", fmt.Sprintf("/jobs/%d/evidence", passive), fmt.Sprintf("/probes/%d", probe), fmt.Sprintf("/probes/%d/attempts/1", probe), fmt.Sprintf("/observations/%d", obs), fmt.Sprintf("/jobs/%d/artifacts/2/probe.stdout", ports)} {
		if w := call(base+suffix, false); w.Code != 401 {
			t.Fatal("anonymous graph access", suffix, w.Code)
		}
		if suffix != "/graph" {
			if w := call(fmt.Sprintf("/api/scans/%d", otherScan)+suffix, true); w.Code != 404 {
				t.Fatal("cross-scan evidence leaked", suffix, w.Code)
			}
		}
	}
	if err := os.Remove(filepath.Join(path, "probe.stdout")); err != nil {
		t.Fatal(err)
	}
	if w := call(artifact, true); w.Code != 410 {
		t.Fatal("deleted output served", w.Code)
	}
}
