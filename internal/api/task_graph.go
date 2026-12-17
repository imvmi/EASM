package api

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"easm/internal/core"
)

const taskGraphVersion = "easm.task-graph.v1"

type taskGraphNode struct {
	ID   string         `json:"id"`
	Type string         `json:"type"`
	Data map[string]any `json:"data"`
}
type taskGraphEdge struct {
	ID     string `json:"id"`
	Type   string `json:"type"`
	Source string `json:"source"`
	Target string `json:"target"`
}

func graphID(kind string, id any) string { return fmt.Sprintf("%s:%v", kind, id) }
func graphEdge(kind, from, to string) taskGraphEdge {
	return taskGraphEdge{kind + ":" + from + ":" + to, kind, from, to}
}

// One database snapshot keeps node states and dependencies consistent while
// workers finish/retry tasks. Graph reads do not alter scheduler decisions.
func (s *Server) scanGraph(w http.ResponseWriter, r *http.Request) {
	tx, err := s.Store.Snapshot(r.Context())
	if err != nil {
		fail(w, 500, err)
		return
	}
	defer tx.Rollback(r.Context())
	scans, err := tx.Query(r.Context(), `SELECT s.*,p.name project_name FROM scans s JOIN projects p ON p.id=s.project_id WHERE s.id=$1`, id(r))
	if err != nil {
		fail(w, 500, err)
		return
	}
	if len(scans) == 0 {
		fail(w, 404, fmt.Errorf("scan not found"))
		return
	}
	jobs, err := tx.Query(r.Context(), `SELECT j.id,j.root_id,r.name root,j.stage,j.position,j.status,j.attempts,j.generation,j.worker,j.error,j.started_at,j.finished_at,j.available_at,j.lease_until,
 j.result->'timings' timings,j.result->'generation' result_generation,
 (SELECT count(*) FROM observations o WHERE o.job_id=j.id) observation_count,
 (SELECT count(*) FROM observations o WHERE o.job_id=j.id AND o.generation=j.generation) current_observation_count,
 (SELECT count(*) FROM probe_task_consumers c WHERE c.job_id=j.id) probe_count
 FROM jobs j JOIN roots r ON r.id=j.root_id WHERE j.scan_id=$1 ORDER BY r.name,j.position,j.id`, id(r))
	if err != nil {
		fail(w, 500, err)
		return
	}
	depsQuery := `SELECT d.depends_on source,d.job_id target FROM job_dependencies d JOIN jobs j ON j.id=d.job_id JOIN jobs p ON p.id=d.depends_on WHERE j.scan_id=$1 AND p.scan_id=j.scan_id AND p.root_id=j.root_id ORDER BY d.job_id,d.depends_on`
	deps, err := tx.Query(r.Context(), depsQuery, id(r))
	if err != nil {
		fail(w, 500, err)
		return
	}
	now, err := tx.Now(r.Context())
	if err != nil {
		fail(w, 500, err)
		return
	}
	if err = tx.Commit(r.Context()); err != nil {
		fail(w, 500, err)
		return
	}
	nodes := []taskGraphNode{{graphID("scan", id(r)), "scan", scans[0]}}
	edges := []taskGraphEdge{}
	roots := map[int64]bool{}
	byID := map[int64]map[string]any{}
	for _, j := range jobs {
		byID[j["id"].(int64)] = j
	}
	for _, j := range jobs {
		root := j["root_id"].(int64)
		if !roots[root] {
			roots[root] = true
			nodes = append(nodes, taskGraphNode{graphID("root", root), "root", map[string]any{"id": root, "name": j["root"]}})
			edges = append(edges, graphEdge("contains", graphID("scan", id(r)), graphID("root", root)))
		}
		blocked := []string{}
		for _, d := range deps {
			if d["target"] == j["id"] {
				p := byID[d["source"].(int64)]
				if p["status"] == "pending" || p["status"] == "running" || p["status"] == "cancelled" {
					blocked = append(blocked, graphID("stage", p["id"]))
				}
			}
		}
		j["blocked_by"] = blocked
		if j["status"] == "pending" {
			reason := "ready"
			if len(blocked) > 0 {
				reason = "dependencies"
			} else if at, ok := j["available_at"].(time.Time); ok && at.After(now) {
				reason = "retry_backoff"
			}
			j["wait_reason"] = reason
		}
		if lease, ok := j["lease_until"].(time.Time); ok && j["status"] == "running" {
			j["lease_expired"] = !lease.After(now)
		}
		nodes = append(nodes, taskGraphNode{graphID("stage", j["id"]), "stage", j})
		edges = append(edges, graphEdge("contains", graphID("root", root), graphID("stage", j["id"])))
	}
	for _, d := range deps {
		edges = append(edges, graphEdge("depends_on", graphID("stage", d["source"]), graphID("stage", d["target"])))
	}
	reply(w, 200, map[string]any{"schema_version": taskGraphVersion, "generated_at": now, "nodes": nodes, "edges": edges})
}

func pathNumber(r *http.Request, key string) int64 {
	n, _ := strconv.ParseInt(r.PathValue(key), 10, 64)
	return n
}

func (s *Server) graphJob(w http.ResponseWriter, r *http.Request) (map[string]any, bool) {
	rows, err := s.Store.Query(r.Context(), `SELECT j.*,r.name root FROM jobs j JOIN roots r ON r.id=j.root_id WHERE j.id=$1 AND j.scan_id=$2`, pathNumber(r, "job"), id(r))
	if err != nil {
		fail(w, 500, err)
		return nil, false
	}
	if len(rows) == 0 {
		fail(w, 404, fmt.Errorf("stage not in this scan"))
		return nil, false
	}
	return rows[0], true
}

// Evidence references pin the observation generation AND content, since an
// observation is an upserted projection, not an immutable event archive.
func observationRef(scan int64, row map[string]any) map[string]any {
	value := map[string]any{}
	for _, key := range []string{"id", "asset_id", "job_id", "root_id", "generation", "source", "observed_at", "data"} {
		value[key] = row[key]
	}
	if observed, ok := value["observed_at"].(time.Time); ok {
		value["observed_at"] = observed.UTC()
	}
	hash := core.Hash(core.JSON(value))
	return map[string]any{"id": fmt.Sprintf("observation:%v:%v:%s", row["id"], row["generation"], hash), "type": "observation", "sha256": hash, "generation": row["generation"], "scan_id": scan, "job_id": row["job_id"], "root_id": row["root_id"], "asset_id": row["asset_id"], "url": fmt.Sprintf("/scans/%d/observations/%v?generation=%v&sha256=%s", scan, row["id"], row["generation"], hash)}
}

func (s *Server) jobEvidence(w http.ResponseWriter, r *http.Request) {
	job, ok := s.graphJob(w, r)
	if !ok {
		return
	}
	view := r.URL.Query().Get("view")
	if view == "" {
		view = "observations"
	}
	if !oneOf(view, "observations", "probes") {
		fail(w, 400, fmt.Errorf("invalid evidence view"))
		return
	}
	size, offset := page(r)
	var query string
	if view == "observations" {
		query = `SELECT o.*,a.kind,a.key,count(*) OVER() total FROM observations o JOIN assets a ON a.id=o.asset_id AND a.project_id=$4 WHERE o.job_id=$1 AND o.root_id=$5 ORDER BY o.id LIMIT $2 OFFSET $3`
	} else {
		query = `SELECT t.id,t.kind,t.status,t.task_key,t.scope_root,t.owner_job,t.owner_generation,t.token,t.attempts,t.error,t.updated_at,count(*) OVER() total,
 (SELECT count(*) FROM probe_task_consumers pc JOIN jobs j ON j.id=pc.job_id WHERE pc.task_id=t.id AND j.scan_id=t.scan_id) consumer_count
 FROM probe_task_consumers c JOIN probe_tasks t ON t.id=c.task_id WHERE c.job_id=$1 AND t.scan_id=$4 ORDER BY t.id LIMIT $2 OFFSET $3`
	}
	args := []any{job["id"], size, offset}
	if view == "observations" {
		var project int64
		if err := s.Store.ReadRow(r.Context(), `SELECT project_id FROM scans WHERE id=$1`, id(r)).Scan(&project); err != nil {
			fail(w, 500, err)
			return
		}
		args = append(args, project, job["root_id"])
	} else {
		args = append(args, id(r))
	}
	rows, err := s.Store.Query(r.Context(), query, args...)
	if err != nil {
		fail(w, 500, err)
		return
	}
	edges := []taskGraphEdge{}
	for _, row := range rows {
		if view == "observations" {
			row["ref"] = observationRef(id(r), row)
			row["current_generation"] = row["generation"] == job["generation"]
			ref := row["ref"].(map[string]any)["id"].(string)
			edges = append(edges, graphEdge("produced", graphID("stage", job["id"]), ref), graphEdge("observes", ref, graphID("asset", row["asset_id"])))
		} else {
			row["ref"] = map[string]any{"id": graphID("probe_task", row["id"]), "type": "probe_task", "url": fmt.Sprintf("/scans/%d/probes/%v", id(r), row["id"])}
			edges = append(edges, graphEdge("consumes", graphID("stage", job["id"]), graphID("probe_task", row["id"])))
		}
	}
	// Result artifacts must link to the generation that produced the result,
	// which may precede the current running generation after a retry.
	result, _ := job["result"].(map[string]any)
	job["artifacts"] = graphArtifacts(id(r), job["id"], result["generation"], result["commands"])
	for _, artifact := range job["artifacts"].([]map[string]any) {
		edges = append(edges, graphEdge("raw_output", graphID("stage", job["id"]), artifact["id"].(string)))
	}
	reply(w, 200, map[string]any{"schema_version": taskGraphVersion, "job": job, "view": view, "rows": rows, "edges": edges})
}

func (s *Server) graphObservation(w http.ResponseWriter, r *http.Request) {
	rows, err := s.Store.Query(r.Context(), `SELECT o.*,a.kind,a.key FROM observations o JOIN jobs j ON j.id=o.job_id AND j.root_id=o.root_id JOIN scans s ON s.id=j.scan_id JOIN assets a ON a.id=o.asset_id AND a.project_id=s.project_id WHERE j.scan_id=$1 AND o.id=$2`, id(r), pathNumber(r, "observation"))
	if err != nil {
		fail(w, 500, err)
		return
	}
	if len(rows) == 0 {
		fail(w, 404, fmt.Errorf("observation not in this scan"))
		return
	}
	ref := observationRef(id(r), rows[0])
	if r.URL.Query().Get("sha256") != ref["sha256"] || r.URL.Query().Get("generation") != fmt.Sprint(ref["generation"]) {
		fail(w, 409, fmt.Errorf("证据引用已变化，请重新读取；旧观测版本未归档"))
		return
	}
	rows[0]["ref"] = ref
	reply(w, 200, rows[0])
}

func (s *Server) graphProbe(w http.ResponseWriter, r *http.Request) {
	rows, err := s.Store.Query(r.Context(), `SELECT id,scan_id,scope_root,kind,task_key,status,owner_job,owner_generation,token,attempts,error,created_at,updated_at FROM probe_tasks WHERE scan_id=$1 AND id=$2`, id(r), pathNumber(r, "task"))
	if err != nil {
		fail(w, 500, err)
		return
	}
	if len(rows) == 0 {
		fail(w, 404, fmt.Errorf("probe not in this scan"))
		return
	}
	view := r.URL.Query().Get("view")
	if view == "" {
		view = "attempts"
	}
	if !oneOf(view, "attempts", "consumers") {
		fail(w, 400, fmt.Errorf("invalid probe view"))
		return
	}
	size, offset := page(r)
	query := `SELECT a.task_id,a.token,a.job_id,a.generation,a.status,a.error,a.finished_at,j.stage,r.name root,count(*) OVER() total FROM probe_task_attempts a JOIN jobs j ON j.id=a.job_id JOIN roots r ON r.id=j.root_id WHERE a.task_id=$1 AND j.scan_id=$4 ORDER BY a.token DESC LIMIT $2 OFFSET $3`
	if view == "consumers" {
		query = `SELECT j.id,j.root_id,r.name root,j.stage,j.status,j.generation,count(*) OVER() total FROM probe_task_consumers c JOIN jobs j ON j.id=c.job_id JOIN roots r ON r.id=j.root_id WHERE c.task_id=$1 AND j.scan_id=$4 ORDER BY j.root_id,j.position LIMIT $2 OFFSET $3`
	}
	items, err := s.Store.Query(r.Context(), query, pathNumber(r, "task"), size, offset, id(r))
	if err != nil {
		fail(w, 500, err)
		return
	}
	edges := []taskGraphEdge{}
	for _, item := range items {
		if view == "attempts" {
			item["ref"] = map[string]any{"id": fmt.Sprintf("probe_attempt:%d:%v", pathNumber(r, "task"), item["token"]), "type": "probe_attempt", "url": fmt.Sprintf("/scans/%d/probes/%d/attempts/%v", id(r), pathNumber(r, "task"), item["token"])}
			ref := item["ref"].(map[string]any)["id"].(string)
			edges = append(edges, graphEdge("has_attempt", graphID("probe_task", pathNumber(r, "task")), ref), graphEdge("executes", graphID("stage", item["job_id"]), ref))
		} else {
			edges = append(edges, graphEdge("consumes", graphID("stage", item["id"]), graphID("probe_task", pathNumber(r, "task"))))
		}
	}
	reply(w, 200, map[string]any{"schema_version": taskGraphVersion, "task": rows[0], "view": view, "rows": items, "edges": edges})
}

func (s *Server) graphAttempt(w http.ResponseWriter, r *http.Request) {
	rows, err := s.Store.Query(r.Context(), s.Store.SQL(`SELECT a.task_id,a.token,a.job_id,a.generation,a.status,a.error,a.finished_at,a.result->'meta' meta,
 jsonb_array_length(CASE WHEN jsonb_typeof(a.result->'records')='array' THEN a.result->'records' ELSE '[]'::jsonb END) record_count
 FROM probe_task_attempts a JOIN probe_tasks t ON t.id=a.task_id JOIN jobs j ON j.id=a.job_id WHERE t.scan_id=$1 AND j.scan_id=t.scan_id AND t.id=$2 AND a.token=$3`,
		`SELECT a.task_id,a.token,a.job_id,a.generation,a.status,a.error,a.finished_at,a.result->'meta' meta,
 CASE WHEN json_type(a.result,'$.records')='array' THEN json_array_length(a.result,'$.records') ELSE 0 END record_count
 FROM probe_task_attempts a JOIN probe_tasks t ON t.id=a.task_id JOIN jobs j ON j.id=a.job_id WHERE t.scan_id=$1 AND j.scan_id=t.scan_id AND t.id=$2 AND a.token=$3`), id(r), pathNumber(r, "task"), pathNumber(r, "token"))
	if err != nil {
		fail(w, 500, err)
		return
	}
	if len(rows) == 0 {
		fail(w, 404, fmt.Errorf("attempt not in this scan"))
		return
	}
	size, offset := page(r)
	records, err := s.Store.Query(r.Context(), s.Store.SQL(`SELECT rec.ordinality index,rec.value record FROM probe_task_attempts a CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(a.result->'records')='array' THEN a.result->'records' ELSE '[]'::jsonb END) WITH ORDINALITY rec WHERE a.task_id=$1 AND a.token=$2 ORDER BY rec.ordinality LIMIT $3 OFFSET $4`,
		`SELECT rec.key+1 AS "index",rec.value record FROM probe_task_attempts a,json_each(CASE WHEN json_type(a.result,'$.records')='array' THEN a.result->'records' ELSE '[]' END) rec WHERE a.task_id=$1 AND a.token=$2 ORDER BY rec.key LIMIT $3 OFFSET $4`), pathNumber(r, "task"), pathNumber(r, "token"), size, offset)
	if err != nil {
		fail(w, 500, err)
		return
	}
	edges := []taskGraphEdge{}
	ref := fmt.Sprintf("probe_attempt:%d:%d", pathNumber(r, "task"), pathNumber(r, "token"))
	for _, rec := range records {
		rec["ref"] = map[string]any{"id": fmt.Sprintf("probe_record:%d:%d:%v", pathNumber(r, "task"), pathNumber(r, "token"), rec["index"]), "type": "probe_record", "sha256": core.Hash(core.JSON(rec["record"])), "url": fmt.Sprintf("/scans/%d/probes/%d/attempts/%d?page=%v&size=1", id(r), pathNumber(r, "task"), pathNumber(r, "token"), rec["index"])}
		edges = append(edges, graphEdge("produced", ref, rec["ref"].(map[string]any)["id"].(string)))
	}
	attempt := rows[0]
	meta, _ := attempt["meta"].(map[string]any)
	attempt["artifacts"] = graphArtifacts(id(r), attempt["job_id"], attempt["generation"], meta["commands"])
	for _, artifact := range attempt["artifacts"].([]map[string]any) {
		edges = append(edges, graphEdge("raw_output", ref, artifact["id"].(string)))
	}
	reply(w, 200, map[string]any{"schema_version": taskGraphVersion, "attempt": attempt, "rows": records, "edges": edges})
}

func graphArtifacts(scan int64, job, generation, commands any) []map[string]any {
	artifacts := []map[string]any{}
	if generation == nil {
		return artifacts
	}
	logs, _ := commands.([]any)
	for _, log := range logs {
		cmd, _ := log.(map[string]any)
		for _, stream := range []string{"stdout", "stderr"} {
			name, _ := cmd[stream].(string)
			if name == "" {
				continue
			}
			artifacts = append(artifacts, map[string]any{"id": fmt.Sprintf("artifact:%v:%v:%s", job, generation, name), "type": "artifact", "tool": cmd["tool"], "stream": stream, "cached": cmd["cached"], "name": name, "url": fmt.Sprintf("/scans/%d/jobs/%v/artifacts/%v/%s", scan, job, generation, url.PathEscape(name))})
		}
	}
	return artifacts
}

func (s *Server) graphArtifact(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("file")
	generation := pathNumber(r, "generation")
	if name != filepath.Base(name) || strings.Contains(name, "..") || !(strings.HasSuffix(name, ".stdout") || strings.HasSuffix(name, ".stderr")) || generation < 0 || fmt.Sprint(generation) != r.PathValue("generation") {
		fail(w, 400, fmt.Errorf("invalid artifact"))
		return
	}
	var allowed bool
	err := s.Store.ReadRow(r.Context(), s.Store.SQL(`SELECT EXISTS(
 SELECT 1 FROM jobs j CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(j.result->'commands')='array' THEN j.result->'commands' ELSE '[]'::jsonb END) c
 WHERE j.scan_id=$1 AND j.id=$2 AND j.result->>'generation'=$3 AND (c->>'stdout'=$4 OR c->>'stderr'=$4)
 UNION ALL
 SELECT 1 FROM probe_task_attempts a JOIN probe_tasks t ON t.id=a.task_id JOIN jobs j ON j.id=a.job_id CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(a.result->'meta'->'commands')='array' THEN a.result->'meta'->'commands' ELSE '[]'::jsonb END) c
 WHERE t.scan_id=$1 AND j.scan_id=t.scan_id AND a.job_id=$2 AND a.generation::text=$3 AND (c->>'stdout'=$4 OR c->>'stderr'=$4))`,
		`SELECT EXISTS(
 SELECT 1 FROM jobs j,json_each(CASE WHEN json_type(j.result,'$.commands')='array' THEN j.result->'commands' ELSE '[]' END) c
 WHERE j.scan_id=$1 AND j.id=$2 AND CAST(j.result->>'generation' AS TEXT)=$3 AND (c.value->>'stdout'=$4 OR c.value->>'stderr'=$4)
 UNION ALL
 SELECT 1 FROM probe_task_attempts a JOIN probe_tasks t ON t.id=a.task_id JOIN jobs j ON j.id=a.job_id,
 json_each(CASE WHEN json_type(a.result,'$.meta.commands')='array' THEN json_extract(a.result,'$.meta.commands') ELSE '[]' END) c
 WHERE t.scan_id=$1 AND j.scan_id=t.scan_id AND a.job_id=$2 AND CAST(a.generation AS TEXT)=$3 AND (c.value->>'stdout'=$4 OR c.value->>'stderr'=$4))`), id(r), pathNumber(r, "job"), fmt.Sprint(generation), name).Scan(&allowed)
	if err != nil {
		fail(w, 500, err)
		return
	}
	if !allowed {
		fail(w, 404, fmt.Errorf("artifact not referenced by this scan attempt"))
		return
	}
	root, err := os.OpenRoot(s.DataDir)
	if os.IsNotExist(err) {
		fail(w, 410, fmt.Errorf("原始输出已过保留期或文件不存在"))
		return
	}
	if err != nil {
		fail(w, 500, err)
		return
	}
	defer root.Close()
	f, err := root.Open(filepath.Join("runs", fmt.Sprint(id(r)), fmt.Sprint(pathNumber(r, "job")), fmt.Sprint(generation), name))
	if os.IsNotExist(err) {
		fail(w, 410, fmt.Errorf("原始输出已过保留期或文件不存在"))
		return
	}
	if err != nil {
		fail(w, 500, err)
		return
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil {
		fail(w, 500, err)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", "attachment; filename="+strconv.Quote(name))
	http.ServeContent(w, r, name, stat.ModTime(), f)
}
