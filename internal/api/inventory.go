package api

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
)

func (s *Server) inventoryRoot(w http.ResponseWriter, r *http.Request) (map[string]any, bool) {
	if r.PathValue("id") == "" {
		pid, e := nonnegativeQuery(r, "project_id")
		if e != nil {
			fail(w, 400, e)
			return nil, false
		}
		name := "全部项目"
		if pid != 0 {
			rows, e := s.Store.Query(r.Context(), `SELECT name FROM projects WHERE id=$1`, pid)
			if e != nil {
				fail(w, 500, e)
				return nil, false
			}
			if len(rows) == 0 {
				fail(w, 404, fmt.Errorf("project not found"))
				return nil, false
			}
			name = fmt.Sprint(rows[0]["name"])
		}
		return map[string]any{"id": int64(0), "name": "全部根域名", "project_id": pid, "project_name": name, "enabled": true}, true
	}
	if id(r) <= 0 {
		fail(w, 400, fmt.Errorf("invalid root id"))
		return nil, false
	}
	rows, e := s.Store.Query(r.Context(), `SELECT r.*,p.name project_name FROM roots r JOIN projects p ON p.id=r.project_id WHERE r.id=$1`, id(r))
	if e != nil {
		fail(w, 500, e)
		return nil, false
	}
	if len(rows) == 0 {
		fail(w, 404, fmt.Errorf("root not found"))
		return nil, false
	}
	return rows[0], true
}

func (s *Server) rootInventory(w http.ResponseWriter, r *http.Request) {
	root, ok := s.inventoryRoot(w, r)
	if !ok {
		return
	}
	args := []any{id(r), root["project_id"]}
	networkFilter, e := inventoryNetworkFilter(r)
	if e != nil {
		fail(w, 400, e)
		return
	}
	if r.URL.Query().Get("view") == "summary" {
		groups, e := s.Store.Query(r.Context(), s.inventoryBase()+`SELECT view_kind kind,count(*) FILTER(WHERE redirect_target_id IS NULL) total,count(*) FILTER(WHERE redirect_target_id IS NOT NULL) redirect_total FROM catalog WHERE `+networkFilter+` GROUP BY view_kind ORDER BY view_kind`, args...)
		if e != nil {
			fail(w, 500, e)
			return
		}
		scans, e := s.Store.Query(r.Context(), `SELECT s.id,s.status,s.created_at,s.finished_at FROM scans s WHERE ($2=0 OR s.project_id=$2) AND ($1=0 OR EXISTS(SELECT 1 FROM jobs j WHERE j.scan_id=s.id AND j.root_id=$1)) ORDER BY s.id DESC LIMIT 1`, args...)
		if e != nil {
			fail(w, 500, e)
			return
		}
		changes, e := s.Store.Query(r.Context(), `SELECT e.category,count(*) total FROM events e JOIN jobs j ON j.id=e.job_id WHERE ($1=0 OR j.root_id=$1) AND ($2=0 OR e.project_id=$2) AND e.created_at>=CAST(unixepoch('subsec')*1000000 AS INTEGER)-604800000000 GROUP BY e.category`, args...)
		if e != nil {
			fail(w, 500, e)
			return
		}
		reply(w, 200, map[string]any{"root": root, "groups": groups, "latest_scans": scans, "recent_changes": changes})
		return
	}
	filter, order, filters, e := s.filterInventory(r)
	if e != nil {
		fail(w, 400, e)
		return
	}
	size, offset := page(r)
	args = append(args, filters...)
	var total int64
	if e := s.Store.ReadRow(r.Context(), s.inventoryBase()+`SELECT count(*) FROM catalog`+filter, args...).Scan(&total); e != nil {
		fail(w, 500, e)
		return
	}
	args = append(args, size, offset)
	query := s.sortedInventory(r, filter) + `, nodes AS (SELECT * FROM ordered ORDER BY ` + order + fmt.Sprintf(` LIMIT $%d OFFSET $%d)`, len(args)-1, len(args)) + s.inventoryNeighborSQL() + ` ORDER BY ` + order
	rows, e := s.Store.Query(r.Context(), query, args...)
	if e != nil {
		fail(w, 500, e)
		return
	}
	reply(w, 200, map[string]any{"rows": rows, "total": total})
}

func oneOf(v string, values ...string) bool {
	for _, x := range values {
		if x == v {
			return true
		}
	}
	return false
}

func (s *Server) inventoryAsset(w http.ResponseWriter, r *http.Request) (map[string]any, map[string]any, bool) {
	root, ok := s.inventoryRoot(w, r)
	if !ok {
		return nil, nil, false
	}
	aid, e := strconv.ParseInt(r.PathValue("asset"), 10, 64)
	if e != nil || aid <= 0 {
		fail(w, 400, fmt.Errorf("invalid asset id"))
		return nil, nil, false
	}
	query := localInventoryCTE + `, nodes AS (
 SELECT a.*,svc.id service_id,svc.data service_data,
 (SELECT json_group_array(json_object('id',r.id,'name',r.name,'enabled',json(CASE WHEN r.enabled THEN 'true' ELSE 'false' END),'project_id',r.project_id,'project_name',a.project_name))
 FROM (SELECT * FROM roots WHERE project_id=a.project_id ORDER BY name,id) r WHERE EXISTS(SELECT 1 FROM associations m WHERE m.root_id=r.id AND m.id=a.id) OR EXISTS(SELECT 1 FROM associations m WHERE m.root_id=r.id AND m.id=svc.id)) roots
 FROM scoped a LEFT JOIN scoped svc ON a.kind='endpoint' AND svc.kind='service' AND svc.key=a.key AND svc.project_id=a.project_id WHERE a.id=$3)` + localInventoryNeighbors
	rows, e := s.Store.Query(r.Context(), query, id(r), root["project_id"], aid)
	if e != nil {
		fail(w, 500, e)
		return nil, nil, false
	}
	if len(rows) == 0 {
		fail(w, 404, fmt.Errorf("asset not associated with root"))
		return nil, nil, false
	}
	return root, rows[0], true
}

func (s *Server) rootInventoryDetail(w http.ResponseWriter, r *http.Request) {
	root, asset, ok := s.inventoryAsset(w, r)
	if !ok {
		return
	}
	before, e := nonnegativeQuery(r, "before")
	if e != nil {
		fail(w, 400, e)
		return
	}
	obs, e := s.Store.Query(r.Context(), `SELECT o.*,j.scan_id,j.stage,r.name root_name,j.result FROM observations o JOIN jobs j ON j.id=o.job_id JOIN roots r ON r.id=o.root_id WHERE ($1=0 OR o.root_id=$1) AND o.asset_id=$2 AND ($3=0 OR o.id<$3) ORDER BY o.id DESC LIMIT 51`, id(r), asset["id"], before)
	if e != nil {
		fail(w, 500, e)
		return
	}
	more := len(obs) > 50
	if more {
		obs = obs[:50]
	}
	redirects := []map[string]any{}
	if asset["kind"] == "web" {
		redirects, e = s.Store.Query(r.Context(), s.inventoryBase()+`SELECT id,key,data,roots,root_last_seen FROM catalog WHERE redirect_target_id=$3 ORDER BY key,id LIMIT 100`, id(r), root["project_id"], asset["id"])
		if e != nil {
			fail(w, 500, e)
			return
		}
	}
	reply(w, 200, map[string]any{"root": root, "asset": asset, "observations": obs, "has_more": more, "redirects": redirects})
}

func (s *Server) rootInventoryLinks(w http.ResponseWriter, r *http.Request) {
	_, asset, ok := s.inventoryAsset(w, r)
	if !ok {
		return
	}
	kind := r.URL.Query().Get("kind")
	if !oneOf(kind, "", "dns", "tls", "domain", "ip", "endpoint", "service", "web", "certificate", "candidate", "risk") {
		fail(w, 400, fmt.Errorf("invalid relation kind"))
		return
	}
	size, offset := page(r)
	// Match TLS on Host, port and an observed backend IP, keeping shared hosts isolated.
	host, port := "", ""
	if asset["kind"] == "web" {
		if u, e := url.Parse(fmt.Sprint(asset["key"])); e == nil {
			host, port = u.Hostname(), u.Port()
			if port == "" {
				if u.Scheme == "https" {
					port = "443"
				} else {
					port = "80"
				}
			}
		}
	}
	args := []any{id(r), asset["project_id"], asset["id"], asset["service_id"], host, port, kind}
	var total int64
	if e := s.Store.ReadRow(r.Context(), localInventoryLinks+`SELECT count(*) FROM filtered`, args...).Scan(&total); e != nil {
		fail(w, 500, e)
		return
	}
	args = append(args, size, offset)
	rows, e := s.Store.Query(r.Context(), localInventoryLinks+`SELECT page.*,r.name evidence_root_name,coalesce(obs.data,a.data) evidence_data,obs.observed_at evidence_observed_at
 FROM (SELECT * FROM filtered ORDER BY relation_seen DESC NULLS LAST,relation_id DESC LIMIT $8 OFFSET $9) page
 JOIN assets a ON a.id=page.id LEFT JOIN roots r ON r.id=page.evidence_root_id LEFT JOIN latest obs ON obs.asset_id=page.id AND obs.root_id=page.evidence_root_id
 ORDER BY relation_seen DESC NULLS LAST,relation_id DESC`, args...)
	if e != nil {
		fail(w, 500, e)
		return
	}
	for _, row := range rows {
		row["data"] = row["evidence_data"]
		row["root_last_seen"] = row["evidence_observed_at"]
		row["data_scope"] = "root"
		if row["evidence_observed_at"] == nil {
			row["data_scope"] = "project"
		}
		row["data_root_id"], row["data_root_name"] = row["evidence_root_id"], row["evidence_root_name"]
		delete(row, "evidence_data")
		delete(row, "evidence_observed_at")
	}
	reply(w, 200, map[string]any{"rows": rows, "total": total})
}

func (s *Server) rootChanges(w http.ResponseWriter, r *http.Request) {
	root, ok := s.inventoryRoot(w, r)
	if !ok {
		return
	}
	category, kind := r.URL.Query().Get("category"), r.URL.Query().Get("kind")
	if !oneOf(category, "", "initial", "new", "changed", "reappeared") || !oneOf(kind, "", "domain", "ip", "ports", "web", "certificate", "candidate", "dns", "tls", "risk") {
		fail(w, 400, fmt.Errorf("invalid event filter"))
		return
	}
	before, e := nonnegativeQuery(r, "before")
	if e != nil {
		fail(w, 400, e)
		return
	}
	query := `SELECT e.*,a.kind,a.key,j.scan_id,j.stage,j.root_id,r.name root_name,p.name project_name FROM events e JOIN assets a ON a.id=e.asset_id JOIN jobs j ON j.id=e.job_id JOIN roots r ON r.id=j.root_id JOIN projects p ON p.id=a.project_id
 WHERE ($1=0 OR j.root_id=$1) AND ($2=0 OR e.project_id=$2) AND a.project_id=e.project_id AND ($3='' OR e.category=$3) AND ($4='' OR a.kind=$4 OR ($4='ports' AND a.kind IN ('endpoint','service'))) AND ($5=0 OR e.id<$5) ORDER BY e.id DESC LIMIT 51`
	rows, e := s.Store.Query(r.Context(), query, id(r), root["project_id"], category, kind, before)
	if e != nil {
		fail(w, 500, e)
		return
	}
	more := len(rows) > 50
	if more {
		rows = rows[:50]
	}
	reply(w, 200, map[string]any{"rows": rows, "has_more": more})
}

func (s *Server) reviewAsset(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Status string `json:"status"`
		Note   string `json:"note"`
	}
	if e := decode(w, r, &body); e != nil {
		fail(w, 400, e)
		return
	}
	if !oneOf(body.Status, "unreviewed", "confirmed", "dependency", "excluded") || len(body.Note) > 4000 {
		fail(w, 400, fmt.Errorf("invalid review status or note"))
		return
	}
	if e := s.saveReviews(r, 0, []int64{id(r)}, body.Status, body.Note); e != nil {
		fail(w, reviewErrorStatus(e), e)
		return
	}
	reply(w, 200, map[string]any{"status": body.Status})
}
