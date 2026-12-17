package api

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
)

// Attributes use the latest observation under this root. Relationship-only
// members explicitly fall back to project-level attributes. Asset identity and
// human review remain project-wide; discovery membership is root-scoped.
const inventoryCTE = `WITH associations AS (
 SELECT o.asset_id id,o.root_id FROM observations o JOIN roots r ON r.id=o.root_id WHERE ($2::bigint=0 OR r.project_id=$2)
 UNION SELECT e.from_asset,e.root_id FROM relations e WHERE ($2::bigint=0 OR e.project_id=$2)
 UNION SELECT e.to_asset,e.root_id FROM relations e WHERE ($2::bigint=0 OR e.project_id=$2)
), scoped_raw AS MATERIALIZED (
 SELECT a.id,a.project_id,p.name project_name,a.kind,a.key,
 CASE WHEN $1::bigint=0 AND a.kind='web' AND web.data IS NOT NULL THEN COALESCE(o.data,a.data)||web.data ELSE COALESCE(o.data,a.data) END data,a.inactive,
 a.first_seen,a.last_seen,CASE WHEN $1::bigint=0 THEN a.last_seen ELSE o.observed_at END root_last_seen,
 CASE WHEN $1::bigint=0 AND web.data IS NOT NULL THEN 'aggregate' WHEN o.id IS NULL THEN 'project' ELSE 'root' END data_scope,
 o.root_id data_root_id,o.root_name data_root_name,
 COALESCE(v.status,'unreviewed') review_status,COALESCE(v.note,'') review_note,
  v.updated_at reviewed_at,u.username reviewed_by,COALESCE(rv.status,'pending') risk_review_status,COALESCE(rv.note,'') risk_review_note
 FROM assets a JOIN projects p ON p.id=a.project_id
 LEFT JOIN LATERAL (SELECT obs.id,obs.data,obs.observed_at,obs.root_id,r.name root_name FROM observations obs JOIN roots r ON r.id=obs.root_id AND r.project_id=a.project_id
 WHERE ($1::bigint=0 OR obs.root_id=$1) AND obs.asset_id=a.id ORDER BY obs.observed_at DESC,obs.id DESC LIMIT 1) o ON true
 LEFT JOIN LATERAL (
 WITH latest AS (SELECT DISTINCT ON (obs.root_id) obs.root_id,r.name root_name,obs.data FROM observations obs JOIN roots r ON r.id=obs.root_id AND r.project_id=a.project_id
 WHERE $1::bigint=0 AND a.kind='web' AND obs.asset_id=a.id ORDER BY obs.root_id,obs.observed_at DESC,obs.id DESC)
 SELECT jsonb_build_object('backends',COALESCE((SELECT jsonb_agg(b.value||jsonb_build_object('root_id',latest.root_id,'root_name',latest.root_name) ORDER BY latest.root_id,b.ordinality)
 FROM latest CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(latest.data->'backends')='array' THEN latest.data->'backends' ELSE '[]'::jsonb END) WITH ORDINALITY b(value,ordinality)),'[]'::jsonb),
 'screenshots',COALESCE((SELECT jsonb_agg(b.value||jsonb_build_object('root_id',latest.root_id,'root_name',latest.root_name) ORDER BY latest.root_id,b.ordinality)
 FROM latest CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(latest.data->'screenshots')='array' THEN latest.data->'screenshots' ELSE '[]'::jsonb END) WITH ORDINALITY b(value,ordinality)),'[]'::jsonb)) data
 WHERE EXISTS(SELECT 1 FROM latest)
 ) web ON true
 LEFT JOIN asset_reviews v ON v.asset_id=a.id LEFT JOIN users u ON u.id=v.updated_by
 LEFT JOIN risk_reviews rv ON rv.asset_id=a.id
 WHERE ($2::bigint=0 OR a.project_id=$2) AND ($1::bigint=0 OR EXISTS(SELECT 1 FROM associations m WHERE m.id=a.id AND m.root_id=$1))
), redirect_pairs AS (
 SELECT DISTINCT ON (src.id) src.id source_id,dst.id target_id,dst.key target_key
 FROM scoped_raw src JOIN scoped_raw dst ON dst.project_id=src.project_id AND dst.kind='web'
 AND web_url_identity(dst.key)=web_primary_redirect_target(src.key,src.data)
 WHERE src.kind='web' AND NOT dst.inactive AND web_observed_terminal(dst.data)
 AND EXISTS(SELECT 1 FROM associations m WHERE m.id=src.id AND ($1::bigint=0 OR m.root_id=$1))
 AND (web_https_upgrade_target(src.key,src.data) IS NOT NULL OR NOT EXISTS(
  SELECT 1 FROM associations m JOIN roots r ON r.id=m.root_id
  WHERE m.id=src.id AND ($1::bigint=0 OR m.root_id=$1)
  AND lower(r.name) IS DISTINCT FROM substring(web_url_identity(src.key) from '^https?://([^/:?]+)')
 ))
 AND NOT EXISTS(SELECT 1 FROM associations m WHERE m.id=src.id AND ($1::bigint=0 OR m.root_id=$1)
 AND NOT COALESCE((SELECT web_upgrade_backends_observed(
   (SELECT so.data FROM observations so WHERE so.asset_id=src.id AND so.root_id=m.root_id ORDER BY so.observed_at DESC,so.id DESC LIMIT 1),o.data)
   FROM observations o WHERE o.asset_id=dst.id AND o.root_id=m.root_id ORDER BY o.observed_at DESC,o.id DESC LIMIT 1),false))
 ORDER BY src.id,(dst.key=web_primary_redirect_target(src.key,src.data)) DESC,dst.id
 )` + inventoryNetworkCTE + `, scoped AS (
	SELECT a.*,rp.target_id redirect_target_id,rp.target_key redirect_target_key,
 (SELECT count(*) FROM redirect_pairs x WHERE x.target_id=a.id) redirect_count,
 COALESCE(net.network_external,false) network_external,COALESCE(net.network_internal,false) network_internal,
 CASE WHEN net.network_external AND net.network_internal THEN 'mixed' WHEN net.network_external THEN 'external' WHEN net.network_internal THEN 'internal' ELSE 'unknown' END network_scope,
 COALESCE(net.network_evidence,'[]'::jsonb) network_evidence
 FROM scoped_raw a LEFT JOIN redirect_pairs rp ON rp.source_id=a.id
 LEFT JOIN network_summary net ON net.id=a.id
), service_rows AS MATERIALIZED (
 SELECT id,project_id,key,data FROM scoped WHERE kind='service'
), endpoint_keys AS MATERIALIZED (
 SELECT DISTINCT project_id,key FROM scoped WHERE kind='endpoint'
), catalog AS (
 SELECT a.*,CASE WHEN a.kind IN ('endpoint','service') THEN 'ports' ELSE a.kind END view_kind,
 svc.id service_id,svc.data service_data,
 COALESCE((SELECT jsonb_agg(jsonb_build_object('id',r.id,'name',r.name,'enabled',r.enabled,'project_id',r.project_id,'project_name',a.project_name) ORDER BY r.name,r.id)
 FROM roots r WHERE r.project_id=a.project_id AND EXISTS(SELECT 1 FROM associations m WHERE m.root_id=r.id AND (m.id=a.id OR m.id=svc.id))),'[]'::jsonb) roots
 FROM scoped a LEFT JOIN service_rows svc ON a.kind='endpoint' AND svc.key=a.key AND svc.project_id=a.project_id
 WHERE a.kind<>'service' OR NOT EXISTS(SELECT 1 FROM endpoint_keys ep WHERE ep.key=a.key AND ep.project_id=a.project_id)
) `

// Related assets are deduplicated before counting and sampling. No traversal
// through a shared IP may import another root's evidence.
const inventoryNeighborRows = `, neighbors AS (
 SELECT DISTINCT n.id owner,b.id,b.kind,b.key,b.data,b.root_last_seen
 FROM nodes n JOIN relations e ON ($1::bigint=0 OR e.root_id=$1) AND e.project_id=n.project_id
 AND (e.from_asset=n.id OR e.to_asset=n.id OR e.from_asset=n.service_id OR e.to_asset=n.service_id)
 JOIN scoped b ON b.id=CASE WHEN e.from_asset=n.id OR e.from_asset=n.service_id THEN e.to_asset ELSE e.from_asset END
 WHERE b.id<>n.id AND b.redirect_target_id IS NULL
 UNION
 SELECT n.id owner,b.id,b.kind,b.key,b.data,b.root_last_seen
 FROM nodes n JOIN relations exposed ON n.kind='endpoint' AND exposed.to_asset=n.id
 AND ($1::bigint=0 OR exposed.root_id=$1) AND exposed.project_id=n.project_id AND exposed.type='exposes'
 JOIN relations dns ON dns.to_asset=exposed.from_asset AND dns.root_id=exposed.root_id AND dns.project_id=n.project_id AND dns.type='resolves_to'
 JOIN scoped b ON b.id=dns.from_asset AND b.kind='domain'
 UNION
 SELECT n.id owner,b.id,b.kind,b.key,b.data,b.root_last_seen
 FROM nodes n JOIN relations exposed ON n.kind='ip' AND exposed.from_asset=n.id
 AND ($1::bigint=0 OR exposed.root_id=$1) AND exposed.project_id=n.project_id AND exposed.type='exposes'
 JOIN relations runs ON runs.from_asset=exposed.to_asset AND runs.root_id=exposed.root_id AND runs.project_id=n.project_id AND runs.type='runs'
 JOIN scoped b ON b.id=runs.to_asset AND b.kind='service'
)`

const inventoryNeighbors = inventoryNeighborRows + `, ranked AS (
 SELECT *,row_number() OVER(PARTITION BY owner,kind ORDER BY id) rn FROM neighbors
), summaries AS (
 SELECT owner,kind,count(*) total,
 jsonb_agg(jsonb_build_object('id',id,'key',key,'data',data) ORDER BY id) FILTER(WHERE rn<=5) samples
 FROM ranked GROUP BY owner,kind
) SELECT n.*,COALESCE((SELECT jsonb_object_agg(kind,jsonb_build_object('total',total,'samples',samples))
 FROM summaries WHERE owner=n.id),'{}'::jsonb) related FROM nodes n `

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
		scans, e := s.Store.Query(r.Context(), s.Store.SQL(`SELECT s.id,s.status,s.created_at,s.finished_at FROM scans s WHERE ($2::bigint=0 OR s.project_id=$2) AND ($1::bigint=0 OR EXISTS(SELECT 1 FROM jobs j WHERE j.scan_id=s.id AND j.root_id=$1)) ORDER BY s.id DESC LIMIT 1`, `SELECT s.id,s.status,s.created_at,s.finished_at FROM scans s WHERE ($2=0 OR s.project_id=$2) AND ($1=0 OR EXISTS(SELECT 1 FROM jobs j WHERE j.scan_id=s.id AND j.root_id=$1)) ORDER BY s.id DESC LIMIT 1`), args...)
		if e != nil {
			fail(w, 500, e)
			return
		}
		changes, e := s.Store.Query(r.Context(), s.Store.SQL(`SELECT e.category,count(*) total FROM events e JOIN jobs j ON j.id=e.job_id WHERE ($1::bigint=0 OR j.root_id=$1) AND ($2::bigint=0 OR e.project_id=$2) AND e.created_at>=now()-interval '7 days' GROUP BY e.category`, `SELECT e.category,count(*) total FROM events e JOIN jobs j ON j.id=e.job_id WHERE ($1=0 OR j.root_id=$1) AND ($2=0 OR e.project_id=$2) AND e.created_at>=CAST(unixepoch('subsec')*1000000 AS INTEGER)-604800000000 GROUP BY e.category`), args...)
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
	query := inventoryCTE + `, nodes AS (
  SELECT a.*,svc.id service_id,svc.data service_data,
  COALESCE((SELECT jsonb_agg(jsonb_build_object('id',r.id,'name',r.name,'enabled',r.enabled,'project_id',r.project_id,'project_name',a.project_name) ORDER BY r.name,r.id)
  FROM roots r WHERE r.project_id=a.project_id AND EXISTS(SELECT 1 FROM associations m WHERE m.root_id=r.id AND (m.id=a.id OR m.id=svc.id))),'[]'::jsonb) roots FROM scoped a
  LEFT JOIN scoped svc ON a.kind='endpoint' AND svc.kind='service' AND svc.key=a.key AND svc.project_id=a.project_id WHERE a.id=$3
 )` + inventoryNeighbors
	if s.Store.Local != nil {
		query = localInventoryCTE + `, nodes AS (
 SELECT a.*,svc.id service_id,svc.data service_data,
 (SELECT json_group_array(json_object('id',r.id,'name',r.name,'enabled',json(CASE WHEN r.enabled THEN 'true' ELSE 'false' END),'project_id',r.project_id,'project_name',a.project_name))
 FROM (SELECT * FROM roots WHERE project_id=a.project_id ORDER BY name,id) r WHERE EXISTS(SELECT 1 FROM associations m WHERE m.root_id=r.id AND m.id=a.id) OR EXISTS(SELECT 1 FROM associations m WHERE m.root_id=r.id AND m.id=svc.id)) roots
 FROM scoped a LEFT JOIN scoped svc ON a.kind='endpoint' AND svc.kind='service' AND svc.key=a.key AND svc.project_id=a.project_id WHERE a.id=$3)` + localInventoryNeighbors
	}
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
	obs, e := s.Store.Query(r.Context(), s.Store.SQL(`SELECT o.*,j.scan_id,j.stage,r.name root_name,j.result FROM observations o JOIN jobs j ON j.id=o.job_id JOIN roots r ON r.id=o.root_id WHERE ($1::bigint=0 OR o.root_id=$1) AND o.asset_id=$2 AND ($3::bigint=0 OR o.id<$3) ORDER BY o.id DESC LIMIT 51`, `SELECT o.*,j.scan_id,j.stage,r.name root_name,j.result FROM observations o JOIN jobs j ON j.id=o.job_id JOIN roots r ON r.id=o.root_id WHERE ($1=0 OR o.root_id=$1) AND o.asset_id=$2 AND ($3=0 OR o.id<$3) ORDER BY o.id DESC LIMIT 51`), id(r), asset["id"], before)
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
	// Web TLS configuration is matched on Host, port and an observed backend IP,
	// so another virtual host or port on a shared CDN address is never included.
	host, port := "", ""
	if asset["kind"] == "web" {
		if u, e := url.Parse(fmt.Sprint(asset["key"])); e == nil {
			host = u.Hostname()
			port = u.Port()
			if port == "" {
				if u.Scheme == "https" {
					port = "443"
				} else {
					port = "80"
				}
			}
		}
	}
	cte := inventoryCTE + `, direct AS (
  SELECT b.*,e.type relation_type,e.last_seen relation_seen,e.id relation_id,e.root_id evidence_root_id,
 CASE WHEN e.from_asset=$3 OR e.from_asset=$4 THEN 'out' ELSE 'in' END direction
 FROM relations e JOIN scoped b ON b.id=CASE WHEN e.from_asset=$3 OR e.from_asset=$4 THEN e.to_asset ELSE e.from_asset END
  WHERE ($1::bigint=0 OR e.root_id=$1) AND e.project_id=$2 AND (e.from_asset=$3 OR e.to_asset=$3 OR e.from_asset=$4 OR e.to_asset=$4)
 UNION ALL
  SELECT b.*,'resolves_via_ip' relation_type,least(exposed.last_seen,dns.last_seen) relation_seen,-dns.id relation_id,dns.root_id evidence_root_id,'in' direction
 FROM scoped n JOIN relations exposed ON n.kind='endpoint' AND n.id=$3 AND exposed.to_asset=n.id
  AND ($1::bigint=0 OR exposed.root_id=$1) AND exposed.project_id=$2 AND exposed.type='exposes'
  JOIN relations dns ON dns.to_asset=exposed.from_asset AND dns.root_id=exposed.root_id AND dns.project_id=$2 AND dns.type='resolves_to'
 JOIN scoped b ON b.id=dns.from_asset AND b.kind='domain'
 UNION ALL
  SELECT b.*,'service_via_endpoint' relation_type,least(exposed.last_seen,runs.last_seen) relation_seen,-runs.id relation_id,runs.root_id evidence_root_id,'out' direction
 FROM scoped n JOIN relations exposed ON n.kind='ip' AND n.id=$3 AND exposed.from_asset=n.id
  AND ($1::bigint=0 OR exposed.root_id=$1) AND exposed.project_id=$2 AND exposed.type='exposes'
  JOIN relations runs ON runs.from_asset=exposed.to_asset AND runs.root_id=exposed.root_id AND runs.project_id=$2 AND runs.type='runs'
 JOIN scoped b ON b.id=runs.to_asset AND b.kind='service'
 UNION ALL
  SELECT b.*,'web_tls_backend' relation_type,tls.observed_at relation_seen,-b.id relation_id,tls.root_id evidence_root_id,'out' direction FROM scoped b
  JOIN LATERAL (SELECT DISTINCT ON (root_id) root_id,data,observed_at FROM observations WHERE asset_id=b.id AND ($1::bigint=0 OR root_id=$1) ORDER BY root_id,observed_at DESC,id DESC) tls ON b.kind='tls'
  WHERE $5<>'' AND tls.data->>'host'=$5 AND tls.data->>'port'=$6
 AND EXISTS(SELECT 1 FROM scoped web,jsonb_array_elements(CASE WHEN jsonb_typeof(web.data->'backends')='array' THEN web.data->'backends' ELSE '[]'::jsonb END) backend
  WHERE web.id=$3 AND backend->>'ip'=tls.data->>'ip' AND ($1::bigint<>0 OR backend->>'root_id'=tls.root_id::text))
), filtered AS (SELECT * FROM direct WHERE ($7='' OR kind=$7)) `
	args := []any{id(r), asset["project_id"], asset["id"], asset["service_id"], host, port, kind}
	if s.Store.Local != nil {
		cte = localInventoryLinks
	}
	var total int64
	if e := s.Store.ReadRow(r.Context(), cte+`SELECT count(*) FROM filtered`, args...).Scan(&total); e != nil {
		fail(w, 500, e)
		return
	}
	args = append(args, size, offset)
	rows, e := s.Store.Query(r.Context(), cte+s.Store.SQL(`SELECT page.*,r.name evidence_root_name,
 COALESCE(obs.data,a.data) evidence_data,obs.observed_at evidence_observed_at
 FROM (SELECT * FROM filtered ORDER BY relation_seen DESC NULLS LAST,relation_id DESC LIMIT $8 OFFSET $9) page
 JOIN assets a ON a.id=page.id LEFT JOIN roots r ON r.id=page.evidence_root_id
 LEFT JOIN LATERAL (SELECT data,observed_at FROM observations WHERE asset_id=page.id AND root_id=page.evidence_root_id ORDER BY observed_at DESC,id DESC LIMIT 1) obs ON true
 ORDER BY relation_seen DESC NULLS LAST,relation_id DESC`, `SELECT page.*,r.name evidence_root_name,coalesce(obs.data,a.data) evidence_data,obs.observed_at evidence_observed_at
 FROM (SELECT * FROM filtered ORDER BY relation_seen DESC NULLS LAST,relation_id DESC LIMIT $8 OFFSET $9) page
 JOIN assets a ON a.id=page.id LEFT JOIN roots r ON r.id=page.evidence_root_id LEFT JOIN latest obs ON obs.asset_id=page.id AND obs.root_id=page.evidence_root_id
 ORDER BY relation_seen DESC NULLS LAST,relation_id DESC`), args...)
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
		row["data_root_id"] = row["evidence_root_id"]
		row["data_root_name"] = row["evidence_root_name"]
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
  WHERE ($1::bigint=0 OR j.root_id=$1) AND ($2::bigint=0 OR e.project_id=$2) AND a.project_id=e.project_id AND ($3='' OR e.category=$3)
 AND ($4='' OR a.kind=$4 OR ($4='ports' AND a.kind IN ('endpoint','service'))) AND ($5::bigint=0 OR e.id<$5)
 ORDER BY e.id DESC LIMIT 51`
	if s.Store.Local != nil {
		query = `SELECT e.*,a.kind,a.key,j.scan_id,j.stage,j.root_id,r.name root_name,p.name project_name FROM events e JOIN assets a ON a.id=e.asset_id JOIN jobs j ON j.id=e.job_id JOIN roots r ON r.id=j.root_id JOIN projects p ON p.id=a.project_id
 WHERE ($1=0 OR j.root_id=$1) AND ($2=0 OR e.project_id=$2) AND a.project_id=e.project_id AND ($3='' OR e.category=$3) AND ($4='' OR a.kind=$4 OR ($4='ports' AND a.kind IN ('endpoint','service'))) AND ($5=0 OR e.id<$5) ORDER BY e.id DESC LIMIT 51`
	}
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
	e := s.saveReviews(r, 0, []int64{id(r)}, body.Status, body.Note)
	if e != nil {
		fail(w, reviewErrorStatus(e), e)
		return
	}
	reply(w, 200, map[string]any{"status": body.Status})
}
