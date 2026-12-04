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
const inventoryCTE = rootMembers + `, scoped AS (
 SELECT a.id,a.project_id,a.kind,a.key,COALESCE(o.data,a.data) data,a.inactive,
 a.first_seen,a.last_seen,o.observed_at root_last_seen,
 CASE WHEN o.id IS NULL THEN 'project' ELSE 'root' END data_scope,
 COALESCE(v.status,'unreviewed') review_status,COALESCE(v.note,'') review_note,
 v.updated_at reviewed_at,u.username reviewed_by
 FROM members m JOIN assets a ON a.id=m.id
 LEFT JOIN LATERAL (SELECT id,data,observed_at FROM observations
 WHERE root_id=$1 AND asset_id=a.id ORDER BY observed_at DESC,id DESC LIMIT 1) o ON true
 LEFT JOIN asset_reviews v ON v.asset_id=a.id LEFT JOIN users u ON u.id=v.updated_by
 WHERE a.project_id=$2
), catalog AS (
 SELECT a.*,CASE WHEN a.kind IN ('endpoint','service') THEN 'ports' ELSE a.kind END view_kind,
 svc.id service_id,svc.data service_data
 FROM scoped a LEFT JOIN scoped svc ON a.kind='endpoint' AND svc.kind='service' AND svc.key=a.key
 WHERE a.kind<>'service' OR NOT EXISTS(SELECT 1 FROM scoped ep WHERE ep.kind='endpoint' AND ep.key=a.key)
) `

// Related assets are deduplicated before counting and sampling. No traversal
// through a shared IP may import another root's evidence.
const inventoryNeighbors = `, neighbors AS (
 SELECT DISTINCT n.id owner,b.id,b.kind,b.key,b.data,b.root_last_seen
 FROM nodes n JOIN relations e ON e.root_id=$1 AND e.project_id=$2
 AND (e.from_asset=n.id OR e.to_asset=n.id OR e.from_asset=n.service_id OR e.to_asset=n.service_id)
 JOIN scoped b ON b.id=CASE WHEN e.from_asset=n.id OR e.from_asset=n.service_id THEN e.to_asset ELSE e.from_asset END
 WHERE b.id<>n.id
 UNION
 SELECT n.id owner,b.id,b.kind,b.key,b.data,b.root_last_seen
 FROM nodes n JOIN relations exposed ON n.kind='endpoint' AND exposed.to_asset=n.id
 AND exposed.root_id=$1 AND exposed.project_id=$2 AND exposed.type='exposes'
 JOIN relations dns ON dns.to_asset=exposed.from_asset AND dns.root_id=$1 AND dns.project_id=$2 AND dns.type='resolves_to'
 JOIN scoped b ON b.id=dns.from_asset AND b.kind='domain'
 UNION
 SELECT n.id owner,b.id,b.kind,b.key,b.data,b.root_last_seen
 FROM nodes n JOIN relations exposed ON n.kind='ip' AND exposed.from_asset=n.id
 AND exposed.root_id=$1 AND exposed.project_id=$2 AND exposed.type='exposes'
 JOIN relations runs ON runs.from_asset=exposed.to_asset AND runs.root_id=$1 AND runs.project_id=$2 AND runs.type='runs'
 JOIN scoped b ON b.id=runs.to_asset AND b.kind='service'
), ranked AS (
 SELECT *,row_number() OVER(PARTITION BY owner,kind ORDER BY id) rn FROM neighbors
), summaries AS (
 SELECT owner,kind,count(*) total,
 jsonb_agg(jsonb_build_object('id',id,'key',key,'data',data) ORDER BY id) FILTER(WHERE rn<=5) samples
 FROM ranked GROUP BY owner,kind
) SELECT n.*,COALESCE((SELECT jsonb_object_agg(kind,jsonb_build_object('total',total,'samples',samples))
 FROM summaries WHERE owner=n.id),'{}'::jsonb) related FROM nodes n `

func (s *Server) inventoryRoot(w http.ResponseWriter, r *http.Request) (map[string]any, bool) {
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
	if r.URL.Query().Get("view") == "summary" {
		groups, e := s.Store.Query(r.Context(), inventoryCTE+`SELECT view_kind kind,count(*) total FROM catalog GROUP BY view_kind ORDER BY view_kind`, args...)
		if e != nil {
			fail(w, 500, e)
			return
		}
		scans, e := s.Store.Query(r.Context(), `SELECT s.id,s.status,s.created_at,s.finished_at FROM scans s WHERE s.project_id=$2 AND EXISTS(SELECT 1 FROM jobs j WHERE j.scan_id=s.id AND j.root_id=$1) ORDER BY s.id DESC LIMIT 1`, args...)
		if e != nil {
			fail(w, 500, e)
			return
		}
		changes, e := s.Store.Query(r.Context(), `SELECT e.category,count(*) total FROM events e JOIN jobs j ON j.id=e.job_id WHERE j.root_id=$1 AND e.project_id=$2 AND e.created_at>=now()-interval '7 days' GROUP BY e.category`, args...)
		if e != nil {
			fail(w, 500, e)
			return
		}
		reply(w, 200, map[string]any{"root": root, "groups": groups, "latest_scans": scans, "recent_changes": changes})
		return
	}
	filter, order, filters, e := inventoryFilter(r)
	if e != nil {
		fail(w, 400, e)
		return
	}
	size, offset := page(r)
	args = append(args, filters...)
	var total int64
	if e := s.Store.DB.QueryRow(r.Context(), inventoryCTE+`SELECT count(*) FROM catalog`+filter, args...).Scan(&total); e != nil {
		fail(w, 500, e)
		return
	}
	args = append(args, size, offset)
	query := inventoryCTE + `, nodes AS (SELECT * FROM catalog` + filter + ` ORDER BY ` + order + fmt.Sprintf(` LIMIT $%d OFFSET $%d)`, len(args)-1, len(args)) + inventoryNeighbors + ` ORDER BY ` + order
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
	rows, e := s.Store.Query(r.Context(), inventoryCTE+`, nodes AS (
 SELECT a.*,svc.id service_id,svc.data service_data FROM scoped a
 LEFT JOIN scoped svc ON a.kind='endpoint' AND svc.kind='service' AND svc.key=a.key WHERE a.id=$3
)`+inventoryNeighbors, id(r), root["project_id"], aid)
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
	obs, e := s.Store.Query(r.Context(), `SELECT o.*,j.scan_id,j.stage FROM observations o JOIN jobs j ON j.id=o.job_id WHERE o.root_id=$1 AND o.asset_id=$2 AND ($3::bigint=0 OR o.id<$3) ORDER BY o.id DESC LIMIT 51`, id(r), asset["id"], before)
	if e != nil {
		fail(w, 500, e)
		return
	}
	more := len(obs) > 50
	if more {
		obs = obs[:50]
	}
	reply(w, 200, map[string]any{"root": root, "asset": asset, "observations": obs, "has_more": more})
}

func (s *Server) rootInventoryLinks(w http.ResponseWriter, r *http.Request) {
	root, asset, ok := s.inventoryAsset(w, r)
	if !ok {
		return
	}
	kind := r.URL.Query().Get("kind")
	if !oneOf(kind, "", "dns", "tls", "domain", "ip", "endpoint", "service", "web", "certificate", "candidate") {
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
 SELECT b.*,e.type relation_type,e.last_seen relation_seen,e.id relation_id,
 CASE WHEN e.from_asset=$3 OR e.from_asset=$4 THEN 'out' ELSE 'in' END direction
 FROM relations e JOIN scoped b ON b.id=CASE WHEN e.from_asset=$3 OR e.from_asset=$4 THEN e.to_asset ELSE e.from_asset END
 WHERE e.root_id=$1 AND e.project_id=$2 AND (e.from_asset=$3 OR e.to_asset=$3 OR e.from_asset=$4 OR e.to_asset=$4)
 UNION ALL
 SELECT b.*,'resolves_via_ip' relation_type,least(exposed.last_seen,dns.last_seen) relation_seen,-dns.id relation_id,'in' direction
 FROM scoped n JOIN relations exposed ON n.kind='endpoint' AND n.id=$3 AND exposed.to_asset=n.id
 AND exposed.root_id=$1 AND exposed.project_id=$2 AND exposed.type='exposes'
 JOIN relations dns ON dns.to_asset=exposed.from_asset AND dns.root_id=$1 AND dns.project_id=$2 AND dns.type='resolves_to'
 JOIN scoped b ON b.id=dns.from_asset AND b.kind='domain'
 UNION ALL
 SELECT b.*,'service_via_endpoint' relation_type,least(exposed.last_seen,runs.last_seen) relation_seen,-runs.id relation_id,'out' direction
 FROM scoped n JOIN relations exposed ON n.kind='ip' AND n.id=$3 AND exposed.from_asset=n.id
 AND exposed.root_id=$1 AND exposed.project_id=$2 AND exposed.type='exposes'
 JOIN relations runs ON runs.from_asset=exposed.to_asset AND runs.root_id=$1 AND runs.project_id=$2 AND runs.type='runs'
 JOIN scoped b ON b.id=runs.to_asset AND b.kind='service'
 UNION ALL
 SELECT b.*,'web_tls_backend' relation_type,b.root_last_seen relation_seen,-b.id relation_id,'out' direction FROM scoped b
 WHERE $5<>'' AND b.kind='tls' AND b.data->>'host'=$5 AND b.data->>'port'=$6
 AND EXISTS(SELECT 1 FROM scoped web,jsonb_array_elements(CASE WHEN jsonb_typeof(web.data->'backends')='array' THEN web.data->'backends' ELSE '[]'::jsonb END) backend
 WHERE web.id=$3 AND backend->>'ip'=b.data->>'ip')
), filtered AS (SELECT * FROM direct WHERE ($7='' OR kind=$7)) `
	args := []any{id(r), root["project_id"], asset["id"], asset["service_id"], host, port, kind}
	var total int64
	if e := s.Store.DB.QueryRow(r.Context(), cte+`SELECT count(*) FROM filtered`, args...).Scan(&total); e != nil {
		fail(w, 500, e)
		return
	}
	args = append(args, size, offset)
	rows, e := s.Store.Query(r.Context(), cte+`SELECT * FROM filtered ORDER BY relation_seen DESC NULLS LAST,relation_id DESC LIMIT $8 OFFSET $9`, args...)
	if e != nil {
		fail(w, 500, e)
		return
	}
	reply(w, 200, map[string]any{"rows": rows, "total": total})
}

func (s *Server) rootChanges(w http.ResponseWriter, r *http.Request) {
	root, ok := s.inventoryRoot(w, r)
	if !ok {
		return
	}
	category, kind := r.URL.Query().Get("category"), r.URL.Query().Get("kind")
	if !oneOf(category, "", "initial", "new", "changed", "reappeared") || !oneOf(kind, "", "domain", "ip", "ports", "web", "certificate", "candidate", "dns", "tls") {
		fail(w, 400, fmt.Errorf("invalid event filter"))
		return
	}
	before, e := nonnegativeQuery(r, "before")
	if e != nil {
		fail(w, 400, e)
		return
	}
	rows, e := s.Store.Query(r.Context(), `SELECT e.*,a.kind,a.key,j.scan_id,j.stage FROM events e JOIN assets a ON a.id=e.asset_id JOIN jobs j ON j.id=e.job_id
 WHERE j.root_id=$1 AND e.project_id=$2 AND a.project_id=$2 AND ($3='' OR e.category=$3)
 AND ($4='' OR a.kind=$4 OR ($4='ports' AND a.kind IN ('endpoint','service'))) AND ($5::bigint=0 OR e.id<$5)
 ORDER BY e.id DESC LIMIT 51`, id(r), root["project_id"], category, kind, before)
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
