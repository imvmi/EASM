package api

import (
	"fmt"
	"net/http"
	"strconv"
)

// Membership is evidence-based, not a suffix match or a traversal through a
// shared IP. Relations are cumulative; this API intentionally is not a snapshot
// of an individual scan or an assertion of current ownership.
const rootMembers = `WITH members AS (
 SELECT asset_id AS id FROM observations WHERE root_id=$1
 UNION SELECT from_asset FROM relations WHERE root_id=$1
 UNION SELECT to_asset FROM relations WHERE root_id=$1
) `

func nonnegativeQuery(r *http.Request, name string) (int64, error) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return 0, nil
	}
	n, e := strconv.ParseInt(v, 10, 64)
	if e != nil || n < 0 {
		return 0, fmt.Errorf("invalid %s", name)
	}
	return n, nil
}

func (s *Server) assetRoots(w http.ResponseWriter, r *http.Request) {
	pid, e := nonnegativeQuery(r, "project_id")
	if e != nil {
		fail(w, 400, e)
		return
	}
	size, offset := page(r)
	s.list(w, r, s.Store.SQL(`SELECT r.id,r.name,r.enabled,r.project_id,p.name project_name,
 count(*) OVER() total FROM roots r JOIN projects p ON p.id=r.project_id
 WHERE ($1::bigint=0 OR r.project_id=$1) AND ($2='' OR r.name ILIKE '%'||$2||'%')
 ORDER BY p.name,r.name,r.id LIMIT $3 OFFSET $4`, `SELECT r.id,r.name,r.enabled,r.project_id,p.name project_name,count(*) OVER() total
 FROM roots r JOIN projects p ON p.id=r.project_id WHERE ($1=0 OR r.project_id=$1) AND ($2='' OR r.name LIKE '%'||$2||'%') ORDER BY p.name,r.name,r.id LIMIT $3 OFFSET $4`), pid, r.URL.Query().Get("q"), size, offset)
}

func (s *Server) assetGraph(w http.ResponseWriter, r *http.Request) {
	rootID := id(r)
	if rootID <= 0 {
		fail(w, 400, fmt.Errorf("invalid root id"))
		return
	}
	parent, e := nonnegativeQuery(r, "asset_id")
	if e != nil {
		fail(w, 400, e)
		return
	}
	cursor, e := nonnegativeQuery(r, "cursor")
	if e != nil {
		fail(w, 400, e)
		return
	}
	limit := 100
	if value := r.URL.Query().Get("limit"); value != "" {
		n, err := strconv.Atoi(value)
		if err != nil || n < 1 || n > 100 {
			fail(w, 400, fmt.Errorf("limit must be 1–100"))
			return
		}
		limit = n
	}
	q, kind := r.URL.Query().Get("q"), r.URL.Query().Get("kind")
	if len(q) > 256 || len(kind) > 64 {
		fail(w, 400, fmt.Errorf("search value too long"))
		return
	}
	roots, e := s.Store.Query(r.Context(), `SELECT r.id,r.name,r.enabled,r.project_id,p.name project_name
 FROM roots r JOIN projects p ON p.id=r.project_id WHERE r.id=$1`, rootID)
	if e != nil {
		fail(w, 500, e)
		return
	}
	if len(roots) == 0 {
		fail(w, 404, fmt.Errorf("root not found"))
		return
	}
	pid := roots[0]["project_id"]
	if parent == 0 && kind == "" && q == "" {
		groups, err := s.Store.Query(r.Context(), rootMembers+`SELECT a.kind,count(*) total
 FROM members m JOIN assets a ON a.id=m.id WHERE a.project_id=$2 GROUP BY a.kind ORDER BY a.kind`, rootID, pid)
		if err != nil {
			fail(w, 500, err)
			return
		}
		reply(w, 200, map[string]any{"root": roots[0], "groups": groups})
		return
	}
	if parent != 0 {
		members, err := s.Store.Query(r.Context(), rootMembers+`SELECT a.id FROM members m JOIN assets a ON a.id=m.id
 WHERE a.id=$2 AND a.project_id=$3`, rootID, parent, pid)
		if err != nil {
			fail(w, 500, err)
			return
		}
		if len(members) == 0 {
			fail(w, 404, fmt.Errorf("asset not associated with this root"))
			return
		}
	}
	// Bound each expansion before computing shared-root counts. Cursors use the
	// immutable asset/edge ID, so later inserts do not shift previously read pages.
	var query string
	var args []any
	if parent == 0 {
		query = rootMembers + `, nodes AS (
 SELECT a.id,a.kind,a.key,a.data,a.inactive,a.first_seen,a.last_seen,
 a.id cursor_id,NULL::bigint relation_id,NULL::text relation_type,
 NULL::timestamptz relation_first_seen,NULL::timestamptz relation_last_seen,NULL::bigint scan_id
 FROM members m JOIN assets a ON a.id=m.id WHERE a.project_id=$2 AND a.id>$3
 AND ($4='' OR a.kind=$4) AND ($5='' OR a.key ILIKE '%'||$5||'%' OR a.data::text ILIKE '%'||$5||'%')
 ORDER BY a.id LIMIT $6
) `
		args = []any{rootID, pid, cursor, kind, q, limit + 1}
		if s.Store.Local != nil {
			query = rootMembers + `, nodes AS (
 SELECT a.id,a.kind,a.key,coalesce((SELECT o.data FROM observations o WHERE o.asset_id=a.id AND o.root_id=$1 ORDER BY o.observed_at DESC,o.id DESC LIMIT 1),a.data) data,a.inactive,a.first_seen,a.last_seen,
 a.id cursor_id,NULL relation_id,NULL relation_type,NULL relation_first_seen,NULL relation_last_seen,NULL scan_id
 FROM members m JOIN assets a ON a.id=m.id WHERE a.project_id=$2 AND a.id>$3 AND ($4='' OR a.kind=$4)
 AND ($5='' OR a.key LIKE '%'||$5||'%' OR coalesce((SELECT o.data FROM observations o WHERE o.asset_id=a.id AND o.root_id=$1 ORDER BY o.observed_at DESC,o.id DESC LIMIT 1),a.data) LIKE '%'||$5||'%')
 ORDER BY a.id LIMIT $6) `
		}
	} else {
		query = `WITH nodes AS (
 SELECT a.id,a.kind,a.key,a.data,a.inactive,a.first_seen,a.last_seen,
 edge.id cursor_id,edge.id relation_id,edge.type relation_type,
 edge.first_seen relation_first_seen,edge.last_seen relation_last_seen,j.scan_id
 FROM relations edge JOIN assets a ON a.id=edge.to_asset JOIN jobs j ON j.id=edge.job_id
 WHERE edge.root_id=$1 AND edge.project_id=$2 AND a.project_id=$2 AND edge.from_asset=$3 AND edge.id>$4
 ORDER BY edge.id LIMIT $5
) `
		args = []any{rootID, pid, parent, cursor, limit + 1}
		if s.Store.Local != nil {
			query = `WITH nodes AS (
 SELECT a.id,a.kind,a.key,coalesce((SELECT o.data FROM observations o WHERE o.asset_id=a.id AND o.root_id=$1 ORDER BY o.observed_at DESC,o.id DESC LIMIT 1),a.data) data,a.inactive,a.first_seen,a.last_seen,
 edge.id cursor_id,edge.id relation_id,edge.type relation_type,edge.first_seen relation_first_seen,edge.last_seen relation_last_seen,j.scan_id
 FROM relations edge JOIN assets a ON a.id=edge.to_asset JOIN jobs j ON j.id=edge.job_id
 WHERE edge.root_id=$1 AND edge.project_id=$2 AND a.project_id=$2 AND edge.from_asset=$3 AND edge.id>$4 ORDER BY edge.id LIMIT $5) `
		}
	}
	query += `SELECT n.*,EXISTS(SELECT 1 FROM relations e JOIN assets target ON target.id=e.to_asset
 WHERE e.root_id=$1 AND e.project_id=$2 AND e.from_asset=n.id AND target.project_id=$2) has_children,
 (SELECT count(*) FROM (
   SELECT root_id FROM observations WHERE asset_id=n.id
   UNION SELECT root_id FROM relations WHERE from_asset=n.id
   UNION SELECT root_id FROM relations WHERE to_asset=n.id
 ) shared JOIN roots rr ON rr.id=shared.root_id WHERE rr.project_id=$2) root_count
 FROM nodes n ORDER BY n.cursor_id`
	rows, e := s.Store.Query(r.Context(), query, args...)
	if e != nil {
		fail(w, 500, e)
		return
	}
	hasMore := len(rows) > limit
	if hasMore {
		rows = rows[:limit]
	}
	var next any
	if hasMore {
		next = rows[len(rows)-1]["cursor_id"]
	}
	reply(w, 200, map[string]any{"root": roots[0], "rows": rows, "has_more": hasMore, "next_cursor": next})
}
