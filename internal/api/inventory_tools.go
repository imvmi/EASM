package api

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// The table and export share exactly one filter implementation.
func inventoryFilter(r *http.Request) (string, string, []any, error) {
	q := r.URL.Query()
	networkFilter, err := inventoryNetworkFilter(r)
	if err != nil {
		return "", "", nil, err
	}
	if !oneOf(q.Get("include_redirects"), "", "false", "true") || q.Get("include_redirects") != "" && q.Get("kind") != "web" {
		return "", "", nil, fmt.Errorf("invalid redirect filter")
	}
	kind, review, activity := q.Get("kind"), q.Get("review"), q.Get("activity")
	invalid := func() (string, string, []any, error) { return "", "", nil, fmt.Errorf("invalid inventory filter") }
	if !oneOf(kind, "domain", "ip", "ports", "web", "certificate", "candidate", "dns", "tls", "risk") || !oneOf(q.Get("association"), "", "linked", "unlinked") || !oneOf(review, "", "unreviewed", "confirmed", "dependency", "excluded") || !oneOf(activity, "", "observed", "inactive") || len(q.Get("q")) > 256 || len(q.Get("tech")) > 100 || len(q.Get("service")) > 100 {
		return invalid()
	}
	order, err := inventoryOrder(r)
	if err != nil {
		return invalid()
	}
	if !oneOf(q.Get("risk_status"), "", "open", "clear", "inconclusive") || !oneOf(q.Get("risk_review"), "", "pending", "confirmed", "false_positive", "fixed") || (q.Get("risk_status") != "" || q.Get("risk_review") != "") && kind != "risk" {
		return invalid()
	}
	for _, f := range []struct {
		name, kind string
		min, max   int
	}{{"port", "ports", 1, 65535}, {"http_status", "web", 100, 599}} {
		if v := q.Get(f.name); v != "" {
			n, e := strconv.Atoi(v)
			if e != nil || n < f.min || n > f.max || kind != f.kind {
				return invalid()
			}
		}
	}
	if q.Get("tech") != "" && kind != "web" || q.Get("service") != "" && kind != "ports" {
		return invalid()
	}
	for _, f := range []string{"expires_from", "expires_to"} {
		if v := q.Get(f); v != "" {
			if _, e := time.Parse("2006-01-02", v); e != nil || kind != "certificate" {
				return invalid()
			}
		}
	}
	if q.Get("expires_from") != "" && q.Get("expires_to") != "" && q.Get("expires_from") > q.Get("expires_to") {
		return invalid()
	}
	filter := ` WHERE view_kind=$3 AND ($4='' OR key ILIKE '%'||$4||'%' OR data::text ILIKE '%'||$4||'%' OR service_data::text ILIKE '%'||$4||'%')
 AND ($5='' OR review_status=$5) AND ($6='' OR ($6='inactive' AND inactive) OR ($6='observed' AND NOT inactive))
 AND ($7='' OR COALESCE(data->>'port',substring(key from ':([0-9]+)$'))=$7)
 AND ($8='' OR COALESCE(service_data,data)->>'name' ILIKE '%'||$8||'%')
 AND (($9='' AND $10='') OR EXISTS(SELECT 1 FROM jsonb_array_elements(CASE WHEN jsonb_typeof(data->'backends')='array' THEN data->'backends' ELSE '[]'::jsonb END) b
 WHERE ($9='' OR b->>'status_code'=$9) AND ($10='' OR b->>'webserver' ILIKE '%'||$10||'%' OR EXISTS(SELECT 1 FROM jsonb_array_elements_text(CASE WHEN jsonb_typeof(b->'tech')='array' THEN b->'tech' ELSE '[]'::jsonb END) t WHERE t ILIKE '%'||$10||'%'))))
 AND ($11='' OR (CASE WHEN pg_input_is_valid(data->>'not_after','timestamp with time zone') THEN (data->>'not_after')::timestamptz END)>=NULLIF($11,'')::date::timestamp AT TIME ZONE 'UTC')
 AND ($12='' OR (CASE WHEN pg_input_is_valid(data->>'not_after','timestamp with time zone') THEN (data->>'not_after')::timestamptz END)<(NULLIF($12,'')::date+1)::timestamp AT TIME ZONE 'UTC')`
	filter += ` AND ($13='' OR ($13='unlinked' AND roots='[]'::jsonb) OR ($13='linked' AND roots<>'[]'::jsonb))`
	filter += ` AND ($14='' OR data->>'status'=$14) AND ($15='' OR risk_review_status=$15)`
	filter += ` AND (` + networkFilter + `)`
	if q.Get("include_redirects") != "true" {
		filter += ` AND redirect_target_id IS NULL`
	}
	return filter, order, []any{kind, q.Get("q"), review, activity, q.Get("port"), q.Get("service"), q.Get("http_status"), q.Get("tech"), q.Get("expires_from"), q.Get("expires_to"), q.Get("association"), q.Get("risk_status"), q.Get("risk_review")}, nil
}

func (s *Server) exportInventory(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	r = r.WithContext(ctx)
	root, ok := s.inventoryRoot(w, r)
	if !ok {
		return
	}
	filter, order, filters, e := s.filterInventory(r)
	if e != nil {
		fail(w, 400, e)
		return
	}
	args := append([]any{id(r), root["project_id"]}, filters...)
	if s.Store.Local != nil {
		s.localExportInventory(w, r, s.sortedInventory(r, filter), order, args)
		return
	}
	// One statement provides a consistent snapshot; pgx streams rows rather
	// than accumulating the full filtered result in the API's memory.
	rows, e := s.Store.DB.Query(r.Context(), inventorySortCTE(r, filter)+` SELECT kind,key,review_status,review_note,root_last_seen,data,service_data,project_id,project_name,roots,CASE WHEN kind='risk' THEN risk_review_status END risk_review_status,risk_review_note,redirect_target_key,redirect_count,network_scope,network_evidence FROM ordered ORDER BY `+order, args...)
	if e != nil {
		fail(w, 500, e)
		return
	}
	defer rows.Close()
	// Large exports may exceed the API's ordinary 60-second response deadline.
	http.NewResponseController(w).SetWriteDeadline(time.Now().Add(10 * time.Minute))
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="inventory.csv"`)
	w.Write([]byte("\xef\xbb\xbf"))
	c := csv.NewWriter(w)
	c.Write([]string{"kind", "key", "review_status", "review_note", "root_last_seen", "data", "service_data", "project_id", "project_name", "roots", "risk_review_status", "risk_review_note", "redirect_target_key", "redirect_count", "network_scope", "network_evidence"})
	for rows.Next() {
		vals, err := rows.Values()
		if err != nil {
			slog.Error("inventory export", "error", err)
			panic(http.ErrAbortHandler)
		}
		line := make([]string, len(vals))
		for i, v := range vals {
			switch x := v.(type) {
			case nil:
			case string:
				line[i] = x
			case time.Time:
				line[i] = x.Format(time.RFC3339)
			default:
				b, _ := json.Marshal(x)
				line[i] = string(b)
			}
			trimmed := strings.TrimLeft(line[i], " ")
			if len(trimmed) > 0 && strings.ContainsRune("=+-@\t\r\n", rune(trimmed[0])) {
				line[i] = "'" + line[i]
			}
		}
		if e = c.Write(line); e != nil {
			return
		}
	}
	if e = rows.Err(); e != nil {
		slog.Error("inventory export", "error", e)
		panic(http.ErrAbortHandler)
	}
	c.Flush()
}

var errReviewScope = errors.New("one or more assets are outside the selected scope")

func reviewErrorStatus(e error) int {
	if errors.Is(e, errReviewScope) {
		return 404
	}
	return 500
}

func (s *Server) saveReviews(r *http.Request, root int64, ids []int64, status, note string) error {
	if s.Store.Local != nil {
		return s.localSaveReviews(r, root, ids, status, note)
	}
	ctx := r.Context()
	tx, e := s.Store.DB.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	query := `SELECT id FROM assets WHERE id=ANY($1::bigint[]) ORDER BY id FOR UPDATE`
	args := []any{ids}
	if root != 0 {
		query = rootMembers + ` SELECT a.id FROM assets a JOIN members m ON m.id=a.id WHERE a.project_id=$2 AND a.id=ANY($3::bigint[]) ORDER BY a.id FOR UPDATE OF a`
		var pid int64
		if e = tx.QueryRow(ctx, "SELECT project_id FROM roots WHERE id=$1", root).Scan(&pid); e != nil {
			return e
		}
		args = []any{root, pid, ids}
	} else if r.PathValue("id") == "" {
		pid, err := nonnegativeQuery(r, "project_id")
		if err != nil {
			return err
		}
		query = `SELECT id FROM assets WHERE id=ANY($1::bigint[]) AND ($2::bigint=0 OR project_id=$2) ORDER BY id FOR UPDATE`
		args = append(args, pid)
	}
	rows, e := tx.Query(ctx, query, args...)
	if e != nil {
		return e
	}
	locked, e := pgx.CollectRows(rows, pgx.RowTo[int64])
	if e != nil {
		return e
	}
	if len(locked) != len(ids) {
		return errReviewScope
	}
	_, e = tx.Exec(ctx, `INSERT INTO asset_reviews(asset_id,status,note,updated_by)
 SELECT unnest($1::bigint[]),$2,$3,$4 ON CONFLICT(asset_id) DO UPDATE SET status=excluded.status,note=excluded.note,updated_by=excluded.updated_by,updated_at=clock_timestamp()`, ids, status, note, current(r).ID)
	if e != nil {
		return e
	}
	return tx.Commit(ctx)
}

func (s *Server) bulkReview(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.inventoryRoot(w, r); !ok {
		return
	}
	var body struct {
		IDs    []int64 `json:"ids"`
		Status string  `json:"status"`
		Note   string  `json:"note"`
	}
	if e := decode(w, r, &body); e != nil {
		fail(w, 400, e)
		return
	}
	if len(body.IDs) == 0 || len(body.IDs) > 200 || !oneOf(body.Status, "unreviewed", "confirmed", "dependency", "excluded") || len(body.Note) > 4000 {
		fail(w, 400, fmt.Errorf("invalid batch (1–200 assets required)"))
		return
	}
	seen := map[int64]bool{}
	for _, id := range body.IDs {
		if id <= 0 || seen[id] {
			fail(w, 400, fmt.Errorf("invalid or duplicate asset id"))
			return
		}
		seen[id] = true
	}
	if e := s.saveReviews(r, id(r), body.IDs, body.Status, body.Note); e != nil {
		fail(w, reviewErrorStatus(e), e)
		return
	}
	reply(w, 200, map[string]any{"updated": len(body.IDs)})
}

func (s *Server) reviewHistory(w http.ResponseWriter, r *http.Request) {
	if s.Store.Local != nil {
		s.localReviewHistory(w, r)
		return
	}
	_, asset, ok := s.inventoryAsset(w, r)
	if !ok {
		return
	}
	before, e := nonnegativeQuery(r, "before")
	if e != nil {
		fail(w, 400, e)
		return
	}
	rows, e := s.Store.Query(r.Context(), `SELECT h.*,u.username FROM asset_review_history h JOIN users u ON u.id=h.updated_by WHERE h.asset_id=$1 AND ($2::bigint=0 OR h.id<$2) ORDER BY h.id DESC LIMIT 51`, asset["id"], before)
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
