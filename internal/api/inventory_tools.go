package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"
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
	filter := ` WHERE view_kind=$3 AND ($4='' OR key LIKE '%'||$4||'%' OR data LIKE '%'||$4||'%' OR service_data LIKE '%'||$4||'%')
 AND ($5='' OR review_status=$5) AND ($6='' OR ($6='inactive' AND inactive) OR ($6='observed' AND NOT inactive))
 AND ($7='' OR coalesce(CAST(data->>'port' AS TEXT),CAST(easm_port(key) AS TEXT))=$7)
 AND ($8='' OR coalesce(service_data,data)->>'name' LIKE '%'||$8||'%')
 AND (($9='' AND $10='') OR EXISTS(SELECT 1 FROM json_each(CASE WHEN json_type(data,'$.backends')='array' THEN data->'backends' ELSE '[]' END) b
 WHERE ($9='' OR CAST(b.value->>'status_code' AS TEXT)=$9) AND ($10='' OR b.value->>'webserver' LIKE '%'||$10||'%' OR EXISTS(SELECT 1 FROM json_each(CASE WHEN json_type(b.value,'$.tech')='array' THEN b.value->'tech' ELSE '[]' END) t WHERE t.value LIKE '%'||$10||'%'))))
 AND ($11='' OR easm_time(data->>'not_after')>=easm_time($11)) AND ($12='' OR easm_time(data->>'not_after')<easm_time($12)+86400000000)
 AND ($13='' OR ($13='unlinked' AND roots='[]') OR ($13='linked' AND roots<>'[]')) AND ($14='' OR data->>'status'=$14) AND ($15='' OR risk_review_status=$15) AND (` + networkFilter + `)`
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
	s.localExportInventory(w, r, s.sortedInventory(r, filter), order, args)
}

var errReviewScope = errors.New("one or more assets are outside the selected scope")

func reviewErrorStatus(e error) int {
	if errors.Is(e, errReviewScope) {
		return 404
	}
	return 500
}

func (s *Server) saveReviews(r *http.Request, root int64, ids []int64, status, note string) error {
	return s.localSaveReviews(r, root, ids, status, note)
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

func (s *Server) reviewHistory(w http.ResponseWriter, r *http.Request) { s.localReviewHistory(w, r) }
