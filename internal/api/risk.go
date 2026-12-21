package api

import (
	"fmt"
	"net/http"
	"strings"
)

func (s *Server) riskReview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var exists bool
	if err := s.Store.ReadRow(ctx, "SELECT EXISTS(SELECT 1 FROM assets WHERE id=$1 AND kind='risk')", id(r)).Scan(&exists); err != nil {
		fail(w, 500, err)
		return
	}
	if !exists {
		fail(w, 404, fmt.Errorf("risk not found"))
		return
	}
	if r.Method == http.MethodPut {
		var body struct {
			Status string `json:"status"`
			Note   string `json:"note"`
		}
		if err := decode(w, r, &body); err != nil {
			fail(w, 400, err)
			return
		}
		if !oneOf(body.Status, "pending", "confirmed", "false_positive", "fixed") || len(strings.TrimSpace(body.Note)) < 3 || len(body.Note) > 4000 {
			fail(w, 400, fmt.Errorf("风险状态无效或核查依据不足（3–4000 字节）"))
			return
		}
		if err := s.localRiskReview(r, body.Status, body.Note); err != nil {
			fail(w, 500, err)
			return
		}
	}
	review, err := s.Store.Query(ctx, `SELECT v.*,u.username FROM risk_reviews v JOIN users u ON u.id=v.updated_by WHERE v.asset_id=$1`, id(r))
	if err != nil {
		fail(w, 500, err)
		return
	}
	history, err := s.Store.Query(ctx, `SELECT v.*,u.username FROM risk_review_history v JOIN users u ON u.id=v.updated_by WHERE v.asset_id=$1 ORDER BY v.id DESC LIMIT 50`, id(r))
	if err != nil {
		fail(w, 500, err)
		return
	}
	reply(w, 200, map[string]any{"review": review, "history": history})
}
