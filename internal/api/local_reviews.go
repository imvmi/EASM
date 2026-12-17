package api

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"time"

	"easm/internal/core"
	"easm/internal/storage/sqlite"
)

func (s *Server) localSaveReviews(r *http.Request, root int64, ids []int64, status, note string) error {
	ctx := r.Context()
	project, err := nonnegativeQuery(r, "project_id")
	if err != nil {
		return err
	}
	return s.Store.Local.Write(ctx, func(tx *sql.Tx) error {
		if root != 0 {
			if err := tx.QueryRowContext(ctx, "SELECT project_id FROM roots WHERE id=?", root).Scan(&project); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return errReviewScope
				}
				return err
			}
		}
		var count int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM assets a WHERE a.id IN (SELECT value FROM json_each(?)) AND (?=0 OR a.project_id=?)
 AND (?=0 OR EXISTS(SELECT 1 FROM observations WHERE asset_id=a.id AND root_id=?) OR EXISTS(SELECT 1 FROM relations WHERE root_id=? AND (from_asset=a.id OR to_asset=a.id)))`, string(core.JSON(ids)), project, project, root, root, root).Scan(&count); err != nil {
			return err
		}
		if count != len(ids) {
			return errReviewScope
		}
		now := sqlite.Timestamp(time.Now())
		_, err := tx.ExecContext(ctx, `INSERT INTO asset_reviews(asset_id,status,note,updated_by,updated_at)
 SELECT value,?,?,?,? FROM json_each(?) WHERE true ON CONFLICT(asset_id) DO UPDATE SET status=excluded.status,note=excluded.note,updated_by=excluded.updated_by,updated_at=excluded.updated_at`, status, note, current(r).ID, now, string(core.JSON(ids)))
		return err
	})
}

func (s *Server) localReviewHistory(w http.ResponseWriter, r *http.Request) {
	root, ok := s.inventoryRoot(w, r)
	if !ok {
		return
	}
	asset := pathNumber(r, "asset")
	if asset <= 0 {
		fail(w, 400, fmt.Errorf("invalid asset id"))
		return
	}
	var exists bool
	err := s.Store.ReadRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM assets a WHERE a.id=$3 AND ($2=0 OR a.project_id=$2) AND
 ($1=0 OR EXISTS(SELECT 1 FROM observations WHERE asset_id=a.id AND root_id=$1) OR EXISTS(SELECT 1 FROM relations WHERE root_id=$1 AND (from_asset=a.id OR to_asset=a.id))))`, id(r), root["project_id"], asset).Scan(&exists)
	if err != nil {
		fail(w, 500, err)
		return
	}
	if !exists {
		fail(w, 404, errReviewScope)
		return
	}
	before, err := nonnegativeQuery(r, "before")
	if err != nil {
		fail(w, 400, err)
		return
	}
	rows, err := s.Store.Query(r.Context(), `SELECT h.*,u.username FROM asset_review_history h JOIN users u ON u.id=h.updated_by WHERE h.asset_id=$1 AND ($2=0 OR h.id<$2) ORDER BY h.id DESC LIMIT 51`, asset, before)
	if err != nil {
		fail(w, 500, err)
		return
	}
	more := len(rows) > 50
	if more {
		rows = rows[:50]
	}
	reply(w, 200, map[string]any{"rows": rows, "has_more": more})
}

func (s *Server) localRiskReview(r *http.Request, status, note string) error {
	return s.Store.Local.Write(r.Context(), func(tx *sql.Tx) error {
		now := sqlite.Timestamp(time.Now())
		if _, err := tx.ExecContext(r.Context(), `INSERT INTO risk_reviews(asset_id,status,note,updated_by,updated_at) VALUES(?,?,?,?,?) ON CONFLICT(asset_id) DO UPDATE SET status=excluded.status,note=excluded.note,updated_by=excluded.updated_by,updated_at=excluded.updated_at`, id(r), status, note, current(r).ID, now); err != nil {
			return err
		}
		_, err := tx.ExecContext(r.Context(), `INSERT INTO risk_review_history(asset_id,status,note,updated_by,updated_at) VALUES(?,?,?,?,?)`, id(r), status, note, current(r).ID, now)
		return err
	})
}

func (s *Server) localMarkInactive(w http.ResponseWriter, r *http.Request, reason string) {
	err := s.Store.Local.Write(r.Context(), func(tx *sql.Tx) error {
		var project int64
		var name string
		if err := tx.QueryRowContext(r.Context(), "UPDATE assets SET inactive=1 WHERE id=? RETURNING project_id,key", id(r)).Scan(&project, &name); err != nil {
			return err
		}
		_, err := tx.ExecContext(r.Context(), "INSERT INTO system_events(project_id,message,created_at) VALUES(?,?,?)", project, fmt.Sprintf("%s marked %s inactive: %s", current(r).Username, name, reason), sqlite.Timestamp(time.Now()))
		return err
	})
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, 404, fmt.Errorf("asset not found"))
		return
	}
	if err != nil {
		fail(w, 500, err)
		return
	}
	reply(w, 200, map[string]bool{"ok": true})
}
