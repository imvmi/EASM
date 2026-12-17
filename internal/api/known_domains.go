package api

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"easm/internal/storage/sqlite"
	"easm/internal/store"
)

func (s *Server) knownDomainImport(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Domains   []string `json:"domains"`
		RootID    int64    `json:"root_id"`
		Note      string   `json:"note"`
		Token     string   `json:"token"`
		Immediate bool     `json:"immediate"`
	}
	if e := decode(w, r, &in); e != nil {
		fail(w, 400, e)
		return
	}
	if id(r) <= 0 || in.RootID < 0 || len(in.Note) > 1000 {
		fail(w, 400, fmt.Errorf("项目、根域名或备注无效"))
		return
	}
	if strings.HasSuffix(r.URL.Path, "/preview") {
		p, e := s.Store.PreviewKnownDomains(r.Context(), id(r), in.RootID, in.Domains)
		if e != nil {
			fail(w, 400, e)
			return
		}
		reply(w, 200, p)
		return
	}
	ids, e := s.Store.ImportKnownDomains(r.Context(), id(r), in.RootID, current(r).ID, in.Domains, in.Note, in.Token)
	if e != nil {
		status := 400
		if errors.Is(e, store.ErrKnownPreviewChanged) {
			status = 409
		}
		fail(w, status, e)
		return
	}
	var scan int64
	scanError := ""
	if in.Immediate {
		scan, e = s.Store.StartKnownDomainScan(r.Context(), id(r), ids)
		if e != nil {
			scanError = e.Error()
			if store.IsConflict(e) {
				scanError = "项目已有进行中的扫描。域名已导入，可在任务结束后从“已知域名”管理中立即检测，或等待后续周期扫描。"
			}
		}
	}
	reply(w, 200, map[string]any{"ids": ids, "count": len(ids), "scan_id": scan, "scan_error": scanError})
}

func (s *Server) knownDomains(w http.ResponseWriter, r *http.Request) {
	root, e := nonnegativeQuery(r, "root_id")
	if e != nil {
		fail(w, 400, e)
		return
	}
	q := r.URL.Query().Get("q")
	if len(q) > 256 {
		fail(w, 400, fmt.Errorf("查询过长"))
		return
	}
	if s.Store.Local != nil {
		s.localKnownDomains(w, r, root, q)
		return
	}
	var exists bool
	if e = s.Store.DB.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM projects WHERE id=$1) AND ($2::bigint=0 OR EXISTS(SELECT 1 FROM roots WHERE id=$2 AND project_id=$1))`, id(r), root).Scan(&exists); e != nil {
		fail(w, 500, e)
		return
	}
	if !exists {
		fail(w, 404, fmt.Errorf("项目或根域名不存在"))
		return
	}
	size, offset := page(r)
	filter := ` FROM known_domains k WHERE k.project_id=$1 AND ($2::bigint=0 OR k.root_id=$2) AND ($3='' OR k.name ILIKE '%'||$3||'%' OR k.note ILIKE '%'||$3||'%')`
	var total int64
	if e = s.Store.DB.QueryRow(r.Context(), `SELECT count(*)`+filter, id(r), root, q).Scan(&total); e != nil {
		fail(w, 500, e)
		return
	}
	rows, e := s.Store.Query(r.Context(), `WITH selected AS (SELECT k.*`+filter+` ORDER BY k.id DESC LIMIT $4 OFFSET $5)
 SELECT k.*,r.name root_name,r.enabled root_enabled,u.username created_by_name,
 last_scan.id last_scan_id,last_scan.status last_scan_status,
 (SELECT max(o.observed_at) FROM observations o JOIN assets a ON a.id=o.asset_id JOIN jobs j ON j.id=o.job_id
 WHERE o.root_id=k.root_id AND a.project_id=k.project_id AND a.kind='dns' AND a.key=k.name AND o.generation=j.generation) last_checked_at
 FROM selected k JOIN roots r ON r.id=k.root_id JOIN users u ON u.id=k.created_by
 LEFT JOIN LATERAL (SELECT s.id,s.status FROM scan_known_domains sk JOIN scans s ON s.id=sk.scan_id WHERE sk.seed_id=k.id ORDER BY s.id DESC LIMIT 1) last_scan ON true ORDER BY k.id DESC`, id(r), root, q, size, offset)
	if e != nil {
		fail(w, 500, e)
		return
	}
	reply(w, 200, map[string]any{"rows": rows, "total": total})
}

func (s *Server) updateKnownDomain(w http.ResponseWriter, r *http.Request) {
	seed, e := strconv.ParseInt(r.PathValue("seed"), 10, 64)
	if e != nil || seed <= 0 {
		fail(w, 400, fmt.Errorf("invalid seed id"))
		return
	}
	var in struct {
		Enabled *bool   `json:"enabled"`
		Note    *string `json:"note"`
	}
	if e = decode(w, r, &in); e != nil {
		fail(w, 400, e)
		return
	}
	if in.Enabled == nil && in.Note == nil || in.Note != nil && len(*in.Note) > 1000 {
		fail(w, 400, fmt.Errorf("请指定启用状态或有效备注"))
		return
	}
	if s.Store.Local != nil {
		var count int64
		err := s.Store.Local.Write(r.Context(), func(tx *sql.Tx) error {
			tag, e := tx.ExecContext(r.Context(), `UPDATE known_domains SET enabled=coalesce(?,enabled),note=coalesce(?,note),updated_by=?,updated_at=? WHERE id=? AND project_id=?`, in.Enabled, in.Note, current(r).ID, sqlite.Timestamp(time.Now()), seed, id(r))
			if e != nil {
				return e
			}
			count, e = tag.RowsAffected()
			return e
		})
		if err != nil {
			fail(w, 500, err)
			return
		}
		if count == 0 {
			fail(w, 404, fmt.Errorf("已知域名不存在"))
			return
		}
		reply(w, 200, map[string]bool{"ok": true})
		return
	}
	tx, e := s.Store.DB.Begin(r.Context())
	if e != nil {
		fail(w, 500, e)
		return
	}
	defer tx.Rollback(r.Context())
	if _, e = tx.Exec(r.Context(), `SELECT id FROM projects WHERE id=$1 FOR UPDATE`, id(r)); e != nil {
		fail(w, 500, e)
		return
	}
	tag, e := tx.Exec(r.Context(), `UPDATE known_domains SET enabled=COALESCE($3,enabled),note=COALESCE($4,note),updated_by=$5,updated_at=now() WHERE id=$2 AND project_id=$1`, id(r), seed, in.Enabled, in.Note, current(r).ID)
	if e != nil {
		fail(w, 500, e)
		return
	}
	if tag.RowsAffected() == 0 {
		fail(w, 404, fmt.Errorf("已知域名不存在"))
		return
	}
	if e = tx.Commit(r.Context()); e != nil {
		fail(w, 500, e)
		return
	}
	reply(w, 200, map[string]bool{"ok": true})
}

func (s *Server) localKnownDomains(w http.ResponseWriter, r *http.Request, root int64, q string) {
	var exists bool
	if err := s.Store.ReadRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM projects WHERE id=$1) AND ($2=0 OR EXISTS(SELECT 1 FROM roots WHERE id=$2 AND project_id=$1))`, id(r), root).Scan(&exists); err != nil {
		fail(w, 500, err)
		return
	}
	if !exists {
		fail(w, 404, fmt.Errorf("项目或根域名不存在"))
		return
	}
	size, offset := page(r)
	filter := ` FROM known_domains k WHERE k.project_id=$1 AND ($2=0 OR k.root_id=$2) AND ($3='' OR k.name LIKE '%'||$3||'%' OR k.note LIKE '%'||$3||'%')`
	var total int64
	if err := s.Store.ReadRow(r.Context(), `SELECT count(*)`+filter, id(r), root, q).Scan(&total); err != nil {
		fail(w, 500, err)
		return
	}
	rows, err := s.Store.Query(r.Context(), `WITH selected AS (SELECT k.*`+filter+` ORDER BY k.id DESC LIMIT $4 OFFSET $5)
 SELECT k.*,r.name root_name,r.enabled root_enabled,u.username created_by_name,last_scan.id last_scan_id,last_scan.status last_scan_status,
 (SELECT max(o.observed_at) FROM observations o JOIN assets a ON a.id=o.asset_id JOIN jobs j ON j.id=o.job_id
 WHERE o.root_id=k.root_id AND a.project_id=k.project_id AND a.kind='dns' AND a.key=k.name AND o.generation=j.generation) last_checked_at
 FROM selected k JOIN roots r ON r.id=k.root_id LEFT JOIN users u ON u.id=k.created_by
 LEFT JOIN scans last_scan ON last_scan.id=(SELECT max(sk.scan_id) FROM scan_known_domains sk WHERE sk.seed_id=k.id) ORDER BY k.id DESC`, id(r), root, q, size, offset)
	if err != nil {
		fail(w, 500, err)
		return
	}
	reply(w, 200, map[string]any{"rows": rows, "total": total})
}

func (s *Server) scanKnownDomains(w http.ResponseWriter, r *http.Request) {
	var in struct {
		IDs []int64 `json:"ids"`
	}
	if e := decode(w, r, &in); e != nil {
		fail(w, 400, e)
		return
	}
	scan, e := s.Store.StartKnownDomainScan(r.Context(), id(r), in.IDs)
	if e != nil {
		if store.IsConflict(e) {
			fail(w, 409, fmt.Errorf("项目已有进行中的扫描，请结束后重试"))
		} else {
			fail(w, 400, e)
		}
		return
	}
	reply(w, 200, map[string]any{"scan_id": scan})
}
