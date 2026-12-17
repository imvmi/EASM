package api

import (
	"fmt"
	"net/http"
	"strings"
)

// Automatic inactivity needs affirmative coverage evidence. Until then an analyst
// can record a reviewed inactive state; the next observation emits reappeared.
func (s *Server) markInactive(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Reason string `json:"reason"`
	}
	if e := decode(w, r, &in); e != nil {
		fail(w, 400, e)
		return
	}
	in.Reason = strings.TrimSpace(in.Reason)
	if len(in.Reason) < 3 || len(in.Reason) > 1000 {
		fail(w, 400, fmt.Errorf("provide a reason of 3–1000 bytes"))
		return
	}
	if s.Store.Local != nil {
		s.localMarkInactive(w, r, in.Reason)
		return
	}
	tx, e := s.Store.DB.Begin(r.Context())
	if e != nil {
		fail(w, 500, e)
		return
	}
	defer tx.Rollback(r.Context())
	var project int64
	var name string
	e = tx.QueryRow(r.Context(), "UPDATE assets SET inactive=true WHERE id=$1 RETURNING project_id,key", id(r)).Scan(&project, &name)
	if e != nil {
		fail(w, 404, fmt.Errorf("asset not found"))
		return
	}
	_, e = tx.Exec(r.Context(), "INSERT INTO system_events(project_id,message) VALUES($1,$2)", project, fmt.Sprintf("%s marked %s inactive: %s", current(r).Username, name, in.Reason))
	if e == nil {
		e = tx.Commit(r.Context())
	}
	if e != nil {
		fail(w, 500, e)
		return
	}
	reply(w, 200, map[string]bool{"ok": true})
}
