package api

import (
	"net/http"

	"easm/internal/core"
)

func (s *Server) executionResources(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	if r.Method == http.MethodPut {
		var c core.ExecutionResources
		if err := decode(w, r, &c); err != nil {
			fail(w, 400, err)
			return
		}
		if err := c.Validate(); err != nil {
			fail(w, 400, err)
			return
		}
		if err := s.Store.SaveExecutionResources(r.Context(), c); err != nil {
			fail(w, 500, err)
			return
		}
	}
	c, configured, err := s.Store.ExecutionResources(r.Context())
	if err != nil {
		fail(w, 500, err)
		return
	}
	workers, err := s.Store.Query(r.Context(), s.Store.SQL(`SELECT worker_id,resources,state,last_seen,
 (state<>'stopped' AND last_seen>now()-interval '15 seconds') online
 FROM worker_resources WHERE last_seen>now()-interval '24 hours' ORDER BY last_seen DESC LIMIT 100`,
		`SELECT worker_id,resources,state,last_seen,(state<>'stopped' AND last_seen>CAST(unixepoch('subsec')*1000000 AS INTEGER)-15000000) online
 FROM worker_resources WHERE last_seen>CAST(unixepoch('subsec')*1000000 AS INTEGER)-86400000000 ORDER BY last_seen DESC LIMIT 100`))
	if err != nil {
		fail(w, 500, err)
		return
	}
	reply(w, 200, map[string]any{"config": c, "configured": configured, "workers": workers})
}
