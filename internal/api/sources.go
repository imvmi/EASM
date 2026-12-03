package api

import (
	"easm/internal/core"
	"net/http"
)

func (s *Server) sources(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	if r.Method == "GET" {
		c, e := s.Store.Sources(r.Context())
		if e != nil {
			fail(w, 500, e)
			return
		}
		reply(w, 200, c)
		return
	}
	var c core.SourceConfig
	if e := decode(w, r, &c); e != nil {
		fail(w, 400, e)
		return
	}
	if e := c.Validate(); e != nil {
		fail(w, 400, e)
		return
	}
	c.Sources = core.Unique(c.Sources)
	c.Excluded = core.Unique(c.Excluded)
	c.Resolvers = core.Unique(c.Resolvers)
	_, e := s.Store.DB.Exec(r.Context(), "INSERT INTO settings(key,value) VALUES('sources',$1) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value", core.JSON(c))
	if e != nil {
		fail(w, 500, e)
		return
	}
	reply(w, 200, c)
}
