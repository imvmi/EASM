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
		if len(c.Resolvers) == 0 {
			c.Resolvers = core.DefaultResolvers()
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
	e := s.Store.SaveSetting(r.Context(), "sources", c)
	if e != nil {
		fail(w, 500, e)
		return
	}
	reply(w, 200, c)
}
