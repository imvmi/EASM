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
	s.localMarkInactive(w, r, in.Reason)
}
