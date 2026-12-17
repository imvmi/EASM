package api

import (
	"errors"
	"net/http"

	"easm/internal/store"
)

func (s *Server) setup(w http.ResponseWriter, r *http.Request) {
	required, err := s.Store.SetupRequired(r.Context())
	if err != nil {
		fail(w, 500, err)
		return
	}
	if r.Method == http.MethodGet {
		reply(w, 200, map[string]bool{"required": required})
		return
	}
	if !required {
		fail(w, 409, store.ErrAlreadyInitialized)
		return
	}
	var input struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decode(w, r, &input); err != nil {
		fail(w, 400, err)
		return
	}
	if err := store.ValidateAdmin(input.Username, input.Password); err != nil {
		fail(w, 400, err)
		return
	}
	if err := s.Store.InitializeAdmin(r.Context(), input.Username, input.Password); err != nil {
		status := 500
		if errors.Is(err, store.ErrAlreadyInitialized) {
			status = 409
		}
		fail(w, status, err)
		return
	}
	reply(w, 201, map[string]bool{"required": false})
}
