package api

import (
	"errors"
	"net/http"

	"easm/internal/core"
)

var errCDNSwitches = errors.New("请提供完整的三项 CDN 探测策略")

func (s *Server) cdnConfig(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	if r.Method == http.MethodPut {
		// Require switches explicitly: omitting one must not accidentally enable
		// full probing while a user is only replacing identification rules.
		var input struct {
			EntryRules      *[]core.EntryRule `json:"entry_rules"`
			CNAMESuffixes   []string          `json:"cname_suffixes"`
			IPRanges        []string          `json:"ip_ranges"`
			SkipSharedPorts *bool             `json:"skip_shared_ports"`
			ExcludeCDNPorts *bool             `json:"exclude_cdn_ports"`
			SkipCDNServices *bool             `json:"skip_cdn_services"`
		}
		if err := decode(w, r, &input); err != nil {
			fail(w, 400, err)
			return
		}
		if input.SkipSharedPorts == nil || input.ExcludeCDNPorts == nil || input.SkipCDNServices == nil {
			fail(w, 400, errCDNSwitches)
			return
		}
		if input.EntryRules == nil {
			fail(w, 400, errors.New("请提供 entry_rules 数组，可用空数组停用分类规则"))
			return
		}
		c := core.CDNConfig{EntryRules: *input.EntryRules, CNAMESuffixes: input.CNAMESuffixes, IPRanges: input.IPRanges, SkipSharedPorts: *input.SkipSharedPorts, ExcludeCDNPorts: *input.ExcludeCDNPorts, SkipCDNServices: *input.SkipCDNServices}
		if err := c.Normalize(); err != nil {
			fail(w, 400, err)
			return
		}
		if _, err := s.Store.DB.Exec(r.Context(), `INSERT INTO settings(key,value) VALUES('cdn',$1) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value`, core.JSON(c)); err != nil {
			fail(w, 500, err)
			return
		}
	}
	c, err := s.Store.CDNConfig(r.Context())
	if err != nil {
		fail(w, 500, err)
		return
	}
	reply(w, 200, map[string]any{"config": c, "defaults": core.DefaultCloudConfig()})
}
