package core

import (
	"fmt"
	"net/netip"
	"regexp"
)

type SourceConfig struct {
	Sources   []string `json:"sources"`
	Excluded  []string `json:"excluded"`
	Resolvers []string `json:"resolvers"`
}

func (c SourceConfig) Validate() error {
	valid := regexp.MustCompile(`^[a-z0-9_-]{1,60}$`)
	for _, name := range append(append([]string{}, c.Sources...), c.Excluded...) {
		if !valid.MatchString(name) {
			return fmt.Errorf("invalid source name: %s", name)
		}
	}
	for _, ip := range c.Resolvers {
		if a, e := netip.ParseAddr(ip); e != nil || !a.Is4() {
			return fmt.Errorf("resolver must be an IPv4 address on port 53: %s", ip)
		}
	}
	return nil
}
