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
	if len(c.Resolvers) > 32 {
		return fmt.Errorf("at most 32 DNS resolvers are allowed")
	}
	valid := regexp.MustCompile(`^[a-z0-9_-]{1,60}$`)
	for _, name := range append(append([]string{}, c.Sources...), c.Excluded...) {
		if !valid.MatchString(name) {
			return fmt.Errorf("invalid source name: %s", name)
		}
	}
	for _, ip := range c.Resolvers {
		if _, e := ResolverAddress(ip); e != nil {
			return e
		}
	}
	return nil
}

func ResolverAddress(value string) (string, error) {
	if ip, err := netip.ParseAddr(value); err == nil {
		return netip.AddrPortFrom(ip, 53).String(), nil
	}
	if address, err := netip.ParseAddrPort(value); err == nil && address.Port() != 0 {
		return address.String(), nil
	}
	return "", fmt.Errorf("resolver must be an IP address or IP:port: %s", value)
}
