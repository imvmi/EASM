package core

import (
	"fmt"
	"net/netip"
	"strings"
)

type CDNConfig struct {
	EntryRules      []EntryRule `json:"entry_rules"`
	CNAMESuffixes   []string    `json:"cname_suffixes"`
	IPRanges        []string    `json:"ip_ranges"`
	SkipSharedPorts bool        `json:"skip_shared_ports"`
	ExcludeCDNPorts bool        `json:"exclude_cdn_ports"`
	SkipCDNServices bool        `json:"skip_cdn_services"`
}

func DefaultCloudConfig() CDNConfig {
	return CDNConfig{
		EntryRules:    DefaultEntryRules(),
		CNAMESuffixes: []string{"cloudfront.net", "cloudflare.net", "azureedge.net", "azurewebsites.net", "trafficmanager.net", "akamaiedge.net", "akamai.net", "edgekey.net", "edgesuite.net", "fastly.net", "github.io", "pages.dev", "vercel-dns.com", "netlify.app", "cdn.dnsv1.com", "kunlunaq.com", "alicdn.com", "qcloudcdn.com"},
		IPRanges:      []string{}, SkipSharedPorts: true, ExcludeCDNPorts: true, SkipCDNServices: true,
	}
}

func (c *CDNConfig) Normalize() error {
	if err := c.normalizeEntries(); err != nil {
		return err
	}
	if len(c.CNAMESuffixes) > 500 || len(c.IPRanges) > 1000 {
		return fmt.Errorf("CNAME 后缀最多 500 条，IP/CIDR 最多 1000 条")
	}
	suffixes := []string{}
	for _, value := range c.CNAMESuffixes {
		d, err := Domain(strings.TrimPrefix(strings.TrimSpace(value), "*."))
		if err != nil {
			return fmt.Errorf("无效 CNAME 后缀 %q", value)
		}
		suffixes = append(suffixes, d)
	}
	ranges := []string{}
	for _, value := range c.IPRanges {
		value = strings.TrimSpace(value)
		if a, err := netip.ParseAddr(value); err == nil && a.Zone() == "" {
			a = a.Unmap()
			ranges = append(ranges, netip.PrefixFrom(a, a.BitLen()).String())
			continue
		}
		p, err := netip.ParsePrefix(value)
		if err != nil || p.Addr().Is4In6() {
			return fmt.Errorf("无效 IP/CIDR %q", value)
		}
		ranges = append(ranges, p.Masked().String())
	}
	c.CNAMESuffixes = Unique(suffixes)
	c.IPRanges = Unique(ranges)
	return nil
}

func (c CDNConfig) MatchCNAME(names []string) bool {
	for _, name := range names {
		name = strings.TrimSuffix(strings.ToLower(name), ".")
		for _, suffix := range c.CNAMESuffixes {
			if InScope(name, suffix) {
				return true
			}
		}
	}
	return false
}

func (c CDNConfig) MatchIP(value string) bool {
	a, err := netip.ParseAddr(value)
	if err != nil {
		return false
	}
	a = a.Unmap()
	for _, value := range c.IPRanges {
		p, err := netip.ParsePrefix(value)
		if err == nil && p.Contains(a) {
			return true
		}
	}
	return false
}

func (j Job) CDNRules() CDNConfig {
	return j.CDNConfig
}
