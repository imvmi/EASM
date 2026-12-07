package core

import "testing"

func TestCDNRuleNormalizationAndBoundaries(t *testing.T) {
	c := DefaultCloudConfig()
	c.CNAMESuffixes = []string{"*.CDN.Example.NET.", "cdn.example.net"}
	c.IPRanges = []string{"203.0.113.7/24", "2001:db8::1/32", "1.1.1.1", "::ffff:1.1.1.1"}
	if err := c.Normalize(); err != nil {
		t.Fatal(err)
	}
	if len(c.CNAMESuffixes) != 1 || len(c.IPRanges) != 3 {
		t.Fatal("normalization failed", c)
	}
	for _, name := range []string{"cdn.example.net", "edge.CDN.EXAMPLE.NET."} {
		if !c.MatchCNAME([]string{name}) {
			t.Fatal("missed CNAME", name)
		}
	}
	for _, name := range []string{"notcdn.example.net", "cdn.example.net.evil.test"} {
		if c.MatchCNAME([]string{name}) {
			t.Fatal("CNAME boundary leak", name)
		}
	}
	for _, ip := range []string{"203.0.113.200", "2001:db8:10::2", "1.1.1.1", "::ffff:1.1.1.1"} {
		if !c.MatchIP(ip) {
			t.Fatal("missed address", ip)
		}
	}
	for _, ip := range []string{"203.0.114.1", "2001:db9::1", "1.1.1.2", "invalid"} {
		if c.MatchIP(ip) {
			t.Fatal("address boundary leak", ip)
		}
	}
	for _, name := range []string{"https://cdn.example.net", "example.net:443", "1.1.1.1", "*"} {
		bad := DefaultCloudConfig()
		bad.CNAMESuffixes = []string{name}
		if bad.Normalize() == nil {
			t.Fatal("invalid suffix accepted", name)
		}
	}
	for _, ip := range []string{"1.1.1.1:443", "203.0.113.1/33", "fe80::1%en0", "::ffff:1.1.1.1/120"} {
		bad := DefaultCloudConfig()
		bad.IPRanges = []string{ip}
		if bad.Normalize() == nil {
			t.Fatal("invalid range accepted", ip)
		}
	}
}
