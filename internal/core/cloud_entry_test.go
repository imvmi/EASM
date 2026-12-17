package core

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestCloudEntriesClassifyWithoutConflatingOwnership(t *testing.T) {
	c := DefaultCloudConfig()
	if err := c.Normalize(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, kind, ports, services string
		shared                      bool
	}{
		{"alb-123.cn-shanghai.volcenginealb.com", "alb", "project", "skip", false},
		{"alb-123.cn-shanghai.alb.aliyuncsslb.com", "alb", "project", "skip", false},
		{"alb-123.ap-southeast-1.alb.aliyuncsslbintl.com", "alb", "project", "skip", false},
		{"app.example.com.volcgslb.com", "cdn", "skip", "skip", true},
		{"sx-img-ipv4.volcgtm.com", "cdn", "skip", "skip", true},
		{"another.volcgtm.com", "dns_dispatch", "project", "probe", false},
		{"service.apigateway-cn-shanghai.volceapi.com", "api_gateway", "skip", "skip", false},
	} {
		a := c.AssessEntry("app.example.com", []string{tc.name}, "8.8.8.8")
		if a.Shared != tc.shared || a.PortScan != tc.ports || a.ServiceScan != tc.services || !a.HostOnly {
			t.Fatalf("%s: %+v", tc.name, a)
		}
		if !slices.ContainsFunc(a.Matches, func(m EntryMatch) bool { return m.Type == tc.kind && m.Name == tc.name && m.Source != "" }) {
			t.Fatal("missing classification evidence", a)
		}
	}
	for _, name := range []string{"notvolcgslb.com", "volcgslb.com.evil.test", "notalb.aliyuncsslb.com", "notalb.aliyuncsslbintl.com"} {
		if a := c.AssessEntry("app.example.com", []string{name}, "8.8.8.8"); len(a.Matches) != 0 || a.HostOnly || a.PortScan != "project" {
			t.Fatal("suffix boundary leak", a)
		}
	}
	a := c.AssessEntry("app.example.com", []string{"alb-1.cn-shanghai.volcenginealb.com", "app.example.com.volcgslb.com", "sx-img-ipv4.volcgtm.com"}, "8.8.8.8")
	if a.PortScan != "skip" || len(a.Matches) != 4 {
		t.Fatal("multi-hop evidence/strict policy lost", a)
	}
	c.IPRanges = []string{"8.8.8.0/24"}
	if a := c.AssessEntry("app.example.com", []string{"alb-1.cn-shanghai.volcenginealb.com"}, "8.8.8.8"); !a.Shared || a.PortScan != "skip" {
		t.Fatal("CIDR override lost", a)
	}
	if a := c.AssessEntry("service.apigateway-cn-shanghai.volceapi.com", nil, ""); a.PortScan != "skip" {
		t.Fatal("explicit default gateway hostname not classified", a)
	}
}

func TestMultiHopCloudEntriesWithAbsoluteDNSNames(t *testing.T) {
	c := DefaultCloudConfig()
	if err := c.Normalize(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		host, provider, kind string
		chain                []string
	}{
		{"www.stepfun.com", "volcengine", "cdn", []string{"www.gtm.stepfun.com", "www.stepfun.com.c.vedcdnlb.com", "bd-l7-online-tob-global-v6.s.vedcdnlb.com"}},
		{"mail.basemind.com", "aliyun", "shared", []string{"mail.mxhichina.com", "qiye.aliyun.com", "alimail-access-agent-ay29.aliyun.com", "alimail-access-agent-ay29.aliyun.com.gds.alibabadns.com"}},
		{"finstep.cn", "volcengine", "cdn", []string{"finstep.cn.volcgslb.com", "sx-img-ipv4.volcgtm.com"}},
	} {
		t.Run(tc.host, func(t *testing.T) {
			want := c.AssessEntry(tc.host, tc.chain, "")
			if !want.Shared || !want.HostOnly || want.PortScan != "skip" || want.ServiceScan != "skip" || !slices.ContainsFunc(want.Matches, func(m EntryMatch) bool { return m.Provider == tc.provider && m.Type == tc.kind }) {
				t.Fatal("multi-hop policy missing", want)
			}
			absolute := make([]string, len(tc.chain))
			for i, name := range tc.chain {
				absolute[i] = strings.ToUpper(name) + "."
			}
			// A repeated alias in another case/format must not duplicate evidence.
			absolute = append(absolute, tc.chain...)
			got := c.AssessEntry(strings.ToUpper(tc.host)+".", absolute, "")
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("absolute DNS name changed policy/evidence: got %+v want %+v", got, want)
			}
		})
	}
	for _, name := range []string{"VEDCDNLB.COM.evil.test.", "notvedcdnlb.com", "mail.mxhichina.com.evil.test", "notqiye.aliyun.com", "other.aliyun.com", "other.alibabadns.com", "other.mxhichina.com"} {
		if a := c.AssessEntry("app.example.com", []string{name}, ""); a.Shared || len(a.Matches) != 0 || a.PortScan != "project" {
			t.Fatal("provider suffix boundary widened", name, a)
		}
	}
}

func TestCloudEntryPolicyValidation(t *testing.T) {
	for _, mutate := range []func(*EntryRule){
		func(r *EntryRule) { r.Type = "origin" }, func(r *EntryRule) { r.PortScan = "all" }, func(r *EntryRule) { r.ServiceScan = "" },
		func(r *EntryRule) { r.WebPorts = []int{65536} }, func(r *EntryRule) { r.WebPaths = []string{"https://evil.test/"} },
		func(r *EntryRule) { r.WebPaths = []string{"//evil.test/"} }, func(r *EntryRule) { r.WebPaths = []string{"/a,/b"} },
		func(r *EntryRule) { r.Suffix = "https://volcgslb.com" }, func(r *EntryRule) { r.WebPaths = []string{"/a?token=secret"} },
	} {
		c := DefaultCloudConfig()
		mutate(&c.EntryRules[0])
		if c.Normalize() == nil {
			t.Fatal("invalid rule accepted", c.EntryRules[0])
		}
	}
	c := DefaultCloudConfig()
	c.EntryRules = append(c.EntryRules, c.EntryRules[0])
	if c.Normalize() == nil {
		t.Fatal("duplicate suffix accepted")
	}
	c = DefaultCloudConfig()
	c.EntryRules[0].WebPorts = []int{8443, 443, 8443}
	c.EntryRules[0].WebPaths = []string{"/health", "/health"}
	if err := c.Normalize(); err != nil {
		t.Fatal(err)
	}
	a := c.AssessEntry("app.example.com", []string{"app.volcgslb.com"}, "")
	if !slices.Equal(a.WebPorts, []int{80, 443, 8443}) || !slices.Equal(a.WebPaths, []string{"/", "/health"}) {
		t.Fatal(a)
	}
}
