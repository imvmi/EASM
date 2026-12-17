package core

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// Classification and probing policy are independent. DNS dispatch alone does
// not establish that the final address is a shared CDN node.
type EntryRule struct {
	Suffix      string   `json:"suffix"`
	Type        string   `json:"type"`
	Provider    string   `json:"provider"`
	Source      string   `json:"source"`
	PortScan    string   `json:"port_scan"`
	ServiceScan string   `json:"service_scan"`
	WebPorts    []int    `json:"web_ports"`
	WebPaths    []string `json:"web_paths"`
}

type EntryMatch struct {
	Name     string `json:"name"`
	Suffix   string `json:"suffix"`
	Type     string `json:"type"`
	Provider string `json:"provider"`
	Source   string `json:"source"`
}

type EntryAssessment struct {
	Matches     []EntryMatch `json:"matches"`
	Shared      bool         `json:"shared"`
	PortScan    string       `json:"port_scan"`
	ServiceScan string       `json:"service_scan"`
	HostOnly    bool         `json:"host_only"`
	WebPorts    []int        `json:"web_ports"`
	WebPaths    []string     `json:"web_paths"`
}

// Defaults are applied when creating global settings; scans use immutable snapshots.
func DefaultEntryRules() []EntryRule {
	return []EntryRule{
		{"volcgslb.com", "cdn", "volcengine", "https://docs.volcengine.com/docs/6454/1892947", "skip", "skip", []int{80, 443}, []string{"/"}},
		{"volcgtm.com", "dns_dispatch", "volcengine", "DNS 调度后缀；不能单凭此项确认共享 CDN", "project", "probe", []int{80, 443}, []string{"/"}},
		{"sx-img-ipv4.volcgtm.com", "cdn", "volcengine", "已知图片 CDN 调度节点（用户提供案例，可编辑）", "skip", "skip", []int{80, 443}, []string{"/"}},
		{"volcenginealb.com", "alb", "volcengine", "https://www.volcengine.com/docs/6767/130777", "project", "skip", []int{80, 443}, []string{"/"}},
		{"alb.aliyuncsslb.com", "alb", "aliyun", "https://help.aliyun.com/zh/slb/application-load-balancer/configure-cname-resolution-for-alb", "project", "skip", []int{80, 443}, []string{"/"}},
		{"alb.aliyuncsslbintl.com", "alb", "aliyun", "阿里云国际站 ALB 默认接入域名：https://www.alibabacloud.com/help/en/slb/application-load-balancer/", "project", "skip", []int{80, 443}, []string{"/"}},
		{"apigateway-cn-shanghai.volceapi.com", "api_gateway", "volcengine", "https://docs.volcengine.com/docs/apig/ListGatewayServices", "skip", "skip", []int{80, 443}, []string{"/"}},
		{"kunluncan.com", "cdn", "aliyun", "https://www.netify.ai/resources/domains/kunluncan.com", "skip", "skip", []int{80, 443}, []string{"/"}},
		{"vedcdnlb.com", "cdn", "volcengine", "www.stepfun.com CNAME 链案例启发式；服务商依据：https://www.netify.ai/resources/domains/vedcdnlb.com", "skip", "skip", []int{80, 443}, []string{"/"}},
		{"mail.mxhichina.com", "shared", "aliyun", "阿里邮箱 Webmail 入口：https://help.aliyun.com/zh/document_detail/446247.html", "skip", "skip", []int{80, 443}, []string{"/"}},
		{"qiye.aliyun.com", "shared", "aliyun", "阿里邮箱入口：https://help.aliyun.com/zh/document_detail/446247.html", "skip", "skip", []int{80, 443}, []string{"/"}},
	}
}

func (c *CDNConfig) normalizeEntries() error {
	if len(c.EntryRules) > 500 {
		return fmt.Errorf("云入口规则最多 500 条")
	}
	seen := map[string]bool{}
	for i := range c.EntryRules {
		r := &c.EntryRules[i]
		suffix, e := Domain(strings.TrimPrefix(strings.TrimSpace(r.Suffix), "*."))
		if e != nil {
			return fmt.Errorf("无效云入口后缀 %q", r.Suffix)
		}
		r.Suffix = suffix
		if seen[suffix] {
			return fmt.Errorf("重复云入口后缀 %s", suffix)
		}
		seen[suffix] = true
		switch r.Type {
		case "cdn", "dns_dispatch", "alb", "api_gateway", "shared":
		default:
			return fmt.Errorf("无效云入口类型 %q", r.Type)
		}
		if r.PortScan != "project" && r.PortScan != "skip" {
			return fmt.Errorf("端口策略必须为 project 或 skip")
		}
		if r.ServiceScan != "probe" && r.ServiceScan != "skip" {
			return fmt.Errorf("服务策略必须为 probe 或 skip")
		}
		r.Provider = strings.TrimSpace(r.Provider)
		r.Source = strings.TrimSpace(r.Source)
		if r.Provider == "" || len(r.Provider) > 100 || len(r.Source) > 1000 {
			return fmt.Errorf("服务商必填且最多 100 字节，依据最多 1000 字节")
		}
		if len(r.WebPorts) == 0 || len(r.WebPorts) > 32 || len(r.WebPaths) == 0 || len(r.WebPaths) > 10 {
			return fmt.Errorf("每条规则需要 1–32 个 Web 端口和 1–10 个路径")
		}
		ports := map[int]bool{}
		for _, p := range r.WebPorts {
			if p < 1 || p > 65535 {
				return fmt.Errorf("无效 Web 端口 %d", p)
			}
			ports[p] = true
		}
		r.WebPorts = []int{}
		for p := range ports {
			r.WebPorts = append(r.WebPorts, p)
		}
		sort.Ints(r.WebPorts)
		for _, p := range r.WebPaths {
			u, e := url.ParseRequestURI(p)
			if e != nil || !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.ContainsAny(p, ",\r\n\t ?#\\") || len(p) > 512 || u.IsAbs() || u.Host != "" {
				return fmt.Errorf("无效探测路径 %q：仅支持 / 开头、不含查询参数的路径", p)
			}
		}
		r.WebPaths = Unique(r.WebPaths)
	}
	return nil
}

func (c CDNConfig) AssessEntry(host string, names []string, ip string) EntryAssessment {
	a := EntryAssessment{Matches: []EntryMatch{}, PortScan: "project", ServiceScan: "probe", WebPorts: []int{80, 443}, WebPaths: []string{"/"}}
	ports := map[int]bool{80: true, 443: true}
	paths := []string{"/"}
	seen := map[string]bool{}
	for _, name := range append([]string{host}, names...) {
		name = strings.TrimSuffix(strings.ToLower(name), ".")
		if seen[name] {
			continue
		}
		seen[name] = true
		for _, r := range c.EntryRules {
			if !InScope(name, r.Suffix) {
				continue
			}
			a.Matches = append(a.Matches, EntryMatch{name, r.Suffix, r.Type, r.Provider, r.Source})
			a.HostOnly = true
			if r.Type == "cdn" || r.Type == "shared" {
				a.Shared = true
			}
			if r.PortScan == "skip" {
				a.PortScan = "skip"
			}
			if r.ServiceScan == "skip" {
				a.ServiceScan = "skip"
			}
			for _, p := range r.WebPorts {
				ports[p] = true
			}
			paths = append(paths, r.WebPaths...)
		}
	}
	for _, name := range names {
		for _, suffix := range c.CNAMESuffixes {
			if InScope(strings.TrimSuffix(strings.ToLower(name), "."), suffix) {
				a.Shared = true
				a.Matches = append(a.Matches, EntryMatch{name, suffix, "shared", "custom", "共享设施 CNAME 规则"})
			}
		}
	}
	if c.MatchIP(ip) {
		a.Shared = true
		a.Matches = append(a.Matches, EntryMatch{ip, ip, "shared", "custom", "共享设施 IP/CIDR 规则"})
	}
	// Shared CNAME/IP rules use global switches; typed rules also enforce their
	// own explicit policies. A permissive switch never overrides a stricter rule.
	shared := c.MatchCNAME(names) || c.MatchIP(ip)
	if shared && c.SkipSharedPorts {
		a.PortScan = "skip"
	}
	if shared && c.SkipCDNServices {
		a.ServiceScan = "skip"
	}
	if shared {
		a.HostOnly = true
	}
	a.WebPorts = []int{}
	for p := range ports {
		a.WebPorts = append(a.WebPorts, p)
	}
	sort.Ints(a.WebPorts)
	a.WebPaths = Unique(paths)
	sort.Slice(a.Matches, func(i, j int) bool {
		return a.Matches[i].Name+":"+a.Matches[i].Suffix < a.Matches[j].Name+":"+a.Matches[j].Suffix
	})
	return a
}
