package scanner

import (
	"net"
	"sort"
	"strconv"
	"strings"

	"easm/internal/core"
)

func naabuCDNLimit(c core.CDNConfig, targets []target, ip string) bool {
	if !c.ExcludeCDNPorts {
		return false
	}
	alb, shared := false, false
	for _, t := range targets {
		if t.IP != ip {
			continue
		}
		shared = shared || t.Shared
		for _, m := range t.Entry.Matches {
			alb = alb || m.Type == "alb"
		}
	}
	return !alb || shared
}

func (x *execution) portCompletionKey(ip string, targets []target) string {
	return probeKey("ports-v3", ip, x.j.Policy.Ports, x.j.Policy.CustomPorts, x.j.Policy.EffectivePortScanMode(), strconv.FormatBool(naabuCDNLimit(x.j.CDNRules(), targets, ip)))
}

func webCompletionKey(endpoint string, addresses []string, targets []target) string {
	parts := []string{endpoint, strings.Join(core.Unique(addresses), ","), "http+https"}
	host, _, _ := net.SplitHostPort(endpoint)
	entries := []string{}
	for _, t := range targets {
		if t.Host == host && len(t.Entry.Matches) > 0 {
			entries = append(entries, t.IP+":"+string(core.JSON(t.Entry)))
		}
	}
	if len(entries) > 0 {
		sort.Strings(entries)
		parts = append(parts, entries...)
	}
	return probeKey(parts...)
}

// IP probes use the most restrictive decision of every host in this root's
// input snapshot. Host/SNI observations remain separate from these decisions.
func entryIPPolicies(targets []target) map[string]core.EntryAssessment {
	out := map[string]core.EntryAssessment{}
	for _, t := range targets {
		a, ok := out[t.IP]
		if !ok {
			a = core.EntryAssessment{PortScan: "project", ServiceScan: "probe"}
		}
		if t.Entry.PortScan == "skip" {
			a.PortScan = "skip"
		}
		if t.Entry.ServiceScan == "skip" {
			a.ServiceScan = "skip"
		}
		a.Shared = a.Shared || t.Shared
		a.HostOnly = a.HostOnly || t.Entry.HostOnly
		out[t.IP] = a
	}
	return out
}

func (x *execution) entryEvidence(targets []target) {
	items := []map[string]any{}
	policies := entryIPPolicies(targets)
	for _, t := range targets {
		if len(t.Entry.Matches) == 0 {
			continue
		}
		if len(items) >= 1000 {
			x.result.Meta["cloud_entry_decisions_truncated"] = true
			break
		}
		p := policies[t.IP]
		items = append(items, map[string]any{"host": t.Host, "ip": t.IP, "assessment": t.Entry, "effective_ip_port_scan": p.PortScan, "effective_ip_service_scan": p.ServiceScan, "scope": "root DNS snapshot; not ownership confirmation"})
	}
	x.result.Meta["cloud_entry_decisions"] = items
}

func entryPorts(ports map[string][]string, targets []target) {
	for _, t := range targets {
		for _, p := range t.Entry.WebPorts {
			ports[t.IP] = append(ports[t.IP], strconv.Itoa(p))
		}
	}
}
