package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"easm/internal/core"
	"golang.org/x/net/dns/dnsmessage"
)

type riskEvidence struct {
	Host         string     `json:"host"`
	Version      string     `json:"rule_version"`
	DNS          []dnsTrace `json:"dns"`
	HTTP         []riskHTTP `json:"http"`
	Wildcard     bool       `json:"wildcard_suspected"`
	HTTPComplete bool       `json:"http_complete"`
}

func danglingConsensus(traces []dnsTrace) bool {
	if len(traces) != 4 {
		return false
	}
	first := traces[0]
	if len(first.Chain) == 0 {
		return false
	}
	for _, t := range traces {
		if t.State != "nxdomain" || t.Terminal != first.Terminal || strings.Join(t.Chain, "|") != strings.Join(first.Chain, "|") {
			return false
		}
	}
	return traces[0].Resolver != traces[1].Resolver && traces[0].Resolver == traces[2].Resolver && traces[1].Resolver == traces[3].Resolver
}

func evaluateRisk(e riskEvidence, kind string) (state, rule, provider string) {
	state = "inconclusive"
	if e.Wildcard {
		return
	}
	if kind == "dangling_cname" {
		if danglingConsensus(e.DNS) {
			return "open", "cname-nxdomain-consensus", ""
		}
		if len(e.DNS) == 4 {
			for _, t := range e.DNS {
				if t.State != "resolved" {
					return
				}
			}
			return "clear", "cname-nxdomain-consensus", ""
		}
		return
	}
	// A provider fingerprint must recur in the second observation at the same
	// business URL/address. One generic error or one transient response is not enough.
	seen := map[string]int{}
	for _, h := range e.HTTP {
		if h.Error == "" && h.Rule != nil {
			key := h.URL + "|" + h.IP + "|" + h.Rule.ID
			seen[key]++
			if seen[key] >= 2 {
				return "open", h.Rule.ID, h.Rule.Provider
			}
		}
	}
	if e.HTTPComplete && len(e.HTTP) > 0 {
		for _, h := range e.HTTP {
			if h.Error != "" || h.Status < 200 || h.Status >= 300 {
				return
			}
		}
		return "clear", "binding-response-recovered", ""
	}
	return
}

func (x *execution) risk(ctx context.Context) error {
	dns, err := x.inputs(ctx, "dns")
	if err != nil {
		return err
	}
	domains, err := x.inputs(ctx, "domain")
	if err != nil {
		return err
	}
	// Load only this root's latest evidence, never another root's risk state.
	rows, err := x.s.Store.Query(ctx, `SELECT key,data FROM (SELECT a.key,o.data,row_number() OVER (PARTITION BY a.key ORDER BY o.observed_at DESC,o.id DESC) AS rank FROM observations o JOIN assets a ON a.id=o.asset_id JOIN jobs j ON j.id=o.job_id AND j.generation=o.generation WHERE a.project_id=$1 AND a.kind='risk' AND o.root_id=$2 AND j.status IN ('succeeded','failed')) latest WHERE rank=1 ORDER BY key`, x.j.ProjectID, x.j.RootID)
	if err != nil {
		return err
	}
	previous := map[string]map[string]any{}
	candidates := map[string]core.Record{}
	allDNS := map[string]core.Record{}
	for _, r := range dns {
		allDNS[r.Key] = r
		if len(stringsOf(r.Data["cname"])) > 0 || r.Data["status"] == "no_answer" {
			candidates[r.Key] = r
		}
	}
	for _, r := range domains {
		if _, ok := allDNS[r.Key]; !ok {
			candidates[r.Key] = r
		}
	}
	for _, row := range rows {
		data, ok := row["data"].(map[string]any)
		if !ok {
			continue
		}
		host := text(data["host"])
		if !x.j.IncludesDomain(host) {
			continue
		}
		previous[text(row["key"])] = data
		if core.InScope(host, x.j.Root) {
			r, ok := allDNS[host]
			if !ok {
				r = core.Record{Key: host}
			}
			candidates[host] = r
		}
	}
	hosts := []string{}
	for host, r := range candidates {
		if _, err := core.Domain(host); err == nil && core.InScope(host, x.j.Root) && !x.completed[riskCompletion(r)] {
			hosts = append(hosts, host)
		}
	}
	sort.Strings(hosts)
	if err = x.limit(len(hosts)); err != nil {
		return err
	}
	x.result.Meta["risk_candidates"] = len(hosts)
	x.result.Meta["risk_rule_version"] = core.RiskRuleVersion
	if len(hosts) == 0 {
		return nil
	}
	path, err := x.resolverFile(ctx)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	resolvers := []string{}
	for _, v := range strings.Fields(string(raw)) {
		v = strings.TrimPrefix(v, "udp:")
		if net.ParseIP(v) != nil {
			v = net.JoinHostPort(v, "53")
		}
		if _, _, err := net.SplitHostPort(v); err == nil {
			resolvers = append(resolvers, v)
		}
	}
	resolvers = core.Unique(resolvers)
	if len(resolvers) > 2 {
		resolvers = resolvers[:2]
	}
	if len(resolvers) == 0 {
		return fmt.Errorf("risk checks require a configured DNS resolver")
	}
	// Shared pacing for every DNS query and HTTP request in this stage.
	ticker := time.NewTicker(time.Second / time.Duration(min(20, positive(x.j.Policy.Rate, 1))))
	defer ticker.Stop()
	pace := func(ctx context.Context) bool {
		select {
		case <-ctx.Done():
			return false
		case <-ticker.C:
			return true
		}
	}
	lookup := func(ctx context.Context, h, r string, t dnsmessage.Type) dnsEvidence {
		if !pace(ctx) {
			return dnsEvidence{Name: h, Resolver: r, Error: ctx.Err().Error()}
		}
		return queryRiskDNS(ctx, h, r, t)
	}
	file, err := os.OpenFile(filepath.Join(x.r.Dir, "risk-evidence.stdout"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	defer file.Close()
	encoder := json.NewEncoder(file)
	started := time.Now()
	defer func() {
		x.r.Logs = append(x.r.Logs, CommandLog{Tool: "native-dns-entry-check", Version: core.RiskRuleVersion, Args: resolvers, Stdout: "risk-evidence.stdout", Duration: time.Since(started).Seconds()})
	}()
	type outcome struct {
		e riskEvidence
		r core.Record
	}
	n := min(4, positive(x.j.Policy.Concurrency, 1), len(hosts))
	tasks := make(chan string)
	results := make(chan outcome, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for host := range tasks {
				r := candidates[host]
				e := checkRiskHost(ctx, r, resolvers, x.j.Policy, lookup, pace, 2*time.Second)
				results <- outcome{e, r}
			}
		}()
	}
	go func() {
		defer close(tasks)
		for _, host := range hosts {
			select {
			case tasks <- host:
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() { wg.Wait(); close(results) }()
	var writeErr error
	var limitErr error
	for out := range results {
		if e := encoder.Encode(out.e); e != nil && writeErr == nil {
			writeErr = e
		}
		if ctx.Err() != nil {
			continue
		}
		for _, kind := range []string{"dangling_cname", "unbound_service"} {
			key := out.e.Host + "|" + kind
			old := previous[key]
			state, rule, provider := evaluateRisk(out.e, kind)
			if state != "open" && old == nil {
				continue
			}
			if len(x.result.Records) >= x.j.Policy.MaxCandidates {
				limitErr = fmt.Errorf("risk result candidate limit exceeded")
				continue
			}
			data := map[string]any{"host": out.e.Host, "risk_type": kind, "status": state, "rule_id": rule, "rule_version": core.RiskRuleVersion, "provider": provider, "severity": "medium", "confidence": "medium", "takeover": "unconfirmed", "evidence": out.e, "checked_at": time.Now().UTC().Format(time.RFC3339Nano)}
			names := []string{}
			for _, trace := range out.e.DNS {
				names = append(names, trace.Chain...)
			}
			entry := x.j.CDNRules().AssessEntry(out.e.Host, core.Unique(names), "")
			if len(entry.Matches) > 0 {
				data["cloud_entry"] = entry
				if provider == "" {
					data["provider"] = entry.Matches[0].Provider
				}
			}
			for _, field := range []string{"first_detected", "last_confirmed", "recovered_at"} {
				if old[field] != nil {
					data[field] = old[field]
				}
			}
			if state == "open" {
				if data["first_detected"] == nil {
					data["first_detected"] = data["checked_at"]
				}
				data["last_confirmed"] = data["checked_at"]
				delete(data, "recovered_at")
			}
			if state == "clear" && data["recovered_at"] == nil {
				data["recovered_at"] = data["checked_at"]
			}
			if state == "inconclusive" {
				data["severity"] = "unknown"
				data["confidence"] = "low"
			}
			x.add("risk", key, "dns-entry-check", data)
			x.edge("domain", out.e.Host, "risk", key, "has_risk")
			x.edge("dns", out.e.Host, "risk", key, "risk_evidence")
		}
		if limitErr == nil {
			x.complete(riskCompletion(out.r))
		}
	}
	return errors.Join(writeErr, limitErr, ctx.Err())
}

func riskCompletion(r core.Record) string { return probeKey(r.Key, core.Hash(core.JSON(r.Data))) }

func checkRiskHost(ctx context.Context, r core.Record, resolvers []string, policy core.Policy, lookup riskLookup, pace func(context.Context) bool, interval time.Duration) riskEvidence {
	e := riskEvidence{Host: r.Key, Version: core.RiskRuleVersion, DNS: []dnsTrace{}, HTTP: []riskHTTP{}, Wildcard: r.Data["wildcard_suspected"] == true, HTTPComplete: true}
	for round := 0; round < 2; round++ {
		if round > 0 {
			timer := time.NewTimer(interval)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return e
			}
		}
		names := []string{}
		ips := []string{}
		for _, resolver := range resolvers {
			t := traceDNS(ctx, r.Key, resolver, lookup)
			e.DNS = append(e.DNS, t)
			names = append(names, t.Chain...)
			if t.State == "resolved" {
				ips = append(ips, t.IPs...)
			} else {
				e.HTTPComplete = false
			}
		}
		ips = core.Unique(ips)
		names = core.Unique(names)
		if len(ips) > 4 {
			e.HTTPComplete = false
			ips = ips[:4]
		}
		if e.Wildcard {
			e.HTTPComplete = false
			continue
		}
		for _, ip := range ips {
			if !core.AllowedIP(ip, policy) {
				e.HTTPComplete = false
				continue
			}
			for _, scheme := range []string{"https", "http"} {
				if !pace(ctx) {
					return e
				}
				e.HTTP = append(e.HTTP, probeRiskHTTP(ctx, r.Key, ip, scheme, names, policy))
			}
		}
	}
	return e
}
