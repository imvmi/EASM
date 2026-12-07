package scanner

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"

	"easm/internal/core"
)

// Subtasks have immutable target snapshots. Every host's complete backend set
// remains together for HTTP aggregation, even when port tasks finish out of order.
func subsetDNS(records []core.Record, host, ip string) []core.Record {
	out := []core.Record{}
	for _, r := range records {
		if host != "" && r.Key != host {
			continue
		}
		data := map[string]any{}
		for k, v := range r.Data {
			data[k] = v
		}
		found := ip == ""
		if ip != "" {
			for _, kind := range []string{"a", "aaaa"} {
				addresses := []string{}
				for _, a := range stringsOf(r.Data[kind]) {
					if a == ip {
						addresses = append(addresses, a)
						found = true
					}
				}
				data[kind] = addresses
			}
		}
		if found {
			r.Data = data
			out = append(out, r)
		}
	}
	return out
}

func endpointSubset(records []core.Record, ips map[string]bool) []core.Record {
	out := []core.Record{}
	for _, r := range records {
		ip, _, e := net.SplitHostPort(r.Key)
		if e == nil && ips[ip] {
			out = append(out, r)
		}
	}
	return out
}

func (x *execution) child(stage string, inputs map[string][]core.Record) *execution {
	j := x.j
	j.Stage = stage
	return &execution{s: x.s, j: j, r: &Runner{Dir: x.r.Dir}, result: core.Result{Meta: map[string]any{}}, inputSnapshot: inputs, completed: x.completed}
}

func (x *execution) mergeChild(child *execution) {
	x.result.Records = append(x.result.Records, child.result.Records...)
	x.result.Edges = append(x.result.Edges, child.result.Edges...)
	x.result.Completed = append(x.result.Completed, child.result.Completed...)
	x.r.Logs = append(x.r.Logs, child.r.Logs...)
	for _, key := range []string{"probe_tasks_executed", "probe_tasks_reused", "probe_task_wait_seconds"} {
		if v, ok := child.result.Meta[key].(float64); ok {
			x.metric(key, v)
		}
	}
}

func (x *execution) web(ctx context.Context) error {
	ports, targets, e := x.endpointTargets(ctx)
	if e != nil {
		return e
	}
	backends := map[string][]string{}
	policies := entryIPPolicies(targets)
	for _, t := range targets {
		backends[t.Host] = append(backends[t.Host], t.IP)
		if !policies[t.IP].HostOnly {
			backends[t.IP] = append(backends[t.IP], t.IP)
		}
	}
	for ip := range ports {
		if core.AllowedIP(ip, x.j.Policy) && !policies[ip].HostOnly {
			backends[ip] = append(backends[ip], ip)
		}
	}
	hosts := []string{}
	for h := range backends {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	endpoints, e := x.inputs(ctx, "endpoint")
	if e != nil {
		return e
	}
	originalDNS, e := x.inputs(ctx, "dns")
	if e != nil {
		return e
	}
	var errs []error
	for _, host := range hosts {
		ips := core.Unique(backends[host])
		needed := false
		for _, ip := range ips {
			for _, port := range ports[ip] {
				if !x.completed[webCompletionKey(net.JoinHostPort(host, port), ips, targets)] {
					needed = true
				}
			}
		}
		if !needed {
			continue
		}
		allowed := map[string]bool{}
		signature := []string{host}
		for _, ip := range ips {
			allowed[ip] = true
			signature = append(signature, ip+"="+strings.Join(ports[ip], ","))
		}
		dns := subsetDNS(originalDNS, host, "")
		if len(dns) == 0 {
			dns = []core.Record{{Kind: "dns", Key: host, Data: map[string]any{"a": ips}}}
		}
		signature = append(signature, string(core.JSON(dns)))
		child := x.child(x.j.Stage, map[string][]core.Record{"dns": dns, "endpoint": endpointSubset(endpoints, allowed)})
		child.webHost = host
		e = child.task(ctx, "web", x.taskKey("web", signature...), func(ctx context.Context, c *execution) error { return c.webOnce(ctx) })
		x.mergeChild(child)
		if e != nil {
			errs = append(errs, e)
		}
		if len(x.result.Records) > x.j.Policy.MaxCandidates {
			return errors.Join(append(errs, fmt.Errorf("web result limit exceeded"))...)
		}
		if ctx.Err() != nil {
			break
		}
	}
	return errors.Join(errs...)
}

type portBatch struct {
	ip      string
	records []core.Record
}

func (x *execution) ports(ctx context.Context) error {
	targets, e := x.targets(ctx)
	if e != nil {
		return e
	}
	dns, e := x.inputs(ctx, "dns")
	if e != nil {
		return e
	}
	shared := map[string]bool{}
	policies := entryIPPolicies(targets)
	for _, t := range targets {
		if t.Shared {
			shared[t.IP] = true
		}
	}
	ips := []string{}
	skipped := []string{}
	for _, t := range targets {
		if policies[t.IP].PortScan == "skip" {
			if len(skipped) < 1000 {
				skipped = append(skipped, t.IP)
			}
			continue
		}
		if !x.completed[x.portCompletionKey(t.IP, targets)] {
			ips = append(ips, t.IP)
		}
	}
	x.result.Meta["skipped_shared_ips"] = core.Unique(skipped)
	ips = core.Unique(ips)
	if e = x.limit(len(ips)); e != nil {
		return e
	}
	if len(ips) == 0 {
		return nil
	}
	x.result.Meta["attempted_ips"] = ips
	// One port producer and one enrichment consumer; the bounded buffer applies
	// backpressure instead of accumulating unbounded pending enrichment in RAM.
	batches := make(chan portBatch, 1)
	done := make(chan core.Result, 1)
	go func() { done <- x.prefetch(ctx, dns, targets, ips, batches) }()
	var errs []error
	for _, ip := range ips {
		child := x.child(x.j.Stage, map[string][]core.Record{"dns": subsetDNS(dns, "", ip)})
		e = child.task(ctx, "ports", x.taskKey("ports", ip, x.j.Policy.Ports, fmt.Sprint(shared[ip]), string(core.JSON(policies[ip])), fmt.Sprint(naabuCDNLimit(x.j.CDNRules(), targets, ip))), func(ctx context.Context, c *execution) error { return c.portsOnce(ctx) })
		x.mergeChild(child)
		if e != nil {
			errs = append(errs, e)
		}
		select {
		case batches <- portBatch{ip, child.result.Records}:
		case <-ctx.Done():
		}
		if len(x.result.Records) > x.j.Policy.MaxCandidates {
			errs = append(errs, fmt.Errorf("port result limit exceeded"))
			break
		}
		if ctx.Err() != nil {
			break
		}
	}
	close(batches)
	prefetched := <-done
	if logs, ok := prefetched.Meta["commands"].([]CommandLog); ok {
		x.r.Logs = append(x.r.Logs, logs...)
	}
	delete(prefetched.Meta, "commands")
	x.result.Meta["pipeline_prefetch"] = prefetched.Meta
	if ctx.Err() != nil {
		errs = append(errs, ctx.Err())
	}
	return errors.Join(errs...)
}

func (x *execution) prefetch(ctx context.Context, dns []core.Record, targets []target, ips []string, batches <-chan portBatch) core.Result {
	meta := map[string]any{"batches": 0, "failures": 0}
	result := core.Result{Meta: meta}
	logs := []CommandLog{}
	defer func() { meta["commands"] = logs }()
	// Only errors/results in this goroutine are mutated; the port producer owns x.
	base := x.child(x.j.Stage, nil)
	endpoints, e := base.inputs(ctx, "endpoint")
	if e != nil {
		meta["error"] = e.Error()
		for range batches {
		}
		return result
	}
	pending := map[string]bool{}
	for _, ip := range ips {
		pending[ip] = true
	}
	byHost := map[string]map[string]bool{}
	for _, t := range targets {
		if byHost[t.Host] == nil {
			byHost[t.Host] = map[string]bool{}
		}
		byHost[t.Host][t.IP] = true
	}
	webDone := map[string]bool{}
	run := func(kind string, inputs map[string][]core.Record) {
		if ctx.Err() != nil {
			return
		}
		// Opportunistic enrichment obeys the same stage caps as scheduled jobs.
		// Never block a port producer on this quota: the canonical downstream
		// stage will perform any skipped prefetch after ports commits.
		if !x.s.reserveStage(kind) {
			key := "skipped_" + kind + "_stage_capacity"
			n, _ := meta[key].(int)
			meta[key] = n + 1
			return
		}
		defer x.s.releaseStage(kind)
		stage := kind
		if strings.HasSuffix(x.j.Stage, "-feedback") {
			stage += "-feedback"
		}
		child := base.child(stage, inputs)
		child.completed = nil
		var err error
		if strings.HasSuffix(stage, "-feedback") {
			child.completed, err = x.s.Store.CompletedProbes(ctx, child.j)
		}
		if err == nil {
			switch kind {
			case "services":
				err = child.services(ctx)
			case "web":
				err = child.web(ctx)
			case "tls":
				err = child.tls(ctx)
			}
		}
		if err != nil {
			meta["failures"] = meta["failures"].(int) + 1
			meta["last_error"] = err.Error()
		}
		logs = append(logs, child.r.Logs...)
	}
	for batch := range batches {
		meta["batches"] = meta["batches"].(int) + 1
		endpoints = append(endpoints, batch.records...)
		delete(pending, batch.ip)
		run("services", map[string][]core.Record{"dns": subsetDNS(dns, "", batch.ip), "endpoint": batch.records})
		run("tls", map[string][]core.Record{"dns": subsetDNS(dns, "", batch.ip), "endpoint": endpointSubset(endpoints, map[string]bool{batch.ip: true})})
		for host, addresses := range byHost {
			if webDone[host] {
				continue
			}
			ready := true
			for ip := range addresses {
				if pending[ip] {
					ready = false
				}
			}
			if ready {
				webDone[host] = true
				run("web", map[string][]core.Record{"dns": subsetDNS(dns, host, ""), "endpoint": endpointSubset(endpoints, addresses)})
			}
		}
	}
	return result
}
