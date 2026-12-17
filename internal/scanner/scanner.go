package scanner

import (
	"bufio"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"easm/internal/core"
	"easm/internal/probe"
	"easm/internal/store"
)

type Scanner struct {
	// ExternalTools retains the executable adapters for compatibility/replay.
	// Native adapters are the default as each stage is migrated.
	ExternalTools                  bool
	TLSProbe                       probe.TLSScanner
	HTTPProbe                      probe.HTTPScanner
	PortProbe                      probe.PortScanner
	PassiveProbe                   probe.PassiveScanner
	Store                          *store.Store
	DataDir, Resources             string
	ServiceProcesses, TLSProcesses int
	ScreenshotProcesses            int
	once                           sync.Once
	serviceSlots, tlsSlots         chan struct{}
	screenshotSlots                chan struct{}
	StageConcurrency               core.StageConcurrency
	stageMu                        sync.Mutex
	stageActive                    map[string]int
}
type execution struct {
	s             *Scanner
	j             core.Job
	r             *Runner
	result        core.Result
	completed     map[string]bool
	inputSnapshot map[string][]core.Record
	webHost       string
}

func (s *Scanner) Execute(ctx context.Context, j core.Job) (result core.Result, err error) {
	started := time.Now()
	defer func() {
		result.Timings.DependencyWaitSeconds = j.Timings.DependencyWaitSeconds
		result.Timings.QueueWaitSeconds = j.Timings.QueueWaitSeconds
		result.Timings.ScanSeconds = time.Since(started).Seconds()
		if result.Meta == nil {
			result.Meta = map[string]any{}
		}
		result.Meta["timings"] = result.Timings
	}()
	dir, e := filepath.Abs(filepath.Join(s.DataDir, "runs", fmt.Sprint(j.ScanID), fmt.Sprint(j.ID), fmt.Sprint(j.Generation)))
	if e != nil {
		return core.Result{}, e
	}
	if e = os.MkdirAll(dir, 0700); e != nil {
		return core.Result{}, e
	}
	x := &execution{s: s, j: j, r: &Runner{Dir: dir}, result: core.Result{Meta: map[string]any{"raw_path": dir, "cdn_config": j.CDNRules()}}}
	if strings.HasSuffix(j.Stage, "-feedback") {
		x.completed, e = s.Store.CompletedProbes(ctx, j)
		if e != nil {
			return x.result, e
		}
	}
	switch core.BaseStage(j.Stage) {
	case "passive":
		e = x.passive(ctx)
	case "bruteforce":
		e = x.brute(ctx)
	case "dns":
		e = x.dns(ctx)
	case "ports":
		e = x.ports(ctx)
	case "services":
		e = x.services(ctx)
	case "web":
		e = x.web(ctx)
	case "tls":
		e = x.tls(ctx)
	case "risk":
		e = x.risk(ctx)
	default:
		e = fmt.Errorf("unknown stage %s", j.Stage)
	}
	e = errors.Join(e, x.r.Save())
	x.result.Meta["commands"] = x.r.Logs
	for _, log := range x.r.Logs {
		x.result.Timings.ToolSeconds += log.Duration
	}
	x.result.Meta["records"] = len(x.result.Records)
	x.result.Meta["completed_probes"] = len(x.result.Completed)
	return x.result, e
}
func (x *execution) file(name string, lines []string) (string, error) {
	path := filepath.Join(x.r.Dir, x.r.Prefix+name)
	e := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0600)
	return path, e
}
func (x *execution) inputs(ctx context.Context, kind string) ([]core.Record, error) {
	var records []core.Record
	var err error
	if x.inputSnapshot != nil {
		records = x.inputSnapshot[kind]
	} else {
		records, err = x.s.Store.Inputs(ctx, x.j, kind)
	}
	if err != nil {
		return nil, err
	}
	if x.j.Targeted && (kind == "domain" || kind == "dns") {
		allowed := map[string]bool{}
		for _, seed := range x.j.KnownDomains {
			allowed[seed.Name] = true
		}
		filtered := []core.Record{}
		for _, r := range records {
			if allowed[r.Key] {
				filtered = append(filtered, r)
			}
		}
		return filtered, nil
	}
	return records, nil
}
func (x *execution) add(kind, key, source string, data map[string]any) {
	x.result.Records = append(x.result.Records, core.Record{Kind: kind, Key: key, Source: source, Data: data})
}
func (x *execution) edge(a, ak, b, bk, typ string) {
	x.result.Edges = append(x.result.Edges, core.Edge{FromKind: a, FromKey: ak, ToKind: b, ToKey: bk, Type: typ})
}
func text(v any) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}
func stringsOf(v any) []string {
	r := []string{}
	switch a := v.(type) {
	case []any:
		for _, s := range a {
			r = append(r, text(s))
		}
	case []string:
		r = a
	case string:
		if a != "" {
			r = append(r, a)
		}
	}
	return core.Unique(r)
}
func readLines(path string, fn func(string) error) error {
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 65536), 4<<20)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" {
			continue
		}
		if e = fn(line); e != nil {
			return e
		}
	}
	return s.Err()
}
func readJSON(path string, fn func(map[string]any) error) error {
	return readLines(path, func(line string) error {
		var m map[string]any
		if e := json.Unmarshal([]byte(line), &m); e != nil {
			return fmt.Errorf("invalid JSONL from tool: %w", e)
		}
		return fn(m)
	})
}
func (x *execution) limit(n int) error {
	if n > x.j.Policy.MaxCandidates {
		return fmt.Errorf("candidate limit exceeded (%d); remaining targets not scanned", x.j.Policy.MaxCandidates)
	}
	return nil
}
func (x *execution) domain(s, source string) {
	d, e := core.Domain(s)
	if e != nil {
		return
	}
	if core.InScope(d, x.j.Root) {
		x.add("domain", d, source, map[string]any{})
	} else {
		x.add("candidate", d, source, map[string]any{"reason": "outside root scope"})
	}
}
func (x *execution) passive(ctx context.Context) error {
	x.result.Meta["known_domains"] = x.j.KnownDomains
	x.result.Meta["targeted"] = x.j.Targeted
	if e := x.limit(len(x.j.KnownDomains)); e != nil {
		return e
	}
	for _, seed := range x.j.KnownDomains {
		if !core.InScope(seed.Name, x.j.Root) {
			return fmt.Errorf("known domain outside root scope")
		}
		x.add("domain", seed.Name, "manual:known-domain", map[string]any{})
	}
	if x.j.Targeted {
		return nil
	}
	x.domain(x.j.Root, "seed")
	cfg, err := x.s.Store.Sources(ctx)
	if err != nil {
		return err
	}
	x.result.Meta["source_config"] = cfg
	if !x.s.ExternalTools {
		return x.nativePassive(ctx, cfg)
	}
	args := []string{"-d", x.j.Root, "-json", "-cs", "-silent", "-nc", "-duc", "-rl", strconv.Itoa(x.j.Policy.Rate), "-timeout", "20", "-max-time", "15"}
	if len(cfg.Sources) > 0 {
		args = append(args, "-s", strings.Join(cfg.Sources, ","))
	}
	if len(cfg.Excluded) > 0 {
		args = append(args, "-es", strings.Join(cfg.Excluded, ","))
	}
	path, runErr := x.r.Run(ctx, "subfinder", args...)
	n := 0
	e := readJSON(path, func(m map[string]any) error {
		n++
		if e := x.limit(n); e != nil {
			return e
		}
		sources := stringsOf(m["sources"])
		if len(sources) == 0 {
			sources = []string{text(m["source"])}
		}
		for _, source := range sources {
			x.domain(text(m["host"]), "subfinder:"+source)
		}
		return nil
	})
	// Provider failures may not affect subfinder's exit code. Preserve and surface diagnostics.
	statuses := map[string]string{}
	for _, rec := range x.result.Records {
		if strings.HasPrefix(rec.Source, "subfinder:") {
			statuses[strings.TrimPrefix(rec.Source, "subfinder:")] = "returned_results"
		}
	}
	if len(x.r.Logs) > 0 {
		b, _ := os.ReadFile(filepath.Join(x.r.Dir, x.r.Logs[0].Stderr))
		diagnostic := string(b)
		if len(diagnostic) > 32000 {
			diagnostic = diagnostic[:32000]
		}
		x.result.Meta["source_diagnostics"] = diagnostic
		low := strings.ToLower(diagnostic)
		if strings.Contains(low, "429") || strings.Contains(low, "rate limit") {
			x.result.Meta["source_warning"] = "rate_limited"
		}
		if strings.Contains(low, "[err]") || strings.Contains(low, "[ftl]") {
			runErr = errors.Join(runErr, fmt.Errorf("passive sources reported errors; inspect source diagnostics"))
		}
	}
	x.result.Meta["sources"] = statuses
	x.result.Meta["source_status_note"] = "Sources without results are not assumed successful; inspect diagnostics."
	return errors.Join(runErr, e)
}
func (x *execution) resolverFile(ctx context.Context) (string, error) {
	values, err := x.resolverValues(ctx)
	if err != nil {
		return "", err
	}
	x.result.Meta["resolvers"] = values
	return x.file("resolvers.txt", values)
}
func (x *execution) brute(ctx context.Context) error {
	if x.j.Targeted {
		x.result.Meta["skipped"] = "known-domain-only scan"
		return nil
	}
	if !x.s.ExternalTools {
		return x.nativeBrute(ctx)
	}
	content, hash, e := x.s.Store.Dictionary(ctx, x.j.Policy.DictionaryID)
	if e != nil {
		return e
	}
	words := strings.Fields(content)
	if e = x.limit(len(words)); e != nil {
		return e
	}
	x.result.Meta["dictionary_sha256"] = hash
	x.result.Meta["candidate_count"] = len(words)
	dict, e := x.file("dictionary.txt", words)
	if e != nil {
		return e
	}
	resolvers, e := x.resolverFile(ctx)
	if e != nil {
		return e
	}
	x.result.Meta["rate_control"] = "massdns concurrency and wildcard concurrency; no native QPS limiter"
	path, runErr := x.r.Run(ctx, "shuffledns", "-d", x.j.Root, "-w", dict, "-r", resolvers, "-tr", resolvers, "-mode", "bruteforce", "-sw", "-t", strconv.Itoa(x.j.Policy.Concurrency), "-wt", strconv.Itoa(x.j.Policy.Concurrency), "-wo", filepath.Join(x.r.Dir, "wildcards.txt"), "-silent", "-duc")
	n := 0
	e = readLines(path, func(line string) error {
		n++
		if e := x.limit(n); e != nil {
			return e
		}
		x.domain(line, "shuffledns")
		return nil
	})
	return errors.Join(runErr, e)
}
func (x *execution) dns(ctx context.Context) error {
	if !x.s.ExternalTools {
		return x.nativeDNS(ctx)
	}
	records, e := x.inputs(ctx, "domain")
	if e != nil {
		return e
	}
	names := []string{}
	for _, r := range records {
		if core.InScope(r.Key, x.j.Root) {
			names = append(names, r.Key)
		}
	}
	names = core.Unique(names)
	if strings.HasSuffix(x.j.Stage, "-feedback") {
		previous, err := x.inputs(ctx, "dns")
		if err != nil {
			return err
		}
		known := map[string]bool{}
		for _, r := range previous {
			known[r.Key] = true
		}
		fresh := []string{}
		for _, name := range names {
			if !known[name] {
				fresh = append(fresh, name)
			}
		}
		names = fresh
	}
	if e = x.limit(len(names)); e != nil {
		return e
	}
	if len(names) == 0 {
		return nil
	}
	input, e := x.file("domains.txt", names)
	if e != nil {
		return e
	}
	resolvers, e := x.resolverFile(ctx)
	if e != nil {
		return e
	}
	// Keep raw wildcard evidence while retaining passive domain names even if unresolved.
	validPath, wildErr := x.r.Run(ctx, "shuffledns", "-d", x.j.Root, "-l", input, "-r", resolvers, "-tr", resolvers, "-mode", "resolve", "-sw", "-t", strconv.Itoa(x.j.Policy.Concurrency), "-wt", strconv.Itoa(x.j.Policy.Concurrency), "-wo", filepath.Join(x.r.Dir, "wildcards.txt"), "-silent", "-duc")
	valid := map[string]bool{x.j.Root: true}
	parseErr := readLines(validPath, func(s string) error { valid[s] = true; return nil })
	if wildErr != nil || parseErr != nil {
		return errors.Join(wildErr, parseErr)
	}
	path, runErr := x.r.Run(ctx, "dnsx", "-l", input, "-a", "-aaaa", "-cname", "-mx", "-ns", "-txt", "-json", "-silent", "-duc", "-r", resolvers, "-rl", strconv.Itoa(x.j.Policy.Rate), "-t", strconv.Itoa(x.j.Policy.Concurrency))
	seen := map[string]bool{}
	e = readJSON(path, func(m map[string]any) error {
		host, err := core.Domain(text(m["host"]))
		if err != nil || !core.InScope(host, x.j.Root) {
			return nil
		}
		seen[host] = true
		data := map[string]any{"a": stringsOf(m["a"]), "aaaa": stringsOf(m["aaaa"]), "cname": stringsOf(m["cname"]), "mx": stringsOf(m["mx"]), "ns": stringsOf(m["ns"]), "txt": stringsOf(m["txt"]), "wildcard_suspected": !valid[host], "status": "resolved"}
		shared := x.j.CDNRules().MatchCNAME(stringsOf(m["cname"]))
		assessment := x.j.CDNRules().AssessEntry(host, stringsOf(m["cname"]), "")
		shared = shared || assessment.Shared
		if len(assessment.Matches) > 0 {
			data["cloud_entry"] = assessment
		}
		data["shared_infrastructure"] = shared
		x.add("dns", host, "dnsx", data)
		x.edge("domain", host, "dns", host, "dns_record")
		ips := append(stringsOf(m["a"]), stringsOf(m["aaaa"])...)
		for _, ip := range ips {
			x.add("ip", ip, "dnsx", map[string]any{})
			x.edge("domain", host, "ip", ip, "resolves_to")
		}
		if !valid[host] {
			x.result.Meta["wildcard_note"] = "Wildcard-suspected domains are retained as evidence but excluded from active IP/Web/TLS probes."
		}
		return nil
	})
	if runErr == nil && e == nil {
		for _, host := range names {
			if !seen[host] {
				x.add("dns", host, "dnsx", map[string]any{"status": "no_answer"})
				x.edge("domain", host, "dns", host, "dns_record")
			}
		}
	}
	return errors.Join(runErr, e)
}

type target struct {
	Host, IP string
	Shared   bool
	Entry    core.EntryAssessment
}

func (x *execution) targets(ctx context.Context) ([]target, error) {
	records, e := x.inputs(ctx, "dns")
	if e != nil {
		return nil, e
	}
	out := []target{}
	cdn := x.j.CDNRules()
	skipped := []map[string]string{}
	for _, r := range records {
		if r.Data["wildcard_suspected"] == true {
			continue
		}
		for _, ip := range append(stringsOf(r.Data["a"]), stringsOf(r.Data["aaaa"])...) {
			if !core.AllowedIP(ip, x.j.Policy) {
				if len(skipped) < 1000 {
					skipped = append(skipped, map[string]string{"host": r.Key, "ip": ip, "reason": "address policy or IPv6 disabled"})
				}
				continue
			}
			assessment := cdn.AssessEntry(r.Key, stringsOf(r.Data["cname"]), ip)
			out = append(out, target{Host: r.Key, IP: ip, Shared: assessment.Shared, Entry: assessment})
		}
	}
	x.result.Meta["skipped_addresses"] = skipped
	x.entryEvidence(out)
	return out, nil
}
func (x *execution) portsOnce(ctx context.Context) error {
	if !x.s.ExternalTools {
		return x.nativePortsOnce(ctx)
	}
	targets, e := x.targets(ctx)
	if e != nil {
		return e
	}
	ips := []string{}
	shared := map[string]bool{}
	cdn := x.j.CDNRules()
	policies := entryIPPolicies(targets)
	for _, t := range targets {
		if t.Shared {
			shared[t.IP] = true
		}
	}
	for _, t := range targets {
		if policies[t.IP].PortScan != "skip" && !x.completed[x.portCompletionKey(t.IP, targets)] {
			ips = append(ips, t.IP)
		}
	}
	ips = core.Unique(ips)
	if len(ips) == 0 {
		return nil
	}
	if e = x.limit(len(ips)); e != nil {
		return e
	}
	input, e := x.file("ips.txt", ips)
	if e != nil {
		return e
	}
	ports, e := x.j.Policy.PortSelection()
	if e != nil {
		return e
	}
	x.result.Meta["attempted_ips"] = ips
	x.result.Meta["ports_sha256"] = core.Hash([]byte(ports + "\n"))
	x.result.Meta["port_selection"] = ports
	iv := "4"
	if x.j.Policy.IPv6 {
		iv = "4,6"
	}
	probeCtx, slots, release, e := x.acquirePortSlots(ctx)
	if e != nil {
		return e
	}
	defer release()
	ctx = probeCtx
	mode := x.j.Policy.EffectivePortScanMode()
	if mode == "syn" {
		records, edges := len(x.result.Records), len(x.result.Edges)
		e = x.synPorts(ctx, ips, ports, targets, slots)
		if e == nil {
			for _, ip := range ips {
				x.complete(x.portCompletionKey(ip, targets))
			}
			return nil
		}
		if x.j.Policy.PortScanMode == "syn" || ctx.Err() != nil || !synPermissionError(e) {
			return e
		}
		x.result.Meta["port_scan_fallback"] = e.Error()
		x.result.Records = x.result.Records[:records]
		x.result.Edges = x.result.Edges[:edges]
	}
	// Naabu v2.3.3 sizes its Connect scan waitgroup using Rate, not -c.
	// Capping Rate by the granted slots therefore bounds its live scan workers.
	rate := min(x.j.Policy.EffectivePortRate(), slots)
	x.result.Meta["port_scan_mode"] = "connect"
	x.result.Meta["port_scan_rate"] = rate
	args := []string{"-l", input, "-p", ports, "-s", "c", "-j", "-silent", "-duc", "-cdn", "-iv", iv, "-rate", strconv.Itoa(rate), "-c", strconv.Itoa(x.j.Policy.Concurrency), "-retries", "2"}
	// An explicitly classified ALB exposes configurable listeners. Do not let
	// Naabu's coarse cloud/CDN heuristic silently restrict it to 80/443.
	cdnLimit := false
	for _, ip := range ips {
		cdnLimit = cdnLimit || naabuCDNLimit(cdn, targets, ip)
	}
	if cdnLimit {
		args = append(args, "-ec")
	}
	x.result.Meta["naabu_cdn_port_limit"] = cdnLimit
	path, runErr := x.r.Run(ctx, "naabu", args...)
	x.annotatePortCommand("connect", slots)
	allowed := map[string]bool{}
	for _, ip := range ips {
		allowed[ip] = true
	}
	e = readJSON(path, func(m map[string]any) error {
		ip := text(m["ip"])
		port, err := strconv.Atoi(text(m["port"]))
		if !allowed[ip] || err != nil || port < 1 || port > 65535 {
			return fmt.Errorf("unexpected naabu endpoint")
		}
		key := net.JoinHostPort(ip, strconv.Itoa(port))
		data := map[string]any{"ip": ip, "port": port, "transport": "tcp", "cdn": m["cdn"], "cdn_name": m["cdn-name"], "scan_mode": "connect"}
		if shared[ip] {
			data["shared_infrastructure"] = true
		}
		data["entry_ip_policy"] = policies[ip]
		if policies[ip].HostOnly {
			data["attribution"] = "cloud_entry_endpoint_not_origin"
		}
		x.add("endpoint", key, "naabu", data)
		x.edge("ip", ip, "endpoint", key, "exposes")
		return nil
	})
	if runErr == nil && e == nil {
		for _, ip := range ips {
			x.complete(x.portCompletionKey(ip, targets))
		}
	}
	return errors.Join(runErr, e)
}

type nmapRun struct {
	Hosts []struct {
		Addresses []struct {
			Addr string `xml:"addr,attr"`
		} `xml:"address"`
		Ports []struct {
			ID       int    `xml:"portid,attr"`
			Protocol string `xml:"protocol,attr"`
			State    struct {
				State string `xml:"state,attr"`
			} `xml:"state"`
			Service struct {
				Name       string `xml:"name,attr"`
				Product    string `xml:"product,attr"`
				Version    string `xml:"version,attr"`
				Tunnel     string `xml:"tunnel,attr"`
				Method     string `xml:"method,attr"`
				Confidence string `xml:"conf,attr"`
			} `xml:"service"`
		} `xml:"ports>port"`
		ExtraPorts []struct {
			State string `xml:"state,attr"`
			Count int    `xml:"count,attr"`
		} `xml:"ports>extraports"`
	} `xml:"host"`
}

func (x *execution) services(ctx context.Context) error {
	endpoints, e := x.inputs(ctx, "endpoint")
	if e != nil {
		return e
	}
	byIP := map[string][]string{}
	cdn := x.j.CDNRules()
	skipped := []string{}
	targets, e := x.targets(ctx)
	if e != nil {
		return e
	}
	entryPolicies := entryIPPolicies(targets)
	for _, r := range endpoints {
		if x.completed[r.Key] {
			continue
		}
		ip, port, e := net.SplitHostPort(r.Key)
		if e != nil || !core.AllowedIP(ip, x.j.Policy) {
			continue
		}
		if entryPolicies[ip].ServiceScan == "skip" || (cdn.SkipCDNServices && (r.Data["cdn"] == true || r.Data["shared_infrastructure"] == true || cdn.MatchIP(ip))) {
			if len(skipped) < 1000 {
				skipped = append(skipped, r.Key)
			}
			continue
		}
		byIP[ip] = append(byIP[ip], port)
	}
	x.result.Meta["skipped_cdn_endpoints"] = skipped
	ips := []string{}
	for ip := range byIP {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	keys := map[string]string{}
	for _, ip := range ips {
		keys[ip] = x.taskKey("services", ip, strings.Join(core.Unique(byIP[ip]), ","), string(core.JSON(entryPolicies[ip])))
	}
	return x.parallel(ctx, len(ips), x.j.Policy.ServiceParallelism, "services", func(ctx context.Context, x *execution, index int) error {
		ip := ips[index]
		return x.task(ctx, "services", keys[ip], func(ctx context.Context, x *execution) error {
			if !x.s.ExternalTools {
				return x.nativeServices(ctx, ip, byIP[ip], entryPolicies[ip])
			}
			args := []string{"-sT", "-sV", "--version-light", "-Pn", "-n", "--max-rate", strconv.Itoa(x.j.Policy.Rate), "--host-timeout", "5m", "-p", strings.Join(core.Unique(byIP[ip]), ","), "-oX", "-"}
			if strings.Contains(ip, ":") {
				args = append(args, "-6")
			}
			args = append(args, ip)
			path, err := x.r.Run(ctx, "nmap", args...)
			if err != nil {
				return err
			}
			f, e := os.Open(path)
			if e != nil {
				return e
			}
			var output nmapRun
			e = xml.NewDecoder(f).Decode(&output)
			f.Close()
			if e != nil {
				return e
			}
			// Nmap may exit zero when --host-timeout skips a host. Require
			// explicit states or a complete extraports summary for reuse.
			attempted := map[string]bool{}
			for _, p := range byIP[ip] {
				attempted[p] = true
			}
			for _, h := range output.Hosts {
				matches := false
				for _, a := range h.Addresses {
					if parsed := net.ParseIP(a.Addr); parsed != nil && parsed.Equal(net.ParseIP(ip)) {
						matches = true
					}
				}
				if !matches {
					continue
				}
				for _, p := range h.Ports {
					port := strconv.Itoa(p.ID)
					if attempted[port] && p.Protocol == "tcp" && p.State.State != "" {
						if p.State.State == "open" && p.Service.Name != "" {
							key := net.JoinHostPort(ip, port)
							data := map[string]any{"ip": ip, "port": p.ID, "name": p.Service.Name, "product": p.Service.Product, "version": p.Service.Version, "tunnel": p.Service.Tunnel, "method": p.Service.Method, "confidence": p.Service.Confidence}
							if entryPolicies[ip].HostOnly {
								data["entry_ip_policy"] = entryPolicies[ip]
								data["attribution"] = "cloud_entry_response_not_origin_fingerprint"
							}
							x.add("service", key, "nmap", data)
							x.edge("endpoint", key, "service", key, "runs")
						}
						x.complete(net.JoinHostPort(ip, port))
						delete(attempted, port)
					}
				}
				summary := 0
				for _, extra := range h.ExtraPorts {
					if extra.State != "" && extra.Count > 0 {
						summary += extra.Count
					}
				}
				if summary == len(attempted) {
					for port := range attempted {
						x.complete(net.JoinHostPort(ip, port))
						delete(attempted, port)
					}
				}
			}
			if len(attempted) > 0 {
				return fmt.Errorf("nmap did not complete %d ports for %s (possible host timeout)", len(attempted), ip)
			}
			return nil
		})
	})
}
func (x *execution) endpointTargets(ctx context.Context) (map[string][]string, []target, error) {
	targets, e := x.targets(ctx)
	if e != nil {
		return nil, nil, e
	}
	endpoints, e := x.inputs(ctx, "endpoint")
	if e != nil {
		return nil, nil, e
	}
	ports := map[string][]string{}
	for _, t := range targets {
		ports[t.IP] = append(ports[t.IP], "80", "443")
	}
	for _, r := range endpoints {
		ip, p, e := net.SplitHostPort(r.Key)
		if e == nil {
			ports[ip] = append(ports[ip], p)
		}
	}
	for ip, ps := range ports {
		ports[ip] = core.Unique(ps)
	}
	entryPorts(ports, targets)
	for ip, ps := range ports {
		ports[ip] = core.Unique(ps)
	}
	return ports, targets, nil
}
func (x *execution) webOnce(ctx context.Context) error {
	ports, targets, e := x.endpointTargets(ctx)
	if e != nil {
		return e
	}
	hosts, ips := []string{}, []string{}
	// httpx -pa probes a complete DNS backend set for each host:port.
	// Refresh a changed set as a whole to preserve aggregated observations.
	backendsByHost := map[string][]string{}
	for _, t := range targets {
		backendsByHost[t.Host] = append(backendsByHost[t.Host], t.IP)
	}
	keys := map[string]string{}
	for host, addresses := range backendsByHost {
		backendsByHost[host] = core.Unique(addresses)
	}
	for _, t := range targets {
		for _, p := range ports[t.IP] {
			host := net.JoinHostPort(t.Host, p)
			key := webCompletionKey(host, backendsByHost[t.Host], targets)
			if !x.completed[key] {
				hosts = append(hosts, host)
				keys[host] = key
			}
		}
		ips = append(ips, t.IP)
	}
	// Literal-IP services are also retained; domain probes preserve Host/SNI independently.
	entryPolicies := entryIPPolicies(targets)
	for ip, ps := range ports {
		if core.AllowedIP(ip, x.j.Policy) && !entryPolicies[ip].HostOnly {
			ips = append(ips, ip)
			for _, p := range ps {
				host := net.JoinHostPort(ip, p)
				key := probeKey(host, ip, "http+https")
				if !x.completed[key] {
					hosts = append(hosts, host)
					keys[host] = key
				}
			}
		}
	}
	hosts = core.Unique(hosts)
	if x.webHost != "" {
		selected := []string{}
		for _, h := range hosts {
			host, _, _ := net.SplitHostPort(h)
			if host == x.webHost {
				selected = append(selected, h)
			}
		}
		hosts = selected
	}
	if len(hosts) == 0 {
		return nil
	}
	if e = x.limit(len(hosts)); e != nil {
		return e
	}
	paths := []string{"/"}
	for _, t := range targets {
		if x.webHost == "" || t.Host == x.webHost {
			paths = append(paths, t.Entry.WebPaths...)
		}
	}
	paths = core.Unique(paths)
	if e = x.limit(len(hosts) * len(paths)); e != nil {
		return e
	}
	var path string
	var runErr error
	source := "native-http"
	if x.s.ExternalTools {
		// httpx v1.7.1 passes URL.Host (including an explicit port) to
		// GetDNSData in -pa mode. Use a bare host and separate ports so all
		// snapshot backends are enumerated instead of falling back to one IP.
		inputHosts, inputPorts := []string{}, []string{}
		for _, endpoint := range hosts {
			host, port, err := net.SplitHostPort(endpoint)
			if err != nil {
				return err
			}
			if strings.Contains(host, ":") {
				host = "[" + host + "]"
			}
			inputHosts = append(inputHosts, host)
			// Custom ports ignore -nf unless both protocols are selected explicitly.
			inputPorts = append(inputPorts, "http:"+port, "https:"+port)
		}
		input, e := x.file("web-targets.txt", core.Unique(inputHosts))
		if e != nil {
			return e
		}
		allow, e := x.file("allowed-ips.txt", core.Unique(ips))
		if e != nil {
			return e
		}
		resolver, closeResolver, e := snapshotResolver(targets)
		if e != nil {
			return e
		}
		defer closeResolver()
		args := []string{"-l", input, "-json", "-silent", "-duc", "-sc", "-title", "-td", "-server", "-ip", "-cdn", "-location", "-nf", "-pa", "-r", resolver, "-allow", allow, "-rl", strconv.Itoa(x.j.Policy.Rate), "-t", strconv.Itoa(x.j.Policy.Concurrency), "-timeout", "10", "-retries", "1", "-rstr", "1048576"}
		args = append(args, "-ports", strings.Join(core.Unique(inputPorts), ","))
		if len(paths) > 1 {
			args = append(args, "-path", strings.Join(paths, ","))
		}
		if !x.j.Policy.AllowPrivate {
			args = append(args, "-deny", core.DeniedCIDRs())
		}
		path, runErr = x.r.Run(ctx, "httpx", args...)
		source = "httpx"
	} else {
		path, runErr = x.runNativeHTTP(ctx, hosts, paths, targets)
	}
	backends := map[string][]map[string]any{}
	hostnames := map[string]string{}
	e = readJSON(path, func(m map[string]any) error {
		if status := text(m["status"]); status != "" && status != "success" && status != "read_error" {
			return nil
		}
		u, e := url.Parse(text(m["url"]))
		if e != nil || u.Host == "" {
			return fmt.Errorf("invalid httpx URL")
		}
		ip := text(m["host"])
		if parsed := net.ParseIP(ip); parsed == nil {
			ip = text(m["ip"])
		}
		if !core.AllowedIP(ip, x.j.Policy) {
			return fmt.Errorf("httpx returned disallowed IP")
		}
		// Keep the original JSONL in command artifacts, but do not create an
		// asset, relation or screenshot for a rejected protocol attempt.
		if core.HTTPProtocolMismatch(u.String(), m["status_code"], text(m["title"])) || core.HTTPProtocolMismatch(u.String(), m["status_code"], text(m["body"])) {
			return nil
		}
		key := u.Scheme + "://" + strings.ToLower(u.Host)
		if (u.Scheme == "http" && u.Port() == "80") || (u.Scheme == "https" && u.Port() == "443") {
			hostname := u.Hostname()
			if strings.Contains(hostname, ":") {
				hostname = "[" + hostname + "]"
			}
			key = u.Scheme + "://" + hostname
		}
		if u.EscapedPath() != "" && u.EscapedPath() != "/" {
			key += u.EscapedPath()
		}
		data := map[string]any{"url": key, "host": u.Hostname(), "ip": ip, "status_code": m["status_code"], "title": m["title"], "tech": stringsOf(m["tech"]), "webserver": m["webserver"], "location": m["location"], "cdn": m["cdn"], "cdn_name": m["cdn_name"]}
		for _, t := range targets {
			if t.Host == u.Hostname() && t.IP == ip && len(t.Entry.Matches) > 0 {
				data["cloud_entry"] = t.Entry
				data["attribution"] = "cloud_entry_response_not_origin_fingerprint"
				break
			}
		}
		backends[key] = append(backends[key], data)
		hostnames[key] = u.Hostname()
		host := u.Hostname()
		if core.InScope(host, x.j.Root) {
			x.edge("domain", host, "web", key, "serves")
		}
		x.edge("ip", ip, "web", key, "hosts_web")
		return nil
	})
	for key, items := range backends {
		sort.Slice(items, func(i, j int) bool { return text(items[i]["ip"]) < text(items[j]["ip"]) })
		data := map[string]any{"url": key, "host": hostnames[key], "backends": items}
		if x.j.Policy.Screenshots {
			data["screenshots"] = x.screenshots(ctx, key, items)
		}
		x.add("web", key, source, data)
	}
	if runErr == nil && e == nil && ctx.Err() == nil {
		for _, host := range hosts {
			x.complete(keys[host])
		}
	}
	return errors.Join(runErr, e, ctx.Err())
}
func (x *execution) tls(ctx context.Context) error {
	ports, targets, e := x.endpointTargets(ctx)
	if e != nil {
		return e
	}
	count := 0
	type group struct {
		target target
		inputs []string
		key    string
	}
	groups := []group{}
	seen := map[string]bool{}
	for _, t := range targets {
		inputs := []string{}
		for _, p := range ports[t.IP] {
			key := probeKey(t.Host, t.IP, p)
			if !x.completed[key] && !seen[key] {
				inputs = append(inputs, net.JoinHostPort(t.IP, p))
				seen[key] = true
			}
		}
		count += len(inputs)
		if e = x.limit(count); e != nil {
			return e
		}
		if len(inputs) > 0 {
			inputs = core.Unique(inputs)
			groups = append(groups, group{t, inputs, x.taskKey("tls", "native-tls-v1", t.Host, t.IP, strings.Join(inputs, ","), string(core.JSON(t.Entry)))})
		}
	}
	x.result.Meta["feedback_rounds"] = 1
	return x.parallel(ctx, len(groups), x.j.Policy.TLSParallelism, "tls", func(ctx context.Context, x *execution, index int) error {
		t, inputs := groups[index].target, groups[index].inputs
		return x.task(ctx, "tls", groups[index].key, func(ctx context.Context, x *execution) error {
			path, runErr := x.runTLS(ctx, t.Host, inputs)
			e := readJSON(path, func(m map[string]any) error {
				hash := ""
				if h, ok := m["fingerprint_hash"].(map[string]any); ok {
					hash = text(h["sha256"])
				}
				if hash == "" {
					return nil
				}
				ip := text(m["ip"])
				if ip != t.IP {
					return fmt.Errorf("unexpected TLS peer")
				}
				san := stringsOf(m["subject_an"])
				data := map[string]any{"sha256": hash, "subject_cn": m["subject_cn"], "subject_an": san, "issuer_dn": m["issuer_dn"], "not_before": m["not_before"], "not_after": m["not_after"]}
				x.add("certificate", hash, "native-tls", data)
				port := text(m["port"])
				binding := net.JoinHostPort(t.Host, port) + "@" + t.IP
				bindingData := map[string]any{"host": t.Host, "ip": t.IP, "port": port, "certificate": hash, "tls_version": m["tls_version"], "cipher": m["cipher"]}
				if len(t.Entry.Matches) > 0 {
					bindingData["cloud_entry"] = t.Entry
				}
				x.add("tls", binding, "native-tls", bindingData)
				x.edge("domain", t.Host, "tls", binding, "tls_binding")
				x.edge("tls", binding, "certificate", hash, "presents")
				webKey := "https://" + net.JoinHostPort(t.Host, port)
				if port == "443" {
					webKey = "https://" + t.Host
				}
				x.edge("web", webKey, "certificate", hash, "presents")
				names := append(san, text(m["subject_cn"]))
				for _, name := range core.Unique(names) {
					name = strings.TrimPrefix(name, "*.")
					d, err := core.Domain(name)
					if err != nil {
						continue
					}
					kind := "candidate"
					if core.InScope(d, x.j.Root) {
						kind = "domain"
					}
					if len(x.result.Records) >= x.j.Policy.MaxCandidates {
						return fmt.Errorf("certificate candidate limit reached")
					}
					x.domain(d, "native-tls:SAN")
					x.edge("certificate", hash, kind, d, "names")
				}
				return nil
			})
			if e != nil || runErr != nil {
				return errors.Join(runErr, e)
			}
			for _, endpoint := range inputs {
				_, port, _ := net.SplitHostPort(endpoint)
				x.complete(probeKey(t.Host, t.IP, port))
			}
			return nil
		})
	})
}
