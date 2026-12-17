package scanner

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"easm/internal/core"
	"golang.org/x/net/dns/dnsmessage"
)

type nativeDNSResult struct {
	Host           string              `json:"host"`
	Records        map[string][]string `json:"records"`
	Status         string              `json:"status"`
	Queries        []dnsEvidence       `json:"queries"`
	Wildcard       bool                `json:"wildcard_suspected"`
	WildcardStatus string              `json:"wildcard_status"`
}

type nativeDNSResolver struct {
	resolvers []string
	ticks     <-chan time.Time
	lookup    riskLookup
}

func (r *nativeDNSResolver) query(ctx context.Context, host string, typ dnsmessage.Type) (dnsEvidence, []dnsEvidence) {
	var last dnsEvidence
	var attempts []dnsEvidence
	for _, resolver := range r.resolvers {
		if err := ctx.Err(); err != nil {
			return dnsEvidence{Error: err.Error()}, attempts
		}
		select {
		case <-ctx.Done():
			return dnsEvidence{Error: ctx.Err().Error()}, attempts
		case <-r.ticks:
		}
		last = r.lookup(ctx, host, resolver, typ)
		attempts = append(attempts, last)
		if last.Error == "" && (last.RCode == "NOERROR" || last.RCode == "NXDOMAIN") {
			return last, attempts
		}
	}
	if last.Error == "" {
		last.Error = "DNS query failed: " + last.RCode
	}
	return last, attempts
}

// Only follow answers reachable through the queried name's CNAME chain. Extra
// records in recursive replies cannot introduce unrelated IPs into the scan.
func (r *nativeDNSResolver) resolve(ctx context.Context, host string, full bool) nativeDNSResult {
	result := nativeDNSResult{Host: host, Records: map[string][]string{}, Status: "no_answer", Queries: []dnsEvidence{}}
	types := []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA}
	if full {
		types = append(types, dnsmessage.TypeCNAME, dnsmessage.TypeMX, dnsmessage.TypeNS, dnsmessage.TypeTXT)
	}
	for _, typ := range types {
		name := host
		seen := map[string]bool{}
		for hop := 0; hop < 16; hop++ {
			if seen[name] {
				result.Status = "inconclusive"
				break
			}
			seen[name] = true
			q, attempts := r.query(ctx, name, typ)
			result.Queries = append(result.Queries, attempts...)
			if q.Error != "" {
				result.Status = "inconclusive"
				break
			}
			current := name
			visited := map[string]bool{}
			for !visited[current] {
				visited[current] = true
				next := ""
				for _, a := range q.Answers {
					if a.Name != current {
						continue
					}
					if a.Type == "CNAME" {
						next = a.Value
						result.Records["cname"] = append(result.Records["cname"], a.Value)
					}
					if a.Type == dnsType(typ) {
						key := strings.ToLower(a.Type)
						result.Records[key] = append(result.Records[key], a.Value)
					}
				}
				if next == "" {
					break
				}
				if visited[next] {
					result.Status = "inconclusive"
					return result
				}
				current = next
			}
			if current != name && seen[current] {
				result.Status = "inconclusive"
				break
			}
			if typ == dnsmessage.TypeCNAME || current == name || q.RCode == "NXDOMAIN" {
				break
			}
			if len(result.Records[strings.ToLower(dnsType(typ))]) > 0 {
				break
			}
			name = current
			if hop == 15 {
				result.Status = "inconclusive"
			}
		}
	}
	for key, values := range result.Records {
		result.Records[key] = core.Unique(values)
	}
	if result.Status != "inconclusive" && len(result.Records) > 0 {
		result.Status = "resolved"
	}
	return result
}

// Each parent is sampled separately, so a wildcard below dev.example.com is
// checked even when example.com itself has no wildcard. Cache is scoped to this
// immutable stage execution, not shared between roots or scans.
func wildcardParents(names []string, root string) []string {
	parents := []string{}
	for _, name := range names {
		for name != root {
			_, parent, ok := strings.Cut(name, ".")
			if !ok || !core.InScope(parent, root) {
				break
			}
			parents = append(parents, parent)
			name = parent
		}
	}
	return core.Unique(parents)
}

func dnsOverlap(a, b nativeDNSResult) bool {
	for _, kind := range []string{"a", "aaaa", "cname"} {
		for _, v := range a.Records[kind] {
			for _, other := range b.Records[kind] {
				if v == other {
					return true
				}
			}
		}
	}
	return false
}

func (x *execution) resolverValues(ctx context.Context) ([]string, error) {
	p := x.j.Policy
	var cfg core.SourceConfig
	if len(p.Resolvers) == 0 && x.s.Store != nil {
		var err error
		cfg, err = x.s.Store.Sources(ctx)
		if err != nil {
			return nil, err
		}
	}
	if err := p.FreezeResolvers(cfg); err != nil {
		return nil, err
	}
	return p.Resolvers, nil
}

func (x *execution) dnsResolvers(ctx context.Context) ([]string, error) {
	values, err := x.resolverValues(ctx)
	if err != nil {
		return nil, err
	}
	addresses := []string{}
	for _, value := range values {
		address, err := core.ResolverAddress(value)
		if err != nil {
			return nil, err
		}
		addresses = append(addresses, address)
	}
	if len(addresses) == 0 {
		return nil, fmt.Errorf("no DNS resolvers configured")
	}
	x.result.Meta["resolvers"] = values
	return addresses, nil
}

func collectDNS(ctx context.Context, names []string, concurrency int, resolve func(context.Context, string) nativeDNSResult, emit func(nativeDNSResult) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	jobs := make(chan string)
	results := make(chan nativeDNSResult, max(1, concurrency))
	var wg sync.WaitGroup
	for i := 0; i < min(max(1, concurrency), len(names)); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for name := range jobs {
				if ctx.Err() != nil {
					return
				}
				result := resolve(ctx, name)
				select {
				case results <- result:
				case <-ctx.Done():
					return
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(jobs)
		for _, name := range names {
			select {
			case jobs <- name:
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() { wg.Wait(); close(results) }()
	var err error
	for result := range results {
		if err == nil {
			err = emit(result)
			if err != nil {
				cancel()
			}
		}
	}
	return errors.Join(err, ctx.Err())
}

func (x *execution) scanNativeDNS(ctx context.Context, names []string, brute bool, emit func(nativeDNSResult)) error {
	resolvers, err := x.dnsResolvers(ctx)
	if err != nil {
		return err
	}
	return x.scanNativeDNSWith(ctx, names, brute, resolvers, queryRiskDNS, emit)
}

func (x *execution) scanNativeDNSWith(ctx context.Context, names []string, brute bool, resolvers []string, lookup riskLookup, emit func(nativeDNSResult)) error {
	if len(names) == 0 {
		return ctx.Err()
	}
	return x.nativeEvidence("native-dns", "dns-v1", map[string]any{"names": names, "resolvers": resolvers, "rate": x.j.Policy.Rate, "concurrency": x.j.Policy.Concurrency, "wildcard_samples": 3, "bruteforce": brute}, func(out *json.Encoder) error {
		ticker := time.NewTicker(time.Second / time.Duration(max(1, x.j.Policy.Rate)))
		defer ticker.Stop()
		r := nativeDNSResolver{resolvers: resolvers, ticks: ticker.C, lookup: lookup}
		samples := map[string][]nativeDNSResult{}
		parents := wildcardParents(names, x.j.Root)
		probeParents := map[string]string{}
		probeNames := []string{}
		for _, parent := range parents {
			for i := 0; i < 3; i++ {
				var nonce [12]byte
				if _, err := rand.Read(nonce[:]); err != nil {
					return err
				}
				name := "easm-" + hex.EncodeToString(nonce[:]) + "." + parent
				probeParents[name] = parent
				probeNames = append(probeNames, name)
			}
		}
		if err := collectDNS(ctx, probeNames, x.j.Policy.Concurrency, func(ctx context.Context, name string) nativeDNSResult { return r.resolve(ctx, name, false) }, func(result nativeDNSResult) error {
			result.WildcardStatus = "baseline"
			samples[probeParents[result.Host]] = append(samples[probeParents[result.Host]], result)
			return out.Encode(result)
		}); err != nil {
			return err
		}
		incomplete := 0
		err := collectDNS(ctx, names, x.j.Policy.Concurrency, func(ctx context.Context, name string) nativeDNSResult { return r.resolve(ctx, name, !brute) }, func(result nativeDNSResult) error {
			result.WildcardStatus = "not_detected"
			for _, parent := range wildcardParents([]string{result.Host}, x.j.Root) {
				for _, sample := range samples[parent] {
					if sample.Status == "inconclusive" {
						result.WildcardStatus = "inconclusive"
					}
					if dnsOverlap(result, sample) {
						result.Wildcard = true
					}
				}
			}
			if result.Wildcard {
				result.WildcardStatus = "suspected"
			}
			if result.WildcardStatus == "inconclusive" {
				result.Status = "inconclusive"
			}
			if result.Status == "inconclusive" {
				incomplete++
			}
			if err := out.Encode(result); err != nil {
				return err
			}
			emit(result)
			return nil
		})
		if incomplete > 0 {
			err = errors.Join(err, fmt.Errorf("DNS incomplete for %d names; inspect native DNS evidence", incomplete))
		}
		return err
	})
}

func (x *execution) nativeBrute(ctx context.Context) error {
	if x.j.Targeted {
		x.result.Meta["skipped"] = "known-domain-only scan"
		return nil
	}
	content, hash, err := x.s.Store.Dictionary(ctx, x.j.Policy.DictionaryID)
	if err != nil {
		return err
	}
	words := strings.Fields(content)
	if err := x.limit(len(words)); err != nil {
		return err
	}
	x.result.Meta["dictionary_sha256"] = hash
	names := []string{}
	for _, word := range words {
		name, err := core.Domain(word + "." + x.j.Root)
		if err != nil {
			return fmt.Errorf("invalid dictionary entry %q: %w", word, err)
		}
		names = append(names, name)
	}
	names = core.Unique(names)
	x.result.Meta["candidate_count"] = len(names)
	return x.scanNativeDNS(ctx, names, true, func(result nativeDNSResult) {
		if result.Status == "resolved" && !result.Wildcard {
			x.domain(result.Host, "native-dns:bruteforce")
		}
	})
}

func (x *execution) nativeDNS(ctx context.Context) error {
	records, err := x.inputs(ctx, "domain")
	if err != nil {
		return err
	}
	known := map[string]bool{}
	if strings.HasSuffix(x.j.Stage, "-feedback") {
		previous, err := x.inputs(ctx, "dns")
		if err != nil {
			return err
		}
		for _, r := range previous {
			if r.Data["status"] != "inconclusive" {
				known[r.Key] = true
			}
		}
	}
	names := []string{}
	for _, r := range records {
		if core.InScope(r.Key, x.j.Root) && !known[r.Key] {
			names = append(names, r.Key)
		}
	}
	names = core.Unique(names)
	if err := x.limit(len(names)); err != nil {
		return err
	}
	return x.scanNativeDNS(ctx, names, false, x.addNativeDNS)
}

func (x *execution) addNativeDNS(result nativeDNSResult) {
	data := map[string]any{"status": result.Status, "wildcard_suspected": result.Wildcard, "wildcard_status": result.WildcardStatus}
	for _, kind := range []string{"a", "aaaa", "cname", "mx", "ns", "txt"} {
		data[kind] = core.Unique(result.Records[kind])
	}
	// Partial replies remain in the raw log. Do not admit their addresses into
	// downstream stages until all required queries and wildcard checks complete.
	if result.Status == "inconclusive" {
		data["a"] = []string{}
		data["aaaa"] = []string{}
	}
	assessment := x.j.CDNRules().AssessEntry(result.Host, result.Records["cname"], "")
	data["shared_infrastructure"] = assessment.Shared || x.j.CDNRules().MatchCNAME(result.Records["cname"])
	if len(assessment.Matches) > 0 {
		data["cloud_entry"] = assessment
	}
	x.add("dns", result.Host, "native-dns", data)
	x.edge("domain", result.Host, "dns", result.Host, "dns_record")
	for _, ip := range append(stringsOf(data["a"]), stringsOf(data["aaaa"])...) {
		x.add("ip", ip, "native-dns", map[string]any{})
		x.edge("domain", result.Host, "ip", ip, "resolves_to")
	}
	if result.Wildcard {
		x.result.Meta["wildcard_note"] = "Wildcard-suspected domains are retained as evidence but excluded from active IP/Web/TLS probes."
	}
}
