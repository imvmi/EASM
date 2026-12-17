package core

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"

	"golang.org/x/net/idna"
)

type Policy struct {
	Schedule           string   `json:"schedule"`
	Timezone           string   `json:"timezone"`
	Hour               int      `json:"hour"`
	Ports              string   `json:"ports"`
	CustomPorts        string   `json:"custom_ports,omitempty"`
	Resolvers          []string `json:"resolvers,omitempty"`
	PortScanMode       string   `json:"port_scan_mode,omitempty"`
	PortRate           int      `json:"port_rate,omitempty"`
	PortConcurrency    int      `json:"port_concurrency,omitempty"`
	DictionaryID       int64    `json:"dictionary_id"`
	Rate               int      `json:"rate"`
	Concurrency        int      `json:"concurrency"`
	ServiceParallelism int      `json:"service_parallelism"`
	TLSParallelism     int      `json:"tls_parallelism"`
	TimeoutMinutes     int      `json:"timeout_minutes"`
	Retries            int      `json:"retries"`
	MaxCandidates      int      `json:"max_candidates"`
	AllowPrivate       bool     `json:"allow_private"`
	IPv6               bool     `json:"ipv6"`
	RetentionDays      int      `json:"retention_days"`
	Screenshots        bool     `json:"screenshots"`
}

func DefaultPolicy() Policy {
	return Policy{Schedule: "daily", Timezone: "Asia/Shanghai", Hour: 2, Ports: "top1000", PortScanMode: "auto", PortRate: 1000, PortConcurrency: 500, Rate: 100, Concurrency: 20, ServiceParallelism: 2, TLSParallelism: 4, TimeoutMinutes: 120, Retries: 2, MaxCandidates: 100000, RetentionDays: 30}
}
func (p Policy) Validate() error {
	if p.PortScanMode != "" && p.PortScanMode != "auto" && p.PortScanMode != "syn" && p.PortScanMode != "connect" {
		return fmt.Errorf("port_scan_mode must be auto, syn or connect")
	}
	if p.PortRate < 0 || p.PortRate > 10000 || p.PortConcurrency < 0 || p.PortConcurrency > PortConcurrencyLimit {
		return fmt.Errorf("port rate must be 1–10000 and concurrency 1–2000 (0 uses defaults)")
	}
	if p.ServiceParallelism < 1 || p.ServiceParallelism > 16 || p.TLSParallelism < 1 || p.TLSParallelism > 32 {
		return fmt.Errorf("service/TLS parallelism out of range")
	}
	if p.Schedule != "daily" && p.Schedule != "weekly" && p.Schedule != "manual" {
		return fmt.Errorf("schedule must be daily, weekly or manual")
	}
	if _, err := time.LoadLocation(p.Timezone); err != nil {
		return fmt.Errorf("invalid timezone")
	}
	if p.Hour < 0 || p.Hour > 23 || p.Rate < 1 || p.Rate > 10000 || p.Concurrency < 1 || p.Concurrency > 200 || p.TimeoutMinutes < 1 || p.TimeoutMinutes > 1440 || p.Retries < 0 || p.Retries > 5 || p.MaxCandidates < 100 || p.MaxCandidates > 1000000 || p.RetentionDays < 1 || p.RetentionDays > 3650 {
		return fmt.Errorf("policy limits out of range")
	}
	if _, err := p.PortSelection(); err != nil {
		return err
	}
	return (SourceConfig{Resolvers: p.Resolvers}).Validate()
}
func (p Policy) Next(now time.Time) *time.Time {
	if p.Schedule == "manual" {
		return nil
	}
	loc, _ := time.LoadLocation(p.Timezone)
	if loc == nil {
		loc = time.UTC
	}
	n := now.In(loc)
	next := time.Date(n.Year(), n.Month(), n.Day(), p.Hour, 0, 0, 0, loc)
	if !next.After(now) {
		next = next.AddDate(0, 0, 1)
	}
	if p.Schedule == "weekly" {
		for next.Weekday() != time.Monday {
			next = next.AddDate(0, 0, 1)
		}
	}
	u := next.UTC()
	return &u
}

var label = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func Domain(s string) (string, error) {
	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	a, err := idna.Lookup.ToASCII(s)
	if err != nil || len(a) > 253 || !strings.Contains(a, ".") {
		return "", fmt.Errorf("invalid domain %q", s)
	}
	if _, err := netip.ParseAddr(a); err == nil {
		return "", fmt.Errorf("IP is not a domain")
	}
	for _, l := range strings.Split(a, ".") {
		if !label.MatchString(l) {
			return "", fmt.Errorf("invalid domain %q", s)
		}
	}
	return a, nil
}
func InScope(host, root string) bool { return host == root || strings.HasSuffix(host, "."+root) }
func Hash(b []byte) string           { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func JSON(v any) []byte              { b, _ := json.Marshal(v); return b }
func Unique(a []string) []string {
	m := map[string]bool{}
	for _, s := range a {
		if s != "" {
			m[s] = true
		}
	}
	r := []string{}
	for s := range m {
		r = append(r, s)
	}
	sort.Strings(r)
	return r
}

// These special-use ranges are excluded before handing literal addresses to probes.
var blockedRanges = []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "::/96", "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/32", "2001:db8::/32", "2002::/16", "fc00::/7", "fe80::/10", "ff00::/8"}

func DeniedCIDRs() string { return strings.Join(blockedRanges, ",") }
func AllowedIP(s string, p Policy) bool {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return false
	}
	a = a.Unmap()
	if a.Is6() && !p.IPv6 {
		return false
	}
	if !a.IsGlobalUnicast() {
		return false
	}
	if p.AllowPrivate {
		return true
	}
	for _, s := range blockedRanges {
		if netip.MustParsePrefix(s).Contains(a) {
			return false
		}
	}
	return true
}

type DictionaryMeta struct {
	Original   int    `json:"original"`
	Valid      int    `json:"valid"`
	Duplicates int    `json:"duplicates"`
	Invalid    int    `json:"invalid"`
	Dotted     int    `json:"dotted"`
	RawSHA     string `json:"raw_sha256"`
	Source     string `json:"source"`
}

func CleanDictionary(raw []byte) (string, DictionaryMeta) {
	m := DictionaryMeta{RawSHA: Hash(raw)}
	seen := map[string]bool{}
	words := []string{}
	for _, s := range strings.Split(strings.TrimPrefix(string(raw), "\ufeff"), "\n") {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" {
			continue
		}
		m.Original++
		if strings.Contains(s, ".") {
			m.Dotted++
			continue
		}
		if !label.MatchString(s) {
			m.Invalid++
			continue
		}
		if seen[s] {
			m.Duplicates++
			continue
		}
		seen[s] = true
		words = append(words, s)
	}
	sort.Strings(words)
	m.Valid = len(words)
	return strings.Join(words, "\n") + "\n", m
}

type Record struct {
	Kind   string         `json:"kind"`
	Key    string         `json:"key"`
	Source string         `json:"source"`
	Data   map[string]any `json:"data"`
}
type Edge struct{ FromKind, FromKey, ToKind, ToKey, Type string }
type Result struct {
	Timings   Timings        `json:"timings"`
	Records   []Record       `json:"records"`
	Edges     []Edge         `json:"edges"`
	Meta      map[string]any `json:"meta"`
	Completed []Probe        `json:"completed,omitempty"`
}

// Probe keys describe attempted targets, including attempts without positive results.
type Probe struct {
	Kind string `json:"kind"`
	Key  string `json:"key"`
}
type Job struct {
	Targeted                      bool
	KnownDomains                  []KnownDomain
	Timings                       Timings
	ID, ScanID, ProjectID, RootID int64
	Generation                    int64
	Root, Stage                   string
	Position, Attempts            int
	Policy                        Policy
	CDNConfig                     CDNConfig
}

type KnownDomain struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Note      string `json:"note"`
	CreatedBy int64  `json:"created_by"`
}

func (j Job) IncludesDomain(name string) bool {
	if !j.Targeted {
		return true
	}
	for _, seed := range j.KnownDomains {
		if seed.Name == name {
			return true
		}
	}
	return false
}

var Stages = []string{"passive", "bruteforce", "dns", "ports", "services", "web", "tls", "dns-feedback", "ports-feedback", "services-feedback", "web-feedback", "tls-feedback", "risk", "risk-feedback"}

func BaseStage(s string) string { return strings.TrimSuffix(s, "-feedback") }
