package scanner

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"easm/internal/core"
	"golang.org/x/sync/semaphore"
)

// Standalone adapters/tests also share a process-wide budget across Scanners.
// Workers use the database budget, including across processes and containers.
var localPortSlots = semaphore.NewWeighted(core.PortConcurrencyLimit)

func (x *execution) acquirePortSlots(ctx context.Context) (context.Context, int, func(), error) {
	requested := x.j.Policy.EffectivePortConcurrency()
	start := time.Now()
	if x.s.Store != nil {
		lease, err := x.s.Store.AcquirePortSlots(ctx, requested)
		if err != nil {
			return ctx, 0, nil, err
		}
		x.result.Meta["port_scan_concurrency"] = lease.Slots
		x.result.Meta["port_scan_global_limit"] = core.PortConcurrencyLimit
		x.metric("port_budget_wait_seconds", time.Since(start).Seconds())
		return lease.Context, lease.Slots, lease.Release, nil
	}
	if err := localPortSlots.Acquire(ctx, int64(requested)); err != nil {
		return ctx, 0, nil, err
	}
	x.result.Meta["port_scan_concurrency"] = requested
	x.result.Meta["port_scan_global_limit"] = core.PortConcurrencyLimit
	return ctx, requested, func() { localPortSlots.Release(int64(requested)) }, nil
}

func synPermissionError(err error) bool {
	return errors.Is(err, os.ErrPermission) || strings.Contains(strings.ToLower(err.Error()), "syn privileges unavailable")
}

func (x *execution) annotatePortCommand(mode string, slots int) {
	if len(x.r.Logs) == 0 {
		return
	}
	log := &x.r.Logs[len(x.r.Logs)-1]
	log.ScanMode = mode
	log.ProbeConcurrency = slots
	log.ProbeGlobalLimit = core.PortConcurrencyLimit
	log.FallbackReason, _ = x.result.Meta["port_scan_fallback"].(string)
}

func (x *execution) synPorts(ctx context.Context, ips []string, ports string, targets []target, slots int) error {
	x.result.Meta["port_scan_mode"] = "syn"
	x.result.Meta["port_scan_rate"] = x.j.Policy.EffectivePortRate()
	policies := entryIPPolicies(targets)
	cdn := x.j.CDNRules()
	for _, ip := range ips {
		selection := ports
		// SYN uses the scan's DNS/cloud-entry and IP/CIDR policy snapshot.
		// An explicitly classified, non-shared ALB keeps its full listener range.
		shared := policies[ip].Shared || cdn.MatchIP(ip)
		if shared && naabuCDNLimit(cdn, targets, ip) {
			selection = "80,443"
		}
		args := []string{"--privileged", "-sS", "-Pn", "-n", "--max-parallelism", strconv.Itoa(slots), "--max-rate", strconv.Itoa(x.j.Policy.EffectivePortRate()), "--max-retries", "2", "-p", selection, "-oX", "-"}
		if strings.Contains(ip, ":") {
			args = append(args, "-6")
		}
		args = append(args, ip)
		path, err := x.r.Run(ctx, "nmap", args...)
		x.annotatePortCommand("syn", slots)
		if err != nil {
			if len(x.r.Logs) > 0 {
				last := x.r.Logs[len(x.r.Logs)-1]
				raw, _ := os.ReadFile(filepath.Join(x.r.Dir, last.Stderr))
				message := strings.ToLower(string(raw))
				for _, match := range []string{"operation not permitted", "permission denied", "requires root privileges", "couldn't open a raw socket"} {
					if strings.Contains(message, match) {
						return fmt.Errorf("SYN privileges unavailable: %w", err)
					}
				}
			}
			return err
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		var output nmapRun
		err = xml.NewDecoder(f).Decode(&output)
		f.Close()
		if err != nil {
			return err
		}
		if err := x.addSYNEndpoints(output, ip, selection, shared, policies[ip]); err != nil {
			return err
		}
	}
	return nil
}

// Validate complete coverage before committing evidence/completion. Nmap may
// exit successfully yet omit a host (e.g. timeout); that is not an empty scan.
func (x *execution) addSYNEndpoints(output nmapRun, ip, selection string, shared bool, policy core.EntryAssessment) error {
	selected := map[int]bool{}
	if selection == "1-65535" {
		for p := 1; p <= 65535; p++ {
			selected[p] = true
		}
	} else {
		for _, value := range strings.Split(selection, ",") {
			p, err := strconv.Atoi(value)
			if err != nil || p < 1 || p > 65535 {
				return fmt.Errorf("invalid SYN port selection %q", selection)
			}
			selected[p] = true
		}
	}
	for _, host := range output.Hosts {
		matches := false
		for _, address := range host.Addresses {
			matches = matches || net.ParseIP(ip).Equal(net.ParseIP(address.Addr))
		}
		if !matches {
			continue
		}
		seen := map[int]bool{}
		open := []int{}
		for _, port := range host.Ports {
			if !selected[port.ID] || seen[port.ID] || port.Protocol != "tcp" || port.State.State == "" {
				return fmt.Errorf("unexpected SYN port result for %s", ip)
			}
			seen[port.ID] = true
			if port.State.State == "open" {
				open = append(open, port.ID)
			}
		}
		count := len(seen)
		for _, extra := range host.ExtraPorts {
			if extra.State == "" || extra.State == "open" || extra.Count < 0 {
				return fmt.Errorf("invalid SYN port summary for %s", ip)
			}
			count += extra.Count
		}
		if count != len(selected) {
			return fmt.Errorf("incomplete SYN scan for %s: %d/%d ports", ip, count, len(selected))
		}
		for _, port := range open {
			key := net.JoinHostPort(ip, strconv.Itoa(port))
			data := map[string]any{"ip": ip, "port": port, "transport": "tcp", "scan_mode": "syn", "cdn": shared, "entry_ip_policy": policy}
			if shared {
				data["shared_infrastructure"] = true
			}
			if policy.HostOnly {
				data["attribution"] = "cloud_entry_endpoint_not_origin"
			}
			x.add("endpoint", key, "nmap", data)
			x.edge("ip", ip, "endpoint", key, "exposes")
		}
		return nil
	}
	return fmt.Errorf("SYN scan did not report host %s", ip)
}
