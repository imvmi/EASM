package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	"easm/internal/core"
	"easm/internal/probe"
)

func (x *execution) nativePortsOnce(ctx context.Context) error {
	targets, err := x.targets(ctx)
	if err != nil {
		return err
	}
	policies := entryIPPolicies(targets)
	ips := []string{}
	for _, target := range targets {
		if policies[target.IP].PortScan != "skip" && !x.completed[x.portCompletionKey(target.IP, targets)] {
			ips = append(ips, target.IP)
		}
	}
	ips = core.Unique(ips)
	if len(ips) == 0 {
		return nil
	}
	if err := x.limit(len(ips)); err != nil {
		return err
	}
	selection, err := x.j.Policy.PortSelection()
	if err != nil {
		return err
	}
	ports, err := core.ParseTCPPorts(selection)
	if err != nil {
		return err
	}
	x.result.Meta["port_selection"] = selection
	x.result.Meta["ports_sha256"] = core.Hash([]byte(selection + "\n"))
	ctx, slots, release, err := x.acquirePortSlots(ctx)
	if err != nil {
		return err
	}
	defer release()
	x.result.Meta["attempted_ips"] = ips
	for _, ip := range ips {
		selection := ports
		policy := policies[ip]
		if (policy.Shared || x.j.CDNRules().MatchIP(ip)) && naabuCDNLimit(x.j.CDNRules(), targets, ip) {
			selection = []uint16{80, 443}
		}
		mode := x.j.Policy.EffectivePortScanMode()
		observations, err := x.runNativePorts(ctx, ip, selection, mode, slots)
		if errors.Is(err, probe.ErrSYNUnavailable) && x.j.Policy.PortScanMode != "syn" && ctx.Err() == nil {
			x.result.Meta["port_scan_fallback"] = err.Error()
			mode = "connect"
			observations, err = x.runNativePorts(ctx, ip, selection, mode, slots)
		}
		for _, result := range observations {
			if result.Status != "open" {
				continue
			}
			key := net.JoinHostPort(ip, strconv.Itoa(int(result.Port)))
			data := map[string]any{"ip": ip, "port": int(result.Port), "transport": "tcp", "scan_mode": mode, "cdn": policy.Shared, "entry_ip_policy": policy}
			if policy.Shared {
				data["shared_infrastructure"] = true
			}
			if policy.HostOnly {
				data["attribution"] = "cloud_entry_endpoint_not_origin"
			}
			x.add("endpoint", key, "native-ports", data)
			x.edge("ip", ip, "endpoint", key, "exposes")
		}
		if err != nil {
			return err
		}
		x.complete(x.portCompletionKey(ip, targets))
	}
	return nil
}

func (x *execution) runNativePorts(ctx context.Context, ip string, ports []uint16, mode string, slots int) ([]probe.PortObservation, error) {
	opts := probe.PortOptions{Mode: mode, Concurrency: slots, Rate: x.j.Policy.EffectivePortRate(), Timeout: 2 * time.Second, Retries: 2}
	x.result.Meta["port_scan_mode"] = mode
	x.result.Meta["port_scan_rate"] = opts.Rate
	observations := []probe.PortObservation{}
	seen := map[uint16]bool{}
	selected := map[uint16]bool{}
	covered := map[uint16]bool{}
	for _, port := range ports {
		selected[port] = true
	}
	err := x.nativeEvidence("native-ports", "netprobe-connect-v1/native-syn-v1", map[string]any{"ip": ip, "ports": ports, "options": opts}, func(out *json.Encoder) error {
		engine := x.s.PortProbe
		if engine == nil {
			engine = probe.NativePorts{}
		}
		err := engine.Scan(ctx, ip, ports, opts, func(result probe.PortObservation) error {
			if result.IP != ip || !selected[result.Port] || result.Mode != mode || (result.Status != "open" && result.Status != "closed" && result.Status != "filtered") {
				return fmt.Errorf("invalid native port observation: %+v", result)
			}
			if err := out.Encode(result); err != nil {
				return err
			}
			covered[result.Port] = true
			if result.Status == "open" && !seen[result.Port] {
				seen[result.Port] = true
				observations = append(observations, result)
			}
			return nil
		})
		if len(covered) != len(selected) {
			err = errors.Join(err, fmt.Errorf("native port coverage incomplete: %d/%d", len(covered), len(selected)))
		}
		return err
	})
	x.annotatePortCommand(mode, slots)
	return observations, err
}
