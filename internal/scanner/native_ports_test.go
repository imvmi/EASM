package scanner

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"easm/internal/core"
	"easm/internal/probe"
)

type portFixture func(context.Context, string, []uint16, probe.PortOptions, func(probe.PortObservation) error) error

func (f portFixture) Scan(ctx context.Context, ip string, ports []uint16, opts probe.PortOptions, emit func(probe.PortObservation) error) error {
	return f(ctx, ip, ports, opts, emit)
}

func TestNativeCustomPortsAndProjectResolvers(t *testing.T) {
	p := core.DefaultPolicy()
	p.Ports = "custom"
	p.CustomPorts = "8443,443,8000-8001,443"
	p.Resolvers = []string{"127.0.0.1:5353"}
	calls := 0
	x := &execution{s: &Scanner{PortProbe: portFixture(func(ctx context.Context, ip string, ports []uint16, opts probe.PortOptions, emit func(probe.PortObservation) error) error {
		calls++
		if !reflect.DeepEqual(ports, []uint16{443, 8000, 8001, 8443}) || opts.Mode != "connect" {
			t.Fatal(ports, opts)
		}
		for _, port := range ports {
			if err := emit(probe.PortObservation{IP: ip, Port: port, Status: "closed", Attempt: 1, Mode: opts.Mode}); err != nil {
				return err
			}
		}
		return nil
	})}, j: core.Job{Policy: p}, r: &Runner{Dir: t.TempDir()}, completed: map[string]bool{}, result: core.Result{Meta: map[string]any{}}, inputSnapshot: map[string][]core.Record{"dns": {{Kind: "dns", Key: "www.example.com", Data: map[string]any{"a": []string{"8.8.8.8"}}}}}}
	before := x.portCompletionKey("8.8.8.8", nil)
	if err := x.nativePortsOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if calls != 1 || len(x.result.Completed) != 1 || x.result.Meta["port_selection"] != "443,8000-8001,8443" {
		t.Fatal(calls, x.result)
	}
	x.j.Policy.CustomPorts = "22"
	if before == x.portCompletionKey("8.8.8.8", nil) {
		t.Fatal("different custom port sets reused completion")
	}
	resolvers, err := x.dnsResolvers(context.Background())
	if err != nil || !reflect.DeepEqual(resolvers, p.Resolvers) {
		t.Fatal(resolvers, err)
	}
}

func TestNativePortsRejectMissingEvidenceAndExplicitSYNFallback(t *testing.T) {
	for _, mode := range []string{"connect", "syn"} {
		t.Run(mode, func(t *testing.T) {
			p := core.DefaultPolicy()
			p.PortScanMode = mode
			calls := 0
			x := &execution{s: &Scanner{PortProbe: portFixture(func(ctx context.Context, ip string, ports []uint16, opts probe.PortOptions, emit func(probe.PortObservation) error) error {
				calls++
				if mode == "syn" {
					return probe.ErrSYNUnavailable
				}
				return emit(probe.PortObservation{IP: ip, Port: ports[0], Status: "open", Attempt: 1, Mode: opts.Mode})
			})}, j: core.Job{Policy: p}, r: &Runner{Dir: t.TempDir()}, result: core.Result{Meta: map[string]any{}}, inputSnapshot: map[string][]core.Record{"dns": {{Kind: "dns", Key: "www.example.com", Data: map[string]any{"a": []string{"8.8.8.8"}}}}}}
			err := x.nativePortsOnce(context.Background())
			if err == nil || len(x.result.Completed) > 0 || calls != 1 {
				t.Fatal("partial scan was completed or SYN silently fell back", err, x.result, calls)
			}
			if mode == "syn" && !errors.Is(err, probe.ErrSYNUnavailable) {
				t.Fatal(err)
			}
			if len(x.r.Logs) != 1 || x.r.Logs[0].Exit == 0 || x.r.Logs[0].ProbeGlobalLimit != 2000 {
				t.Fatal("failure/quota evidence missing", x.r.Logs)
			}
		})
	}
}
