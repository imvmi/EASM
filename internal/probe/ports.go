package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"easm/internal/netprobe/engine/portscanengine"
	"easm/internal/netprobe/netutil"
)

var ErrSYNUnavailable = errors.New("native SYN unavailable")

type PortOptions struct {
	Mode        string        `json:"mode"`
	Concurrency int           `json:"concurrency"`
	Rate        int           `json:"rate"`
	Timeout     time.Duration `json:"timeout"`
	Retries     int           `json:"retries"`
}
type PortObservation struct {
	IP      string `json:"ip"`
	Port    uint16 `json:"port"`
	Status  string `json:"status"`
	Attempt int    `json:"attempt"`
	Mode    string `json:"scan_mode"`
}
type PortScanner interface {
	Scan(context.Context, string, []uint16, PortOptions, func(PortObservation) error) error
}
type NativePorts struct{}

func (NativePorts) Scan(ctx context.Context, ip string, ports []uint16, opts PortOptions, emit func(PortObservation) error) error {
	if net.ParseIP(ip) == nil || opts.Concurrency < 1 || opts.Rate < 1 || opts.Timeout <= 0 || opts.Retries < 0 || opts.Retries > 5 || emit == nil {
		return fmt.Errorf("invalid port scan options")
	}
	for _, port := range ports {
		if port == 0 {
			return fmt.Errorf("invalid port 0")
		}
	}
	if opts.Mode == "syn" {
		return scanSYN(ctx, ip, ports, opts, emit)
	}
	if opts.Mode != "connect" {
		return fmt.Errorf("unsupported port scan mode %q", opts.Mode)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	pending := append([]uint16(nil), ports...)
	for attempt := 0; attempt <= opts.Retries && len(pending) > 0; attempt++ {
		scanner, err := portscanengine.NewConnect(ctx, opts.Rate, opts.Concurrency, opts.Timeout)
		if err != nil {
			return err
		}
		jobs := make(chan *portscanengine.ScanTarget)
		results, err := scanner.StartScanGoRoutine(jobs)
		if err != nil {
			scanner.StopScan()
			return err
		}
		producer := make(chan struct{})
		go func(ports []uint16) {
			defer close(producer)
			defer close(jobs)
			for _, port := range ports {
				select {
				case jobs <- &portscanengine.ScanTarget{IP: ip, Port: port, Protocol: netutil.ProtoTCP}:
				case <-ctx.Done():
					return
				}
			}
		}(pending)
		next := []uint16{}
		var emitErr error
		for result := range results {
			if emitErr != nil {
				continue
			}
			if result.Status == netutil.PortFiltered {
				next = append(next, result.Port)
			}
			status := map[netutil.PortStatus]string{netutil.PortOpen: "open", netutil.PortClosed: "closed", netutil.PortFiltered: "filtered"}[result.Status]
			emitErr = emit(PortObservation{IP: ip, Port: result.Port, Status: status, Attempt: attempt + 1, Mode: "connect"})
			if emitErr != nil {
				cancel()
			}
		}
		<-producer
		scanner.StopScan()
		if emitErr != nil || ctx.Err() != nil {
			return errors.Join(emitErr, ctx.Err())
		}
		if scanner.ErrorCount() > 0 {
			return fmt.Errorf("NetProbe Connect had %d unclassified network errors", scanner.ErrorCount())
		}
		if scanner.CompletedCount() != uint64(len(pending)) {
			return fmt.Errorf("NetProbe Connect incomplete: %d/%d probes", scanner.CompletedCount(), len(pending))
		}
		pending = next
	}
	return ctx.Err()
}
