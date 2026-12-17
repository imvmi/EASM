package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"time"

	"easm/internal/core"
	"easm/internal/probe"
)

func (x *execution) runNativeHTTP(ctx context.Context, hosts, paths []string, targets []target) (string, error) {
	addresses := map[string][]string{}
	for _, target := range targets {
		addresses[target.Host] = append(addresses[target.Host], target.IP)
	}
	requests := []probe.HTTPTarget{}
	for _, endpoint := range hosts {
		host, _, err := net.SplitHostPort(endpoint)
		if err != nil {
			return "", err
		}
		ips := core.Unique(addresses[host])
		if net.ParseIP(host) != nil {
			ips = []string{host}
		}
		for _, ip := range ips {
			if !core.AllowedIP(ip, x.j.Policy) {
				return "", fmt.Errorf("HTTP address excluded by policy: %s", ip)
			}
			for _, path := range paths {
				for _, scheme := range []string{"http", "https"} {
					requests = append(requests, probe.HTTPTarget{URL: scheme + "://" + endpoint + path, IP: ip})
				}
			}
		}
	}
	opts := probe.HTTPOptions{Concurrency: max(1, x.j.Policy.Concurrency), Rate: max(1, x.j.Policy.Rate), Timeout: 10 * time.Second, MaxBody: 1 << 20}
	index := len(x.r.Logs)
	err := x.nativeEvidence("native-http", "http-v1/wappalyzer-0.2.96", map[string]any{"targets": requests, "options": opts}, func(out *json.Encoder) error {
		engine := x.s.HTTPProbe
		if engine == nil {
			engine = probe.NativeHTTP{}
		}
		incomplete := 0
		err := engine.Scan(ctx, requests, opts, func(result probe.HTTPObservation) error {
			if result.Status == "timeout" || result.Status == "error" || result.Status == "read_error" {
				incomplete++
			}
			return out.Encode(result)
		})
		if incomplete > 0 {
			err = errors.Join(err, fmt.Errorf("HTTP incomplete for %d attempts; inspect native HTTP evidence", incomplete))
		}
		return err
	})
	return filepath.Join(x.r.Dir, fmt.Sprintf("%s%03d-native-http.stdout", x.r.Prefix, index)), err
}
