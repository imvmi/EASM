package scanner

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"easm/internal/core"
	cde "easm/internal/netprobe/engine/componentdetectionengine"
	"easm/internal/netprobe/engine/networkbudget"
	"easm/internal/netprobe/engine/ratelimiter"
)

func (x *execution) nativeServices(ctx context.Context, ip string, ports []string, policy core.EntryAssessment) error {
	ports = core.Unique(ports)
	inputs := make([]cde.PortData, 0, len(ports))
	for _, value := range ports {
		port, err := strconv.Atoi(value)
		if err != nil || port < 1 || port > 65535 {
			return fmt.Errorf("invalid service port")
		}
		inputs = append(inputs, cde.PortData{IP: ip, Port: uint16(port), Protocol: "tcp", CheckPort: true})
	}
	workers := min(max(1, x.j.Policy.Concurrency), 32)
	options := cde.ComponentDetectionOptions{RecordRuleVersion: true, Timeout: 2 * time.Second, PortTimeout: 8 * time.Second, Rarity: 2, MaxProbes: 12, Workers: workers, Limiter: ratelimiter.New(max(1, x.j.Policy.Rate)), Connections: networkbudget.New(workers)}
	return x.nativeEvidence("native-services", "netprobe-services-v1", map[string]any{"ip": ip, "ports": ports, "workers": workers, "rate": x.j.Policy.Rate, "rarity": options.Rarity, "max_probes": options.MaxProbes, "port_timeout": options.PortTimeout}, func(out *json.Encoder) error {
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		engine, err := cde.NewComponentDetectionEngineWithContext(ctx, options)
		if err != nil {
			return err
		}
		defer engine.Stop()
		count, failed := 0, 0
		var writeErr error
		for result := range engine.StartGoRoutine(inputs) {
			count++
			if writeErr != nil {
				continue
			}
			banner := base64.StdEncoding.EncodeToString([]byte(result.Banner))
			if err := out.Encode(struct {
				*cde.CDEResult
				BannerBase64 string `json:"banner_base64"`
			}{result, banner}); err != nil {
				writeErr = err
				cancel()
				continue
			}
			key := net.JoinHostPort(result.IP, strconv.Itoa(int(result.Port)))
			if result.Failure != "" && result.CheckStatus != "refused" {
				failed++
				continue
			}
			if result.Service != "" {
				tunnel := ""
				if result.ProbeTLS || result.TLS != nil {
					tunnel = "ssl"
				}
				data := map[string]any{"ip": ip, "port": int(result.Port), "name": result.Service, "product": result.Product, "version": result.Version, "tunnel": tunnel, "method": result.MatchType, "confidence": result.Confidence, "banner": result.Banner, "cpe": result.CPE, "info": result.Info, "os": result.OS, "device_type": result.DeviceType, "rule_version": result.RuleVersion, "matched_probe": result.MatchedProbe, "matched_rule": result.MatchedRule}
				if policy.HostOnly {
					data["entry_ip_policy"] = policy
					data["attribution"] = "cloud_entry_response_not_origin_fingerprint"
				}
				// PostgreSQL jsonb cannot store U+0000. Keep a readable escaped
				// projection and an exact binary banner alongside the raw evidence.
				for key, value := range data {
					switch value := value.(type) {
					case string:
						data[key] = serviceText(value)
					case []string:
						values := make([]string, len(value))
						for i, text := range value {
							values[i] = serviceText(text)
						}
						data[key] = values
					}
				}
				data["banner_base64"] = banner
				x.add("service", key, "native-services", data)
				x.edge("endpoint", key, "service", key, "runs")
			}
			x.complete(key)
		}
		if count != len(inputs) || failed > 0 {
			err = fmt.Errorf("service identification incomplete: %d/%d results, %d failed endpoints", count, len(inputs), failed)
		}
		return errors.Join(err, writeErr, ctx.Err())
	})
}

func serviceText(value string) string {
	return strings.ReplaceAll(strings.ToValidUTF8(value, "�"), "\x00", `\x00`)
}
