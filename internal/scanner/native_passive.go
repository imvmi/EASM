package scanner

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"easm/internal/core"
	"easm/internal/probe"
)

func (x *execution) nativePassive(ctx context.Context, cfg core.SourceConfig) error {
	opts := probe.PassiveOptions{Sources: cfg.Sources, Excluded: cfg.Excluded, Rate: max(1, x.j.Policy.Rate), Concurrency: min(8, max(1, x.j.Policy.Concurrency)), Timeout: 15 * time.Minute}
	statuses := map[string]string{}
	x.result.Meta["sources"] = statuses
	x.result.Meta["source_status_note"] = "Each provider has isolated state; unconfigured providers are recorded separately from successful empty responses."
	return x.nativeEvidence("native-passive", "subfinder-library-2.6.8", map[string]any{"root": x.j.Root, "options": opts}, func(out *json.Encoder) error {
		engine := x.s.PassiveProbe
		if engine == nil {
			engine = probe.NativePassive{}
		}
		seen := map[string]bool{}
		return engine.Scan(ctx, x.j.Root, opts, func(result probe.PassiveObservation) error {
			if err := out.Encode(result); err != nil {
				return err
			}
			if result.Status != "result" {
				statuses[result.Source] = result.Status
				return nil
			}
			host := strings.TrimPrefix(result.Host, "*.")
			key := host + "\x00" + result.Source
			if seen[key] {
				return nil
			}
			seen[key] = true
			if err := x.limit(len(seen)); err != nil {
				return err
			}
			x.domain(host, "subfinder:"+result.Source)
			return nil
		})
	})
}
