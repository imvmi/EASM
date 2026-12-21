package store

import (
	"context"
	"encoding/json"
	"fmt"

	"easm/internal/core"
)

type assetKey struct {
	Kind string `json:"kind"`
	Key  string `json:"key"`
}

type preparedRecord struct {
	assetKey
	Source      string          `json:"source"`
	Data        json.RawMessage `json:"data"`
	Fingerprint string          `json:"fingerprint"`
}

// Serialize and fingerprint before taking the writer lock. Keep input order:
// different records for one asset may represent real intermediate changes.
func prepareRecords(ctx context.Context, records []core.Record) ([]preparedRecord, error) {
	out := make([]preparedRecord, 0, len(records))
	for _, r := range records {
		if e := ctx.Err(); e != nil {
			return nil, e
		}
		if r.Kind == "" || r.Key == "" {
			continue
		}
		data := r.Data
		if data == nil {
			data = map[string]any{}
		}
		raw, e := json.Marshal(data)
		if e != nil {
			return nil, fmt.Errorf("encode %s %q: %w", r.Kind, r.Key, e)
		}
		fingerprintData := raw
		// Screenshots remain evidence, not HTTP asset changes.
		if r.Kind == "web" {
			stable := make(map[string]any, len(data))
			for k, v := range data {
				if k != "screenshots" {
					stable[k] = v
				}
			}
			fingerprintData = core.JSON(stable)
		}
		if r.Kind == "risk" {
			stable := map[string]any{}
			for _, key := range []string{"host", "risk_type", "status", "rule_id", "rule_version", "provider", "severity", "confidence", "takeover"} {
				stable[key] = data[key]
			}
			fingerprintData = core.JSON(stable)
		}
		out = append(out, preparedRecord{assetKey{r.Kind, r.Key}, r.Source, raw, core.Hash(fingerprintData)})
	}
	return out, nil
}
