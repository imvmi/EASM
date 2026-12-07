package core

import (
	"fmt"
	"net/url"
	"strings"
)

// A protocol rejection is probe evidence, not an HTTP application. Do not infer
// this from a port number or a generic 400/4xx response.
func HTTPProtocolMismatch(rawURL string, status any, title string) bool {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "http" || fmt.Sprint(status) != "400" {
		return false
	}
	title = strings.Join(strings.Fields(strings.ToLower(title)), " ")
	title = strings.TrimPrefix(title, "400 ")
	return title == "the plain http request was sent to https port"
}

// FilterWebProtocolMismatches also protects ingestion of persisted probe results
// produced by older Workers. It preserves successful probe completion and raw
// command evidence, and does not mutate shared/cached input maps or slices.
func FilterWebProtocolMismatches(result Result) Result {
	removed := map[string]map[string]bool{}
	retained := map[string]map[string]bool{}
	records := make([]Record, 0, len(result.Records))
	for _, r := range result.Records {
		if r.Kind != "web" {
			records = append(records, r)
			continue
		}
		backends, ok := webMaps(r.Data["backends"])
		if !ok || len(backends) == 0 {
			if HTTPProtocolMismatch(r.Key, r.Data["status_code"], fmt.Sprint(r.Data["title"])) {
				removed[r.Key] = map[string]bool{}
				continue
			}
			retained[r.Key] = map[string]bool{}
			records = append(records, r)
			continue
		}
		valid := make([]map[string]any, 0, len(backends))
		for _, b := range backends {
			ip, _ := b["ip"].(string)
			if HTTPProtocolMismatch(r.Key, b["status_code"], fmt.Sprint(b["title"])) {
				if removed[r.Key] == nil {
					removed[r.Key] = map[string]bool{}
				}
				removed[r.Key][ip] = true
				continue
			}
			if retained[r.Key] == nil {
				retained[r.Key] = map[string]bool{}
			}
			retained[r.Key][ip] = true
			valid = append(valid, b)
		}
		if len(valid) == 0 {
			continue
		}
		if len(valid) != len(backends) {
			data := make(map[string]any, len(r.Data))
			for k, v := range r.Data {
				data[k] = v
			}
			data["backends"] = valid
			if shots, ok := webMaps(data["screenshots"]); ok {
				kept := []map[string]any{}
				for _, shot := range shots {
					if retained[r.Key][fmt.Sprint(shot["ip"])] {
						kept = append(kept, shot)
					}
				}
				data["screenshots"] = kept
			}
			r.Data = data
		}
		records = append(records, r)
	}
	edges := make([]Edge, 0, len(result.Edges))
	for _, e := range result.Edges {
		if e.FromKind == "web" && removed[e.FromKey] != nil && retained[e.FromKey] == nil {
			continue
		}
		if e.ToKind == "web" && removed[e.ToKey] != nil {
			if retained[e.ToKey] == nil {
				continue
			}
			if e.Type == "hosts_web" && e.FromKind == "ip" && removed[e.ToKey][e.FromKey] && !retained[e.ToKey][e.FromKey] {
				continue
			}
		}
		edges = append(edges, e)
	}
	result.Records, result.Edges = records, edges
	return result
}

func webMaps(value any) ([]map[string]any, bool) {
	switch rows := value.(type) {
	case []map[string]any:
		return rows, true
	case []any:
		out := make([]map[string]any, 0, len(rows))
		for _, row := range rows {
			m, ok := row.(map[string]any)
			if !ok {
				return nil, false
			}
			out = append(out, m)
		}
		return out, true
	}
	return nil, false
}
