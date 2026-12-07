package store

import (
	"context"
	"encoding/json"
	"fmt"

	"easm/internal/core"
	"github.com/jackc/pgx/v5"
)

const ingestBatchSize = 500
const ingestBatchBytes = 4 << 20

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

// Serialize and fingerprint before taking the project lock. Keep input order:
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
		// Capture times, rendering differences and image retention are evidence,
		// not HTTP asset changes. Preserve screenshots in observations only.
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

func ingest(ctx context.Context, tx pgx.Tx, j core.Job, records []preparedRecord, edges []core.Edge) error {
	var baseline bool
	if e := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM baselines WHERE root_id=$1 AND stage=$2 AND scan_id<>$3)", j.RootID, core.BaseStage(j.Stage), j.ScanID).Scan(&baseline); e != nil {
		return e
	}
	for start := 0; start < len(records); {
		end, size := start, 0
		for end < len(records) && end-start < ingestBatchSize {
			r := records[end]
			n := len(r.Data) + len(r.Kind) + len(r.Key) + len(r.Source) + 128
			if end > start && size+n > ingestBatchBytes {
				break
			}
			size += n
			end++
		}
		if e := ingestRecords(ctx, tx, j, records[start:end], baseline); e != nil {
			return e
		}
		start = end
	}
	for start := 0; start < len(edges); start += ingestBatchSize {
		if e := ingestEdges(ctx, tx, j, edges[start:min(start+ingestBatchSize, len(edges))], baseline); e != nil {
			return e
		}
	}
	return resolveRelations(ctx, tx, j.ProjectID)
}

type assetState struct {
	record            preparedRecord
	present, inactive bool
}

type eventWrite struct {
	assetKey
	Category    string          `json:"category"`
	Before      json.RawMessage `json:"before_data"`
	After       json.RawMessage `json:"after_data"`
	Fingerprint string          `json:"fingerprint"`
}

func ingestRecords(ctx context.Context, tx pgx.Tx, j core.Job, records []preparedRecord, baseline bool) error {
	keys, kinds := []string{}, []string{}
	order := []assetKey{}
	requested := map[assetKey]bool{}
	for _, r := range records {
		if !requested[r.assetKey] {
			requested[r.assetKey] = true
			order = append(order, r.assetKey)
			kinds, keys = append(kinds, r.Kind), append(keys, r.Key)
		}
	}
	// The project advisory lock serializes discovery writers; row locks also
	// serialize with an analyst marking an existing asset inactive.
	rows, e := tx.Query(ctx, `SELECT a.kind,a.key,a.data,a.fingerprint,a.inactive FROM assets a
 JOIN unnest($2::text[],$3::text[]) AS r(kind,key) ON a.kind=r.kind AND a.key=r.key
 WHERE a.project_id=$1 ORDER BY a.kind,a.key FOR UPDATE OF a`, j.ProjectID, kinds, keys)
	if e != nil {
		return e
	}
	states := map[assetKey]assetState{}
	for rows.Next() {
		var s assetState
		if e = rows.Scan(&s.record.Kind, &s.record.Key, &s.record.Data, &s.record.Fingerprint, &s.inactive); e != nil {
			rows.Close()
			return e
		}
		s.present = true
		states[s.record.assetKey] = s
	}
	rows.Close()
	if e = rows.Err(); e != nil {
		return e
	}

	type observationKey struct {
		assetKey
		source string
	}
	type eventKey struct {
		assetKey
		category, fingerprint string
	}
	observationIndexes := map[observationKey]int{}
	observations := []preparedRecord{}
	eventKeys := map[eventKey]bool{}
	events := []eventWrite{}
	for _, r := range records {
		previous := states[r.assetKey]
		category := ""
		switch {
		case !previous.present:
			category = "initial"
			if baseline {
				category = "new"
				if r.Kind == "certificate" {
					category = "changed"
				}
			}
		case previous.inactive:
			category = "reappeared"
		case previous.record.Fingerprint != r.Fingerprint && r.Kind != "domain" && r.Kind != "ip" && r.Kind != "candidate":
			category = "changed"
		}
		if category != "" {
			key := eventKey{r.assetKey, category, r.Fingerprint}
			if !eventKeys[key] {
				eventKeys[key] = true
				events = append(events, eventWrite{r.assetKey, category, previous.record.Data, r.Data, r.Fingerprint})
			}
		}
		states[r.assetKey] = assetState{record: r, present: true}
		key := observationKey{r.assetKey, r.Source}
		if i, ok := observationIndexes[key]; ok {
			observations[i] = r
		} else {
			observationIndexes[key] = len(observations)
			observations = append(observations, r)
		}
	}
	assets := make([]preparedRecord, 0, len(order))
	for _, key := range order {
		assets = append(assets, states[key].record)
	}
	if e = writeJSONRows(ctx, tx, `INSERT INTO assets(project_id,kind,key,data,fingerprint)
 SELECT $1,r.kind,r.key,r.data,r.fingerprint FROM jsonb_to_recordset($2::jsonb) AS r(kind text,key text,data jsonb,fingerprint text)
 ORDER BY r.kind,r.key ON CONFLICT(project_id,kind,key) DO UPDATE SET
 data=EXCLUDED.data,fingerprint=EXCLUDED.fingerprint,last_seen=now(),inactive=false`, assets, j.ProjectID); e != nil {
		return e
	}
	if e = writeJSONRows(ctx, tx, `INSERT INTO observations(asset_id,job_id,root_id,source,data,generation)
 SELECT a.id,$3,$4,r.source,r.data,$5 FROM jsonb_to_recordset($2::jsonb) AS r(kind text,key text,source text,data jsonb)
 JOIN assets a ON a.project_id=$1 AND a.kind=r.kind AND a.key=r.key
 ON CONFLICT(asset_id,job_id,source) DO UPDATE SET data=EXCLUDED.data,generation=EXCLUDED.generation,observed_at=now()`, observations, j.ProjectID, j.ID, j.RootID, j.Generation); e != nil {
		return e
	}
	if len(events) > 0 {
		if e = writeJSONRows(ctx, tx, `INSERT INTO events(project_id,asset_id,job_id,category,before_data,after_data,fingerprint)
 SELECT $1,a.id,$3,r.category,r.before_data,r.after_data,r.fingerprint
 FROM jsonb_to_recordset($2::jsonb) AS r(kind text,key text,category text,before_data jsonb,after_data jsonb,fingerprint text)
 JOIN assets a ON a.project_id=$1 AND a.kind=r.kind AND a.key=r.key ON CONFLICT DO NOTHING`, events, j.ProjectID, j.ID); e != nil {
			return e
		}
	}
	return nil
}

type edgeWrite struct {
	FromKind    string          `json:"from_kind"`
	FromKey     string          `json:"from_key"`
	ToKind      string          `json:"to_kind"`
	ToKey       string          `json:"to_key"`
	Type        string          `json:"type"`
	Data        json.RawMessage `json:"data"`
	Fingerprint string          `json:"fingerprint"`
}

func ingestEdges(ctx context.Context, tx pgx.Tx, j core.Job, edges []core.Edge, baseline bool) error {
	seen := map[core.Edge]bool{}
	writes := []edgeWrite{}
	changes := []edgeWrite{}
	for _, edge := range edges {
		if seen[edge] {
			continue
		}
		seen[edge] = true
		r := edgeWrite{FromKind: edge.FromKind, FromKey: edge.FromKey, ToKind: edge.ToKind, ToKey: edge.ToKey, Type: edge.Type}
		if baseline && edge.Type == "resolves_to" {
			r.Data = core.JSON(map[string]any{"relationship": edge.Type, "from": edge.FromKey, "to": edge.ToKey})
			r.Fingerprint = core.Hash(r.Data)
			changes = append(changes, r)
		}
		writes = append(writes, r)
	}
	if len(changes) > 0 {
		if e := writeJSONRows(ctx, tx, `INSERT INTO events(project_id,asset_id,job_id,category,after_data,fingerprint)
 SELECT $1,b.id,$3,'changed',r.data,r.fingerprint FROM jsonb_to_recordset($2::jsonb)
 AS r(from_kind text,from_key text,to_kind text,to_key text,type text,data jsonb,fingerprint text)
 JOIN assets a ON a.project_id=$1 AND a.kind=r.from_kind AND a.key=r.from_key
 JOIN assets b ON b.project_id=$1 AND b.kind=r.to_kind AND b.key=r.to_key
 WHERE EXISTS(SELECT 1 FROM observations o JOIN jobs j ON j.id=o.job_id WHERE o.asset_id=b.id AND j.scan_id<>$4)
 AND NOT EXISTS(SELECT 1 FROM relations rel WHERE rel.project_id=$1 AND rel.from_asset=a.id AND rel.to_asset=b.id AND rel.type='resolves_to')
 ON CONFLICT DO NOTHING`, changes, j.ProjectID, j.ID, j.ScanID); e != nil {
			return e
		}
	}
	return writeJSONRows(ctx, tx, `INSERT INTO pending_relations(project_id,root_id,from_kind,from_key,to_kind,to_key,type,job_id,generation)
 SELECT $1,$4,r.from_kind,r.from_key,r.to_kind,r.to_key,r.type,$3,$5
 FROM jsonb_to_recordset($2::jsonb) AS r(from_kind text,from_key text,to_kind text,to_key text,type text)
 ON CONFLICT(job_id,from_kind,from_key,to_kind,to_key,type) DO UPDATE SET generation=EXCLUDED.generation,observed_at=now()`, writes, j.ProjectID, j.ID, j.RootID, j.Generation)
}

// $1 is always the project, $2 the bounded JSON batch, then the remaining IDs.
func writeJSONRows(ctx context.Context, tx pgx.Tx, query string, rows any, project int64, ids ...any) error {
	raw, e := json.Marshal(rows)
	if e != nil {
		return e
	}
	args := append([]any{project, raw}, ids...)
	_, e = tx.Exec(ctx, query, args...)
	return e
}
