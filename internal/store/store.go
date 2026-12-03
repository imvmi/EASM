package store

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"easm/internal/core"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"
)

//go:embed schema.sql
var schema string

type Store struct{ DB *pgxpool.Pool }

func Open(ctx context.Context, url string) (*Store, error) {
	p, e := pgxpool.New(ctx, url)
	if e != nil {
		return nil, e
	}
	if e = p.Ping(ctx); e != nil {
		p.Close()
		return nil, e
	}
	return &Store{p}, nil
}
func (s *Store) Migrate(ctx context.Context) error {
	tx, e := s.DB.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	if _, e = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(82736001)"); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, schema); e != nil {
		return e
	}
	return tx.Commit(ctx)
}
func (s *Store) Bootstrap(ctx context.Context, user, password, resources string) error {
	var count int
	if e := s.DB.QueryRow(ctx, "SELECT count(*) FROM users").Scan(&count); e != nil {
		return e
	}
	if count == 0 {
		if len(password) < 12 {
			return fmt.Errorf("EASM_ADMIN_PASSWORD must have at least 12 characters for initial setup")
		}
		h, e := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
		if e != nil {
			return e
		}
		if _, e = s.DB.Exec(ctx, "INSERT INTO users(username,password_hash,role) VALUES($1,$2,'admin') ON CONFLICT DO NOTHING", user, string(h)); e != nil {
			return e
		}
	}
	raw, e := os.ReadFile(filepath.Join(resources, "subdomains-10000.txt"))
	if e != nil {
		return e
	}
	if core.Hash(raw) != "67915c7cd3d824b31d9df85fedaa4403b5dec5e842348753c61518ddba207f5d" {
		return fmt.Errorf("default dictionary checksum mismatch")
	}
	_, e = s.AddDictionary(ctx, "DictionaryHouse / 默认字典", raw, "https://github.com/DictionaryHouse/Subdomain_List (blob 22479af46f439008ade8f00e5704be38b245c7c6)")
	return e
}
func (s *Store) AddDictionary(ctx context.Context, name string, raw []byte, source string) (int64, error) {
	content, m := core.CleanDictionary(raw)
	m.Source = source
	if m.Valid == 0 {
		return 0, fmt.Errorf("dictionary has no valid single-label entries")
	}
	var id int64
	e := s.DB.QueryRow(ctx, `INSERT INTO dictionaries(name,sha256,content,metadata) VALUES($1,$2,$3,$4) ON CONFLICT(sha256) DO UPDATE SET sha256=EXCLUDED.sha256 RETURNING id`, name, core.Hash([]byte(content)), content, core.JSON(m)).Scan(&id)
	return id, e
}
func (s *Store) Dictionary(ctx context.Context, id int64) (string, string, error) {
	var content, hash string
	e := s.DB.QueryRow(ctx, "SELECT content,sha256 FROM dictionaries WHERE id=$1", id).Scan(&content, &hash)
	return content, hash, e
}

func Rows(ctx context.Context, db interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, sql string, args ...any) ([]map[string]any, error) {
	rows, e := db.Query(ctx, sql, args...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		vals, e := rows.Values()
		if e != nil {
			return nil, e
		}
		m := map[string]any{}
		for i, f := range rows.FieldDescriptions() {
			m[f.Name] = vals[i]
		}
		out = append(out, m)
	}
	return out, rows.Err()
}
func (s *Store) Query(ctx context.Context, sql string, args ...any) ([]map[string]any, error) {
	return Rows(ctx, s.DB, sql, args...)
}
func (s *Store) StartScan(ctx context.Context, project int64, trigger string) (int64, error) {
	tx, e := s.DB.Begin(ctx)
	if e != nil {
		return 0, e
	}
	defer tx.Rollback(ctx)
	id, e := startScan(ctx, tx, project, trigger)
	if e != nil {
		return 0, e
	}
	return id, tx.Commit(ctx)
}
func startScan(ctx context.Context, tx pgx.Tx, project int64, trigger string) (int64, error) {
	var raw []byte
	if e := tx.QueryRow(ctx, "SELECT policy FROM projects WHERE id=$1 FOR UPDATE", project).Scan(&raw); e != nil {
		return 0, e
	}
	var active bool
	if e := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM scans WHERE project_id=$1 AND status IN ('queued','running'))", project).Scan(&active); e != nil {
		return 0, e
	}
	if active {
		return 0, fmt.Errorf("project already has an active scan")
	}
	roots, e := Rows(ctx, tx, "SELECT id FROM roots WHERE project_id=$1 AND enabled ORDER BY id", project)
	if e != nil {
		return 0, e
	}
	if len(roots) == 0 {
		return 0, fmt.Errorf("project has no enabled root domains")
	}
	var id int64
	if e = tx.QueryRow(ctx, "INSERT INTO scans(project_id,policy,trigger) VALUES($1,$2,$3) RETURNING id", project, raw, trigger).Scan(&id); e != nil {
		return 0, e
	}
	for _, r := range roots {
		for i, stage := range core.Stages {
			if _, e = tx.Exec(ctx, "INSERT INTO jobs(scan_id,root_id,stage,position) VALUES($1,$2,$3,$4)", id, r["id"], stage, i); e != nil {
				return 0, e
			}
		}
	}
	return id, nil
}
func (s *Store) Schedule(ctx context.Context) error {
	tx, e := s.DB.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	rows, e := Rows(ctx, tx, "SELECT id,policy FROM projects WHERE next_run<=now() ORDER BY id FOR UPDATE SKIP LOCKED")
	if e != nil {
		return e
	}
	for _, r := range rows {
		var p core.Policy
		if e = json.Unmarshal(core.JSON(r["policy"]), &p); e != nil {
			return e
		}
		id := r["id"].(int64)
		var active bool
		if e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM scans WHERE project_id=$1 AND status IN ('queued','running'))", id).Scan(&active); e != nil {
			return e
		}
		var roots int
		if e = tx.QueryRow(ctx, "SELECT count(*) FROM roots WHERE project_id=$1 AND enabled", id).Scan(&roots); e != nil {
			return e
		}
		if active || roots == 0 {
			if _, e = tx.Exec(ctx, "INSERT INTO system_events(project_id,message) VALUES($1,$2)", id, "Scheduled trigger skipped: active scan or no enabled roots"); e != nil {
				return e
			}
		} else {
			if _, e = startScan(ctx, tx, id, "schedule"); e != nil {
				return e
			}
		}
		if _, e = tx.Exec(ctx, "UPDATE projects SET next_run=$2 WHERE id=$1", id, p.Next(time.Now())); e != nil {
			return e
		}
	}
	return tx.Commit(ctx)
}
func (s *Store) Claim(ctx context.Context, worker string) (*core.Job, error) {
	tx, e := s.DB.Begin(ctx)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback(ctx)
	// A stale lease consumes an attempt. Exhausted jobs become terminal, permitting downstream enrichment.
	if _, e = tx.Exec(ctx, `UPDATE jobs j SET status='failed',error='worker lease expired; retry budget exhausted',finished_at=now() FROM scans s WHERE j.scan_id=s.id AND j.status='running' AND j.lease_until<now() AND j.attempts>(s.policy->>'retries')::int`); e != nil {
		return nil, e
	}
	var j core.Job
	var raw []byte
	e = tx.QueryRow(ctx, `SELECT j.id,j.scan_id,j.root_id,r.project_id,r.name,j.stage,j.position,j.attempts,j.generation,s.policy
 FROM jobs j JOIN scans s ON s.id=j.scan_id JOIN roots r ON r.id=j.root_id
 WHERE s.status IN ('queued','running') AND ((j.status='pending' AND j.available_at<=now()) OR (j.status='running' AND j.lease_until<now()))
 AND NOT EXISTS(SELECT 1 FROM jobs prev WHERE prev.scan_id=j.scan_id AND prev.root_id=j.root_id AND prev.position<j.position AND prev.status IN ('pending','running'))
	 ORDER BY j.scan_id,j.position,j.id FOR UPDATE OF j SKIP LOCKED LIMIT 1`).Scan(&j.ID, &j.ScanID, &j.RootID, &j.ProjectID, &j.Root, &j.Stage, &j.Position, &j.Attempts, &j.Generation, &raw)
	if errors.Is(e, pgx.ErrNoRows) {
		if e = tx.Commit(ctx); e != nil {
			return nil, e
		}
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	if e = json.Unmarshal(raw, &j.Policy); e != nil {
		return nil, e
	}
	j.Attempts++
	j.Generation++
	if _, e = tx.Exec(ctx, "UPDATE jobs SET status='running',attempts=$2,worker=$3,generation=$4,lease_until=now()+interval '90 seconds',started_at=COALESCE(started_at,now()),finished_at=NULL WHERE id=$1", j.ID, j.Attempts, worker, j.Generation); e != nil {
		return nil, e
	}
	if _, e = tx.Exec(ctx, "UPDATE scans SET status='running' WHERE id=$1 AND status='queued'", j.ScanID); e != nil {
		return nil, e
	}
	return &j, tx.Commit(ctx)
}
func (s *Store) Heartbeat(ctx context.Context, j core.Job) (bool, error) {
	tag, e := s.DB.Exec(ctx, "UPDATE jobs SET lease_until=now()+interval '90 seconds' WHERE id=$1 AND generation=$2 AND status='running' AND lease_until>now()", j.ID, j.Generation)
	return tag.RowsAffected() == 1, e
}
func (s *Store) Finish(ctx context.Context, j core.Job, result core.Result, runErr error) error {
	tx, e := s.DB.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	var status string
	var generation int64
	var leaseValid bool
	if e = tx.QueryRow(ctx, "SELECT status,generation,COALESCE(lease_until>now(),false) FROM jobs WHERE id=$1 FOR UPDATE", j.ID).Scan(&status, &generation, &leaseValid); e != nil {
		return e
	}
	if status != "running" || generation != j.Generation || !leaseValid {
		return fmt.Errorf("job lease lost")
	}
	if e = ingest(ctx, tx, j, result); e != nil {
		return e
	}
	status = "succeeded"
	message := ""
	delay := 0
	if runErr != nil {
		status = "failed"
		message = runErr.Error()
		if j.Attempts <= j.Policy.Retries {
			status = "pending"
			delay = 10 * j.Attempts * j.Attempts
		}
	}
	if _, e = tx.Exec(ctx, `UPDATE jobs SET status=$2,error=$3,result=$4,lease_until=NULL,available_at=now()+($5*interval '1 second'),finished_at=CASE WHEN $2='pending' THEN NULL ELSE now() END WHERE id=$1`, j.ID, status, message, core.JSON(result.Meta), delay); e != nil {
		return e
	}
	if runErr == nil {
		if _, e = tx.Exec(ctx, "INSERT INTO baselines(root_id,stage,scan_id) VALUES($1,$2,$3) ON CONFLICT DO NOTHING", j.RootID, core.BaseStage(j.Stage), j.ScanID); e != nil {
			return e
		}
	}
	return tx.Commit(ctx)
}
func ingest(ctx context.Context, tx pgx.Tx, j core.Job, result core.Result) error {
	// Serialize asset diffs per project, even when different roots discover the same address.
	if _, e := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", j.ProjectID); e != nil {
		return e
	}
	var baseline bool
	if e := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM baselines WHERE root_id=$1 AND stage=$2 AND scan_id<>$3)", j.RootID, core.BaseStage(j.Stage), j.ScanID).Scan(&baseline); e != nil {
		return e
	}
	for _, r := range result.Records {
		if r.Key == "" || r.Kind == "" {
			continue
		}
		if r.Data == nil {
			r.Data = map[string]any{}
		}
		data := core.JSON(r.Data)
		fingerprint := core.Hash(data)
		var id int64
		var before []byte
		var old string
		var inactive bool
		e := tx.QueryRow(ctx, "SELECT id,data,fingerprint,inactive FROM assets WHERE project_id=$1 AND kind=$2 AND key=$3 FOR UPDATE", j.ProjectID, r.Kind, r.Key).Scan(&id, &before, &old, &inactive)
		category := ""
		if errors.Is(e, pgx.ErrNoRows) {
			e = tx.QueryRow(ctx, "INSERT INTO assets(project_id,kind,key,data,fingerprint) VALUES($1,$2,$3,$4,$5) RETURNING id", j.ProjectID, r.Kind, r.Key, data, fingerprint).Scan(&id)
			category = "initial"
			if baseline {
				category = "new"
			}
			if r.Kind == "certificate" && baseline {
				category = "changed"
			}
		} else if e == nil {
			// Domain observations have different providers; provenance belongs in observations, not a diff.
			if inactive {
				category = "reappeared"
			} else if old != fingerprint && r.Kind != "domain" && r.Kind != "ip" && r.Kind != "candidate" {
				category = "changed"
			}
			_, e = tx.Exec(ctx, "UPDATE assets SET data=$2,fingerprint=$3,last_seen=now(),inactive=false WHERE id=$1", id, data, fingerprint)
		}
		if e != nil {
			return e
		}
		if _, e = tx.Exec(ctx, "INSERT INTO observations(asset_id,job_id,root_id,source,data) VALUES($1,$2,$3,$4,$5) ON CONFLICT(asset_id,job_id,source) DO UPDATE SET data=EXCLUDED.data,observed_at=now()", id, j.ID, j.RootID, r.Source, data); e != nil {
			return e
		}
		if category != "" {
			if _, e = tx.Exec(ctx, "INSERT INTO events(project_id,asset_id,job_id,category,before_data,after_data,fingerprint) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING", j.ProjectID, id, j.ID, category, before, data, fingerprint); e != nil {
				return e
			}
		}
	}
	for _, edge := range result.Edges {
		// A new link to an already-known IP is a relationship change, not a new IP.
		if baseline && edge.Type == "resolves_to" {
			payload := core.JSON(map[string]any{"relationship": edge.Type, "from": edge.FromKey, "to": edge.ToKey})
			if _, e := tx.Exec(ctx, `INSERT INTO events(project_id,asset_id,job_id,category,after_data,fingerprint)
 SELECT $1,b.id,$2,'changed',$7,$8 FROM assets a,assets b
 WHERE a.project_id=$1 AND b.project_id=$1 AND a.kind=$3 AND a.key=$4 AND b.kind=$5 AND b.key=$6
 AND EXISTS(SELECT 1 FROM observations o JOIN jobs j ON j.id=o.job_id WHERE o.asset_id=b.id AND j.scan_id<>$9)
 AND NOT EXISTS(SELECT 1 FROM relations r WHERE r.project_id=$1 AND r.from_asset=a.id AND r.to_asset=b.id AND r.type='resolves_to')
 ON CONFLICT DO NOTHING`, j.ProjectID, j.ID, edge.FromKind, edge.FromKey, edge.ToKind, edge.ToKey, payload, core.Hash(payload), j.ScanID); e != nil {
				return e
			}
		}
		tag, e := tx.Exec(ctx, `INSERT INTO relations(project_id,root_id,from_asset,to_asset,type,job_id)
 SELECT $1,$2,a.id,b.id,$7,$8 FROM assets a,assets b WHERE a.project_id=$1 AND b.project_id=$1 AND a.kind=$3 AND a.key=$4 AND b.kind=$5 AND b.key=$6
 ON CONFLICT(root_id,from_asset,to_asset,type) DO UPDATE SET last_seen=now(),job_id=EXCLUDED.job_id`, j.ProjectID, j.RootID, edge.FromKind, edge.FromKey, edge.ToKind, edge.ToKey, edge.Type, j.ID)
		if e != nil {
			return e
		}
		_ = tag
	}
	return nil
}
func (s *Store) Reconcile(ctx context.Context) error {
	_, e := s.DB.Exec(ctx, `UPDATE scans s SET status=CASE WHEN EXISTS(SELECT 1 FROM jobs j WHERE j.scan_id=s.id AND status='failed') THEN 'partial' ELSE 'succeeded' END,finished_at=now() WHERE s.status IN ('queued','running') AND NOT EXISTS(SELECT 1 FROM jobs j WHERE j.scan_id=s.id AND j.status IN ('pending','running'))`)
	return e
}
func (s *Store) Cancel(ctx context.Context, id int64) error {
	tx, e := s.DB.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	if _, e = tx.Exec(ctx, "UPDATE jobs SET status='cancelled',lease_until=NULL,finished_at=now() WHERE scan_id=$1 AND status IN ('pending','running')", id); e != nil {
		return e
	}
	tag, e := tx.Exec(ctx, "UPDATE scans SET status='cancelled',finished_at=now() WHERE id=$1 AND status IN ('queued','running')", id)
	if e != nil {
		return e
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("scan is not active")
	}
	return tx.Commit(ctx)
}
func (s *Store) Retry(ctx context.Context, id int64) error {
	tx, e := s.DB.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	var pid int64
	var status string
	if e = tx.QueryRow(ctx, "SELECT project_id,status FROM scans WHERE id=$1 FOR UPDATE", id).Scan(&pid, &status); e != nil {
		return e
	}
	if status != "partial" && status != "cancelled" {
		return fmt.Errorf("only partial or cancelled scans can be retried")
	}
	// Reset affected downstream stages, retaining successful earlier stages and idempotent observations.
	if _, e = tx.Exec(ctx, `UPDATE jobs j SET status='pending',attempts=0,error='',result='{}',available_at=now(),lease_until=NULL,started_at=NULL,finished_at=NULL WHERE scan_id=$1 AND position >= (SELECT min(x.position) FROM jobs x WHERE x.scan_id=j.scan_id AND x.root_id=j.root_id AND x.status IN ('failed','cancelled'))`, id); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, "UPDATE scans SET status='queued',finished_at=NULL WHERE id=$1", id); e != nil {
		return e
	}
	return tx.Commit(ctx)
}
func (s *Store) Inputs(ctx context.Context, j core.Job, kind string) ([]core.Record, error) {
	rows, e := s.DB.Query(ctx, `SELECT DISTINCT ON(a.key) a.key,o.data,o.source FROM observations o JOIN assets a ON a.id=o.asset_id JOIN jobs x ON x.id=o.job_id WHERE x.scan_id=$1 AND o.root_id=$2 AND a.kind=$3 ORDER BY a.key,o.observed_at DESC`, j.ScanID, j.RootID, kind)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []core.Record{}
	for rows.Next() {
		r := core.Record{Kind: kind}
		var raw []byte
		if e = rows.Scan(&r.Key, &raw, &r.Source); e != nil {
			return nil, e
		}
		if e = json.Unmarshal(raw, &r.Data); e != nil {
			return nil, e
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
func IsConflict(e error) bool {
	return e != nil && (strings.Contains(e.Error(), "duplicate key") || strings.Contains(e.Error(), "active scan"))
}
