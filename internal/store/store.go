package store

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"easm/internal/core"
	"easm/internal/storage/sqlite"
	bundled "easm/resources"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed schema.sql
var schema string

//go:embed network.sql
var networkSchema string

//go:embed known_domains.sql
var knownDomainsSchema string

type Store struct {
	DB    *pgxpool.Pool
	Local *sqlite.DB
}

func OpenLocal(ctx context.Context, directory string) (*Store, error) {
	db, err := sqlite.Open(ctx, directory)
	if err != nil {
		return nil, err
	}
	if err = db.RecoverInterrupted(ctx); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{Local: db}, nil
}

func (s *Store) Close() error {
	if s.Local != nil {
		return s.Local.Close()
	}
	s.DB.Close()
	return nil
}

func (s *Store) Ping(ctx context.Context) error {
	if s.Local != nil {
		return s.Local.Reader.PingContext(ctx)
	}
	return s.DB.Ping(ctx)
}

func Open(ctx context.Context, url string) (*Store, error) {
	cfg, e := pgxpool.ParseConfig(url)
	if e != nil {
		return nil, e
	}
	// Inventory CTEs have inflated cost estimates; JIT compilation took several
	// times longer than executing the page queries. An explicit URL setting wins.
	if _, ok := cfg.ConnConfig.RuntimeParams["jit"]; !ok {
		cfg.ConnConfig.RuntimeParams["jit"] = "off"
	}
	p, e := pgxpool.NewWithConfig(ctx, cfg)
	if e != nil {
		return nil, e
	}
	if e = p.Ping(ctx); e != nil {
		p.Close()
		return nil, e
	}
	return &Store{DB: p}, nil
}
func (s *Store) Migrate(ctx context.Context) error {
	if s.Local != nil {
		return nil
	}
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
	if _, e = tx.Exec(ctx, networkSchema); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, knownDomainsSchema); e != nil {
		return e
	}
	return tx.Commit(ctx)
}
func (s *Store) Bootstrap(ctx context.Context, user, password, resources string) error {
	if password != "" {
		required, err := s.SetupRequired(ctx)
		if err != nil {
			return err
		}
		if required {
			if err := s.InitializeAdmin(ctx, user, password); err != nil && !errors.Is(err, ErrAlreadyInitialized) {
				return err
			}
		}
	}
	raw, e := bundled.Read(resources, "subdomains-10000.txt")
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
	if s.Local != nil {
		return s.localAddDictionary(ctx, name, raw, source)
	}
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
	if s.Local != nil {
		var content, hash string
		err := s.Local.Reader.QueryRowContext(ctx, "SELECT content,sha256 FROM dictionaries WHERE id=?", id).Scan(&content, &hash)
		return content, hash, err
	}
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
	if s.Local != nil {
		return s.Local.Query(ctx, sql, args...)
	}
	return Rows(ctx, s.DB, sql, args...)
}
func (s *Store) StartScan(ctx context.Context, project int64, trigger string) (int64, error) {
	if s.Local != nil {
		return s.Local.StartScan(ctx, project, trigger, nil)
	}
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
	return startScanWithSeeds(ctx, tx, project, trigger, nil)
}

func startScanWithSeeds(ctx context.Context, tx pgx.Tx, project int64, trigger string, seedIDs []int64) (int64, error) {
	var raw []byte
	if e := tx.QueryRow(ctx, "SELECT policy FROM projects WHERE id=$1 FOR UPDATE", project).Scan(&raw); e != nil {
		return 0, e
	}
	var policy core.Policy
	if e := json.Unmarshal(raw, &policy); e != nil {
		return 0, e
	}
	var sources core.SourceConfig
	if len(policy.Resolvers) == 0 {
		var setting []byte
		e := tx.QueryRow(ctx, "SELECT value FROM settings WHERE key='sources'").Scan(&setting)
		if e != nil && !errors.Is(e, pgx.ErrNoRows) {
			return 0, e
		}
		if e == nil {
			if e = json.Unmarshal(setting, &sources); e != nil {
				return 0, e
			}
		}
	}
	if e := policy.FreezeResolvers(sources); e != nil {
		return 0, e
	}
	raw = core.JSON(policy)
	var active bool
	if e := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM scans WHERE project_id=$1 AND status IN ('queued','running'))", project).Scan(&active); e != nil {
		return 0, e
	}
	if active {
		return 0, fmt.Errorf("project already has an active scan")
	}
	roots, e := Rows(ctx, tx, "SELECT id FROM roots WHERE project_id=$1 AND enabled ORDER BY id FOR SHARE", project)
	if e != nil {
		return 0, e
	}
	if len(roots) == 0 {
		return 0, fmt.Errorf("project has no enabled root domains")
	}
	targeted := seedIDs != nil
	if targeted {
		var count int
		if e = tx.QueryRow(ctx, `SELECT count(*) FROM known_domains k JOIN roots r ON r.id=k.root_id AND r.project_id=k.project_id WHERE k.project_id=$1 AND k.id=ANY($2) AND k.enabled AND r.enabled`, project, seedIDs).Scan(&count); e != nil {
			return 0, e
		}
		if count == 0 || count != len(seedIDs) {
			return 0, fmt.Errorf("请选择本项目已启用且所属根域名已启用的已知域名")
		}
		roots, e = Rows(ctx, tx, `SELECT DISTINCT root_id id FROM known_domains WHERE project_id=$1 AND id=ANY($2) ORDER BY root_id`, project, seedIDs)
		if e != nil {
			return 0, e
		}
	}
	var id int64
	cdn, e := readCDNConfig(ctx, tx)
	if e != nil {
		return 0, e
	}
	if e = tx.QueryRow(ctx, "INSERT INTO scans(project_id,policy,trigger,cdn_config,targeted) VALUES($1,$2,$3,$4,$5) RETURNING id", project, raw, trigger, core.JSON(cdn), targeted).Scan(&id); e != nil {
		return 0, e
	}
	if seedIDs == nil {
		seedIDs = []int64{}
	}
	if _, e = tx.Exec(ctx, `INSERT INTO scan_known_domains(scan_id,seed_id,root_id,name,note,created_by)
 SELECT $1,k.id,k.root_id,k.name,k.note,k.created_by FROM known_domains k JOIN roots r ON r.id=k.root_id AND r.project_id=k.project_id
 WHERE k.project_id=$2 AND k.enabled AND r.enabled AND (NOT $3 OR k.id=ANY($4))`, id, project, targeted, seedIDs); e != nil {
		return 0, e
	}
	for _, r := range roots {
		ids := map[string]int64{}
		for i, stage := range core.Stages {
			var jobID int64
			if e = tx.QueryRow(ctx, "INSERT INTO jobs(scan_id,root_id,stage,position) VALUES($1,$2,$3,$4) RETURNING id", id, r["id"], stage, i).Scan(&jobID); e != nil {
				return 0, e
			}
			ids[stage] = jobID
		}
		for _, stage := range core.Stages {
			for _, dependency := range core.Dependencies[stage] {
				if _, e = tx.Exec(ctx, "INSERT INTO job_dependencies(job_id,depends_on) VALUES($1,$2)", ids[stage], ids[dependency]); e != nil {
					return 0, e
				}
			}
		}
	}
	return id, nil
}
func (s *Store) Schedule(ctx context.Context) error {
	if s.Local != nil {
		return s.Local.Schedule(ctx)
	}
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
	return s.ClaimAvailable(ctx, worker, nil)
}

// ClaimAvailable leaves capacity-blocked stages pending without consuming an
// attempt. blocked contains base stage names and applies to feedback as well.
func (s *Store) ClaimAvailable(ctx context.Context, worker string, blocked []string) (*core.Job, error) {
	if s.Local != nil {
		return s.Local.ClaimAvailable(ctx, worker, blocked)
	}
	if blocked == nil {
		blocked = []string{}
	}
	tx, e := s.DB.Begin(ctx)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback(ctx)
	// Serialize only dispatch transactions so concurrent Workers observe the
	// previous dispatch cursor. Execution and ingestion do not take this lock.
	if _, e = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended(current_schema(),82736002))"); e != nil {
		return nil, e
	}
	// A stale lease consumes an attempt. Exhausted jobs become terminal, permitting downstream enrichment.
	if _, e = tx.Exec(ctx, `UPDATE jobs j SET status='failed',error='worker lease expired; retry budget exhausted',finished_at=now() FROM scans s WHERE j.scan_id=s.id AND j.status='running' AND j.lease_until<now() AND j.attempts>(s.policy->>'retries')::int`); e != nil {
		return nil, e
	}
	var j core.Job
	var raw, cdnRaw []byte
	// Projects retain fair rotation. Within a project, finish the earliest
	// started root pipeline first; only ready/capacity-admissible jobs compete.
	// A root blocked on dependencies, backoff or stage caps cannot idle a lane.
	e = tx.QueryRow(ctx, `SELECT j.id,j.scan_id,j.root_id,r.project_id,r.name,j.stage,j.position,j.attempts,j.generation,s.policy,s.cdn_config,s.targeted
 FROM jobs j JOIN scans s ON s.id=j.scan_id JOIN roots r ON r.id=j.root_id JOIN projects p ON p.id=r.project_id
 WHERE s.status IN ('queued','running') AND ((j.status='pending' AND j.available_at<=now()) OR (j.status='running' AND j.lease_until<now()))
 AND NOT (replace(j.stage,'-feedback','')=ANY($1::text[]))
 AND NOT EXISTS(SELECT 1 FROM job_dependencies d JOIN jobs prev ON prev.id=d.depends_on WHERE d.job_id=j.id AND prev.status IN ('pending','running','cancelled'))
	 ORDER BY p.last_dispatched_at NULLS FIRST,j.scan_id,
 (SELECT min(progress.started_at) FROM jobs progress WHERE progress.scan_id=j.scan_id AND progress.root_id=j.root_id) NULLS LAST,
 j.root_id,CASE WHEN j.stage='risk' THEN 3 WHEN j.stage='risk-feedback' THEN 8 ELSE j.position END,j.id
  FOR UPDATE OF j SKIP LOCKED LIMIT 1`, blocked).Scan(&j.ID, &j.ScanID, &j.RootID, &j.ProjectID, &j.Root, &j.Stage, &j.Position, &j.Attempts, &j.Generation, &raw, &cdnRaw, &j.Targeted)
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
	seedRows, e := tx.Query(ctx, `SELECT seed_id,name,note,created_by FROM scan_known_domains WHERE scan_id=$1 AND root_id=$2 ORDER BY name`, j.ScanID, j.RootID)
	if e != nil {
		return nil, e
	}
	for seedRows.Next() {
		var seed core.KnownDomain
		if e = seedRows.Scan(&seed.ID, &seed.Name, &seed.Note, &seed.CreatedBy); e != nil {
			seedRows.Close()
			return nil, e
		}
		j.KnownDomains = append(j.KnownDomains, seed)
	}
	seedRows.Close()
	if e = seedRows.Err(); e != nil {
		return nil, e
	}
	if e = json.Unmarshal(cdnRaw, &j.CDNConfig); e != nil {
		return nil, e
	}
	if e = j.CDNConfig.Normalize(); e != nil {
		return nil, e
	}
	if e = claimTimings(ctx, tx, &j); e != nil {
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
	if _, e = tx.Exec(ctx, "UPDATE projects SET last_dispatched_at=clock_timestamp() WHERE id=$1", j.ProjectID); e != nil {
		return nil, e
	}
	if _, e = tx.Exec(ctx, "UPDATE roots SET last_dispatched_at=clock_timestamp() WHERE id=$1", j.RootID); e != nil {
		return nil, e
	}
	return &j, tx.Commit(ctx)
}
func (s *Store) Heartbeat(ctx context.Context, j core.Job) (bool, error) {
	if s.Local != nil {
		return s.Local.Heartbeat(ctx, j)
	}
	tag, e := s.DB.Exec(ctx, "UPDATE jobs SET lease_until=now()+interval '90 seconds' WHERE id=$1 AND generation=$2 AND status='running' AND lease_until>now()", j.ID, j.Generation)
	return tag.RowsAffected() == 1, e
}
func (s *Store) Finish(ctx context.Context, j core.Job, result core.Result, runErr error) error {
	if s.Local != nil {
		return s.localFinish(ctx, j, result, runErr)
	}
	prepareStart := time.Now()
	result = core.FilterWebProtocolMismatches(result)
	records, e := prepareRecords(ctx, result.Records)
	if e != nil {
		return e
	}
	result.Timings.IngestPrepareSeconds = time.Since(prepareStart).Seconds()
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
	// Serialize diffs per project, while exposing lock wait separately from writes.
	lockStart := time.Now()
	if _, e = tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", j.ProjectID); e != nil {
		return e
	}
	result.Timings.IngestLockWaitSeconds = time.Since(lockStart).Seconds()
	ingestStart := time.Now()
	if e = ingest(ctx, tx, j, records, result.Edges); e != nil {
		return e
	}
	if len(result.Completed) > 0 {
		kinds, keys := make([]string, len(result.Completed)), make([]string, len(result.Completed))
		for i, p := range result.Completed {
			kinds[i], keys[i] = p.Kind, p.Key
		}
		if _, e = tx.Exec(ctx, `INSERT INTO probe_completions(job_id,generation,kind,key)
 SELECT $1,$2,p.kind,p.key FROM unnest($3::text[],$4::text[]) AS p(kind,key) ON CONFLICT DO NOTHING`, j.ID, j.Generation, kinds, keys); e != nil {
			return e
		}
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
	if runErr == nil && !j.Targeted {
		if _, e = tx.Exec(ctx, "INSERT INTO baselines(root_id,stage,scan_id) VALUES($1,$2,$3) ON CONFLICT DO NOTHING", j.RootID, core.BaseStage(j.Stage), j.ScanID); e != nil {
			return e
		}
	}
	result.Timings.IngestSeconds = time.Since(ingestStart).Seconds()
	result.Timings.QueueWaitSeconds = j.Timings.QueueWaitSeconds
	result.Timings.DependencyWaitSeconds = j.Timings.DependencyWaitSeconds
	if result.Meta == nil {
		result.Meta = map[string]any{}
	}
	result.Meta["timings"] = result.Timings
	result.Meta["attempt"] = j.Attempts
	result.Meta["generation"] = j.Generation
	if _, e = tx.Exec(ctx, `UPDATE jobs SET status=$2,error=$3,result=$4,lease_until=NULL,available_at=clock_timestamp()+($5*interval '1 second'),finished_at=CASE WHEN $2='pending' THEN NULL ELSE clock_timestamp() END WHERE id=$1`, j.ID, status, message, core.JSON(result.Meta), delay); e != nil {
		return e
	}
	return tx.Commit(ctx)
}
func (s *Store) Reconcile(ctx context.Context) error {
	if s.Local != nil {
		return s.Local.Reconcile(ctx)
	}
	_, e := s.DB.Exec(ctx, `UPDATE scans s SET status=CASE WHEN EXISTS(SELECT 1 FROM jobs j WHERE j.scan_id=s.id AND status='failed') THEN 'partial' ELSE 'succeeded' END,finished_at=now() WHERE s.status IN ('queued','running') AND NOT EXISTS(SELECT 1 FROM jobs j WHERE j.scan_id=s.id AND j.status IN ('pending','running'))`)
	return e
}
func (s *Store) Cancel(ctx context.Context, id int64) error {
	if s.Local != nil {
		return s.Local.Cancel(ctx, id)
	}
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
	if s.Local != nil {
		return s.Local.Retry(ctx, id)
	}
	tx, e := s.DB.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	var status string
	if e = tx.QueryRow(ctx, "SELECT status FROM scans WHERE id=$1 FOR UPDATE", id).Scan(&status); e != nil {
		return e
	}
	if status != "partial" && status != "cancelled" {
		return fmt.Errorf("only partial or cancelled scans can be retried")
	}
	// Reset only failed/cancelled nodes and their descendants in the persisted graph.
	query := `WITH RECURSIVE affected(id) AS (
 SELECT id FROM jobs WHERE scan_id=$1 AND status IN ('failed','cancelled')
 UNION SELECT d.job_id FROM job_dependencies d JOIN affected a ON a.id=d.depends_on
 ) UPDATE jobs SET status='pending',attempts=0,error='',result='{}',available_at=now(),lease_until=NULL,started_at=NULL,finished_at=NULL WHERE id IN (SELECT id FROM affected)`
	if _, e = tx.Exec(ctx, query, id); e != nil {
		return e
	}
	// Successful immutable checkpoints survive manual retry. Failed or abandoned
	// tasks get a fresh budget; tokens continue increasing to fence old writers.
	if _, e = tx.Exec(ctx, `UPDATE probe_tasks SET status='pending',attempts=0,token=token+1,error='',updated_at=clock_timestamp()
 WHERE scan_id=$1 AND status<>'succeeded'`, id); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, "UPDATE scans SET status='queued',finished_at=NULL WHERE id=$1", id); e != nil {
		return e
	}
	return tx.Commit(ctx)
}
func (s *Store) Inputs(ctx context.Context, j core.Job, kind string) ([]core.Record, error) {
	if s.Local != nil {
		return s.localInputs(ctx, j, kind)
	}
	rows, e := s.DB.Query(ctx, `SELECT DISTINCT ON(a.key) a.key,o.data,o.source FROM observations o JOIN assets a ON a.id=o.asset_id JOIN jobs x ON x.id=o.job_id WHERE x.scan_id=$1 AND o.root_id=$2 AND a.kind=$3 AND x.stage=ANY($4) AND x.id<>$5 AND x.status IN ('succeeded','failed') AND o.generation=x.generation ORDER BY a.key,o.observed_at DESC`, j.ScanID, j.RootID, kind, core.InputStages(j.Stage, kind), j.ID)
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
	return e != nil && (strings.Contains(e.Error(), "duplicate key") || strings.Contains(e.Error(), "UNIQUE constraint failed") || strings.Contains(e.Error(), "active scan"))
}
