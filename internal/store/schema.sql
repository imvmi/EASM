CREATE TABLE IF NOT EXISTS schema_version(version integer PRIMARY KEY);
CREATE TABLE IF NOT EXISTS users (
 id bigserial PRIMARY KEY, username text UNIQUE NOT NULL, password_hash text NOT NULL,
 role text NOT NULL CHECK(role IN ('admin','member')), created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS sessions (
 token_hash text PRIMARY KEY, user_id bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 expires_at timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS dictionaries (
 id bigserial PRIMARY KEY, name text NOT NULL, sha256 text UNIQUE NOT NULL, content text NOT NULL,
 metadata jsonb NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS projects (
 id bigserial PRIMARY KEY, name text NOT NULL UNIQUE, policy jsonb NOT NULL,
 next_run timestamptz, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS roots (
 id bigserial PRIMARY KEY, project_id bigint NOT NULL REFERENCES projects(id), name text NOT NULL,
 enabled boolean NOT NULL DEFAULT true, created_at timestamptz NOT NULL DEFAULT now(), UNIQUE(project_id,name)
);
CREATE TABLE IF NOT EXISTS scans (
 id bigserial PRIMARY KEY, project_id bigint NOT NULL REFERENCES projects(id), policy jsonb NOT NULL,
 status text NOT NULL DEFAULT 'queued', trigger text NOT NULL, created_at timestamptz NOT NULL DEFAULT now(), finished_at timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS scans_active_project ON scans(project_id) WHERE status IN ('queued','running');
ALTER TABLE projects ADD COLUMN IF NOT EXISTS last_dispatched_at timestamptz;
ALTER TABLE roots ADD COLUMN IF NOT EXISTS last_dispatched_at timestamptz;
ALTER TABLE scans ADD COLUMN IF NOT EXISTS execution_version integer NOT NULL DEFAULT 1;
CREATE TABLE IF NOT EXISTS jobs (
 id bigserial PRIMARY KEY, scan_id bigint NOT NULL REFERENCES scans(id), root_id bigint NOT NULL REFERENCES roots(id),
 stage text NOT NULL, position integer NOT NULL, status text NOT NULL DEFAULT 'pending', attempts integer NOT NULL DEFAULT 0, generation bigint NOT NULL DEFAULT 0,
 available_at timestamptz NOT NULL DEFAULT now(), lease_until timestamptz, worker text,
 error text NOT NULL DEFAULT '', result jsonb NOT NULL DEFAULT '{}', started_at timestamptz, finished_at timestamptz,
 UNIQUE(scan_id,root_id,position)
);
CREATE INDEX IF NOT EXISTS jobs_queue ON jobs(status,available_at,lease_until);
ALTER TABLE jobs ADD COLUMN IF NOT EXISTS generation bigint NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS job_dependencies (
 job_id bigint NOT NULL REFERENCES jobs(id), depends_on bigint NOT NULL REFERENCES jobs(id),
 PRIMARY KEY(job_id,depends_on), CHECK(job_id<>depends_on)
);
CREATE INDEX IF NOT EXISTS job_dependencies_reverse ON job_dependencies(depends_on);
CREATE TABLE IF NOT EXISTS baselines (
 root_id bigint NOT NULL REFERENCES roots(id), stage text NOT NULL, scan_id bigint NOT NULL REFERENCES scans(id),
 completed_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(root_id,stage)
);
CREATE TABLE IF NOT EXISTS assets (
 id bigserial PRIMARY KEY, project_id bigint NOT NULL REFERENCES projects(id), kind text NOT NULL, key text NOT NULL,
 data jsonb NOT NULL, fingerprint text NOT NULL, first_seen timestamptz NOT NULL DEFAULT now(),
 last_seen timestamptz NOT NULL DEFAULT now(), inactive boolean NOT NULL DEFAULT false,
 UNIQUE(project_id,kind,key)
);
CREATE INDEX IF NOT EXISTS assets_project_kind ON assets(project_id,kind,last_seen DESC);
CREATE TABLE IF NOT EXISTS observations (
 id bigserial PRIMARY KEY, asset_id bigint NOT NULL REFERENCES assets(id), job_id bigint NOT NULL REFERENCES jobs(id),
 root_id bigint NOT NULL REFERENCES roots(id), source text NOT NULL, data jsonb NOT NULL,
 observed_at timestamptz NOT NULL DEFAULT now(), UNIQUE(asset_id,job_id,source)
);
CREATE TABLE IF NOT EXISTS relations (
 id bigserial PRIMARY KEY, project_id bigint NOT NULL REFERENCES projects(id), root_id bigint NOT NULL REFERENCES roots(id),
 from_asset bigint NOT NULL REFERENCES assets(id), to_asset bigint NOT NULL REFERENCES assets(id), type text NOT NULL,
 job_id bigint NOT NULL REFERENCES jobs(id), first_seen timestamptz NOT NULL DEFAULT now(), last_seen timestamptz NOT NULL DEFAULT now(),
 UNIQUE(root_id,from_asset,to_asset,type)
);
CREATE TABLE IF NOT EXISTS events (
 id bigserial PRIMARY KEY, project_id bigint NOT NULL REFERENCES projects(id), asset_id bigint NOT NULL REFERENCES assets(id),
 job_id bigint NOT NULL REFERENCES jobs(id), category text NOT NULL, before_data jsonb, after_data jsonb NOT NULL,
 fingerprint text NOT NULL, created_at timestamptz NOT NULL DEFAULT now(), UNIQUE(asset_id,job_id,category,fingerprint)
);
CREATE INDEX IF NOT EXISTS observations_root_asset ON observations(root_id,asset_id);
CREATE INDEX IF NOT EXISTS relations_from_root ON relations(from_asset,root_id);
CREATE INDEX IF NOT EXISTS relations_to_root ON relations(to_asset,root_id);
CREATE INDEX IF NOT EXISTS observations_root_asset_latest ON observations(root_id,asset_id,observed_at DESC,id DESC);
CREATE TABLE IF NOT EXISTS asset_reviews (
 asset_id bigint PRIMARY KEY REFERENCES assets(id),
 status text NOT NULL CHECK(status IN ('unreviewed','confirmed','dependency','excluded')),
 note text NOT NULL DEFAULT '', updated_by bigint NOT NULL REFERENCES users(id),
 updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS asset_review_history (
 id bigserial PRIMARY KEY, asset_id bigint NOT NULL REFERENCES assets(id),
 before_status text NOT NULL, before_note text NOT NULL,
 status text NOT NULL, note text NOT NULL, updated_by bigint NOT NULL REFERENCES users(id),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS asset_review_history_asset ON asset_review_history(asset_id,id DESC);
CREATE OR REPLACE FUNCTION record_asset_review() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 INSERT INTO asset_review_history(asset_id,before_status,before_note,status,note,updated_by,updated_at)
 VALUES(NEW.asset_id,COALESCE(OLD.status,'unreviewed'),COALESCE(OLD.note,''),NEW.status,NEW.note,NEW.updated_by,NEW.updated_at);
 RETURN NEW;
END $$;
CREATE OR REPLACE TRIGGER asset_review_audit AFTER INSERT OR UPDATE ON asset_reviews
 FOR EACH ROW EXECUTE FUNCTION record_asset_review();
CREATE INDEX IF NOT EXISTS events_project_time ON events(project_id,created_at DESC);
CREATE TABLE IF NOT EXISTS system_events (
 id bigserial PRIMARY KEY, project_id bigint REFERENCES projects(id), message text NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO schema_version VALUES(1) ON CONFLICT DO NOTHING;
ALTER TABLE observations ADD COLUMN IF NOT EXISTS generation bigint NOT NULL DEFAULT 0;
UPDATE observations o SET generation=j.generation FROM jobs j WHERE o.job_id=j.id AND o.generation=0 AND j.generation>0 AND NOT EXISTS(SELECT 1 FROM schema_version WHERE version=2);
CREATE TABLE IF NOT EXISTS probe_completions (
 job_id bigint NOT NULL REFERENCES jobs(id), generation bigint NOT NULL, kind text NOT NULL, key text NOT NULL,
 PRIMARY KEY(job_id,generation,kind,key)
);
CREATE TABLE IF NOT EXISTS pending_relations (
 project_id bigint NOT NULL REFERENCES projects(id), root_id bigint NOT NULL REFERENCES roots(id),
 job_id bigint NOT NULL REFERENCES jobs(id), generation bigint NOT NULL,
 from_kind text NOT NULL, from_key text NOT NULL, to_kind text NOT NULL, to_key text NOT NULL, type text NOT NULL,
 observed_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(job_id,from_kind,from_key,to_kind,to_key,type)
);
CREATE INDEX IF NOT EXISTS pending_relations_project ON pending_relations(project_id);
INSERT INTO schema_version VALUES(2) ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS settings(key text PRIMARY KEY, value jsonb NOT NULL);
CREATE TABLE IF NOT EXISTS probe_tasks (
 id bigserial PRIMARY KEY, scan_id bigint NOT NULL REFERENCES scans(id), scope_root bigint NOT NULL,
 kind text NOT NULL, task_key text NOT NULL, status text NOT NULL DEFAULT 'pending',
 owner_job bigint REFERENCES jobs(id), owner_generation bigint, token bigint NOT NULL DEFAULT 0,
 attempts integer NOT NULL DEFAULT 0, result jsonb NOT NULL DEFAULT '{}', error text NOT NULL DEFAULT '',
 created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
 UNIQUE(scan_id,scope_root,kind,task_key)
);
CREATE TABLE IF NOT EXISTS probe_task_consumers (
 task_id bigint NOT NULL REFERENCES probe_tasks(id), job_id bigint NOT NULL REFERENCES jobs(id),
 PRIMARY KEY(task_id,job_id)
);
CREATE TABLE IF NOT EXISTS probe_task_attempts (
 task_id bigint NOT NULL REFERENCES probe_tasks(id), token bigint NOT NULL,
 job_id bigint NOT NULL REFERENCES jobs(id), generation bigint NOT NULL,
 status text NOT NULL, result jsonb NOT NULL, error text NOT NULL,
 finished_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(task_id,token)
);
INSERT INTO schema_version VALUES(3) ON CONFLICT DO NOTHING;
