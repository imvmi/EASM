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
CREATE TABLE IF NOT EXISTS jobs (
 id bigserial PRIMARY KEY, scan_id bigint NOT NULL REFERENCES scans(id), root_id bigint NOT NULL REFERENCES roots(id),
 stage text NOT NULL, position integer NOT NULL, status text NOT NULL DEFAULT 'pending', attempts integer NOT NULL DEFAULT 0, generation bigint NOT NULL DEFAULT 0,
 available_at timestamptz NOT NULL DEFAULT now(), lease_until timestamptz, worker text,
 error text NOT NULL DEFAULT '', result jsonb NOT NULL DEFAULT '{}', started_at timestamptz, finished_at timestamptz,
 UNIQUE(scan_id,root_id,position)
);
CREATE INDEX IF NOT EXISTS jobs_queue ON jobs(status,available_at,lease_until);
ALTER TABLE jobs ADD COLUMN IF NOT EXISTS generation bigint NOT NULL DEFAULT 0;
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
CREATE INDEX IF NOT EXISTS events_project_time ON events(project_id,created_at DESC);
CREATE TABLE IF NOT EXISTS system_events (
 id bigserial PRIMARY KEY, project_id bigint REFERENCES projects(id), message text NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO schema_version VALUES(1) ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS settings(key text PRIMARY KEY, value jsonb NOT NULL);
