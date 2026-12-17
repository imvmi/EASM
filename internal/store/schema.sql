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
 next_run timestamptz, created_at timestamptz NOT NULL DEFAULT now(), last_dispatched_at timestamptz
);
CREATE TABLE IF NOT EXISTS roots (
 id bigserial PRIMARY KEY, project_id bigint NOT NULL REFERENCES projects(id), name text NOT NULL,
 enabled boolean NOT NULL DEFAULT true, created_at timestamptz NOT NULL DEFAULT now(), last_dispatched_at timestamptz, UNIQUE(project_id,name)
);
CREATE TABLE IF NOT EXISTS scans (
 id bigserial PRIMARY KEY, project_id bigint NOT NULL REFERENCES projects(id), policy jsonb NOT NULL,
 status text NOT NULL DEFAULT 'queued', trigger text NOT NULL, created_at timestamptz NOT NULL DEFAULT now(), finished_at timestamptz,
 cdn_config jsonb NOT NULL, targeted boolean NOT NULL DEFAULT false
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
 root_id bigint NOT NULL REFERENCES roots(id), source text NOT NULL, data jsonb NOT NULL, generation bigint NOT NULL DEFAULT 0,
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
CREATE INDEX IF NOT EXISTS observations_job ON observations(job_id,id);
CREATE INDEX IF NOT EXISTS relations_from_root ON relations(from_asset,root_id);
CREATE INDEX IF NOT EXISTS relations_to_root ON relations(to_asset,root_id);
CREATE INDEX IF NOT EXISTS observations_root_asset_latest ON observations(root_id,asset_id,observed_at DESC,id DESC);
-- Inventory requests fetch the latest observation by asset and root. The
-- root-first index above is useful for root scans; this order is needed for
-- the all-root inventory view and per-asset lateral lookups.
CREATE INDEX IF NOT EXISTS observations_asset_root_latest ON observations(asset_id,root_id,observed_at DESC,id DESC);
CREATE INDEX IF NOT EXISTS relations_project_root_from ON relations(project_id,root_id,from_asset);
CREATE INDEX IF NOT EXISTS relations_project_root_to ON relations(project_id,root_id,to_asset);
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
CREATE TABLE IF NOT EXISTS settings(key text PRIMARY KEY, value jsonb NOT NULL);
CREATE TABLE IF NOT EXISTS worker_resources (
 worker_id text PRIMARY KEY, resources jsonb NOT NULL,
 state text NOT NULL CHECK(state IN ('running','draining','stopped')),
 last_seen timestamptz NOT NULL DEFAULT now()
);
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
CREATE INDEX IF NOT EXISTS probe_task_consumers_job ON probe_task_consumers(job_id,task_id);
CREATE TABLE IF NOT EXISTS risk_reviews (
 asset_id bigint PRIMARY KEY REFERENCES assets(id),
 status text NOT NULL CHECK(status IN ('pending','confirmed','false_positive','fixed')),
 note text NOT NULL DEFAULT '', updated_by bigint NOT NULL REFERENCES users(id),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE IF NOT EXISTS risk_review_history (
 id bigserial PRIMARY KEY, asset_id bigint NOT NULL REFERENCES assets(id),
 status text NOT NULL, note text NOT NULL, updated_by bigint NOT NULL REFERENCES users(id),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX IF NOT EXISTS risk_review_history_asset ON risk_review_history(asset_id,id DESC);

-- Conservative URL identity for grouping observed HTTP -> HTTPS upgrades.
-- Paths and queries are case-sensitive; credentials/fragments and malformed
-- URLs are deliberately left ungrouped. No network access or inferred asset.
CREATE OR REPLACE FUNCTION web_url_identity(value text) RETURNS text
LANGUAGE plpgsql IMMUTABLE PARALLEL SAFE AS $$
DECLARE parts text[]; scheme text; authority text; port text; path text;
BEGIN
 parts := regexp_match(value, '^(https?)://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(:[0-9]{1,5})?(/[^?#[:space:]]*)?(\?[^#[:space:]]*)?$', 'i');
 IF parts IS NULL THEN RETURN NULL; END IF;
 scheme := lower(parts[1]); authority := lower(parts[2]); port := COALESCE(parts[3],'');
 IF port<>'' AND substring(port from 2)::integer NOT BETWEEN 1 AND 65535 THEN RETURN NULL; END IF;
 IF (scheme='http' AND port=':80') OR (scheme='https' AND port=':443') THEN port := ''; END IF;
 path := COALESCE(parts[4],''); IF path='/' THEN path := ''; END IF;
 RETURN scheme||'://'||authority||port||path||COALESCE(parts[5],'');
END $$;

CREATE OR REPLACE FUNCTION web_https_upgrade_target(value text, data jsonb) RETURNS text
LANGUAGE plpgsql IMMUTABLE PARALLEL SAFE AS $$
DECLARE source text; target text; backend jsonb;
BEGIN
 source := web_url_identity(value);
 IF source IS NULL OR source NOT LIKE 'http://%' OR jsonb_typeof(data->'backends') IS DISTINCT FROM 'array' THEN RETURN NULL; END IF;
 IF jsonb_array_length(data->'backends')=0 THEN RETURN NULL; END IF;
 target := web_url_identity('https://'||substring(source from 8));
 FOR backend IN SELECT * FROM jsonb_array_elements(data->'backends') LOOP
  IF backend->>'status_code' IS DISTINCT FROM '301' OR web_url_identity(backend->>'location') IS DISTINCT FROM target THEN RETURN NULL; END IF;
 END LOOP;
 RETURN target;
END $$;

-- Additional canonical-host candidate. The inventory query separately requires
-- the source hostname to equal its evidence root (never arbitrary subdomains).
CREATE OR REPLACE FUNCTION web_primary_redirect_target(value text, data jsonb) RETURNS text
LANGUAGE plpgsql IMMUTABLE PARALLEL SAFE AS $$
DECLARE source text; target text; upgraded text; same_scheme text; backend jsonb;
BEGIN
 target := web_https_upgrade_target(value,data);
 IF target IS NOT NULL THEN RETURN target; END IF;
 source := web_url_identity(value);
 IF source IS NULL OR jsonb_typeof(data->'backends') IS DISTINCT FROM 'array' THEN RETURN NULL; END IF;
 IF jsonb_array_length(data->'backends')=0 OR substring(source from '^https?://([^/:?]+)') LIKE 'www.%' THEN RETURN NULL; END IF;
 same_scheme := web_url_identity(regexp_replace(source,'^(https?://)','\1www.'));
 upgraded := CASE WHEN source LIKE 'http://%' THEN web_url_identity(regexp_replace(source,'^http://','https://www.')) END;
 target := web_url_identity(data->'backends'->0->>'location');
 IF target IS NULL OR (target IS DISTINCT FROM same_scheme AND target IS DISTINCT FROM upgraded) THEN RETURN NULL; END IF;
 FOR backend IN SELECT * FROM jsonb_array_elements(data->'backends') LOOP
  IF backend->>'status_code' IS DISTINCT FROM '301' OR web_url_identity(backend->>'location') IS DISTINCT FROM target THEN RETURN NULL; END IF;
 END LOOP;
 RETURN target;
END $$;

CREATE OR REPLACE FUNCTION web_observed_terminal(data jsonb) RETURNS boolean
LANGUAGE plpgsql IMMUTABLE PARALLEL SAFE AS $$
DECLARE backend jsonb;
BEGIN
 IF jsonb_typeof(data->'backends') IS DISTINCT FROM 'array' THEN RETURN false; END IF;
 IF jsonb_array_length(data->'backends')=0 THEN RETURN false; END IF;
 FOR backend IN SELECT * FROM jsonb_array_elements(data->'backends') LOOP
  IF NOT COALESCE(backend->>'status_code' ~ '^[245][0-9]{2}$',false) THEN RETURN false; END IF;
 END LOOP;
 RETURN true;
END $$;

CREATE OR REPLACE FUNCTION web_upgrade_backends_observed(source jsonb, target jsonb) RETURNS boolean
LANGUAGE plpgsql IMMUTABLE PARALLEL SAFE AS $$
DECLARE backend jsonb;
BEGIN
 IF NOT web_observed_terminal(target) OR jsonb_typeof(source->'backends') IS DISTINCT FROM 'array' THEN RETURN false; END IF;
 IF jsonb_array_length(source->'backends')=0 THEN RETURN false; END IF;
 FOR backend IN SELECT * FROM jsonb_array_elements(source->'backends') LOOP
  IF COALESCE(backend->>'ip','')='' OR NOT EXISTS(
   SELECT 1 FROM jsonb_array_elements(target->'backends') b WHERE b->>'ip'=backend->>'ip'
  ) THEN RETURN false; END IF;
 END LOOP;
 RETURN true;
END $$;
