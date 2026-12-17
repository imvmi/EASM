-- Timestamps are UTC Unix microseconds; JSON is text guarded by json_valid.
CREATE TABLE users (
 id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL,
 role TEXT NOT NULL CHECK(role IN ('admin','member')), created_at INTEGER NOT NULL
);
CREATE TABLE sessions (
 token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 expires_at INTEGER NOT NULL
);
CREATE INDEX sessions_expiry ON sessions(expires_at);
CREATE TABLE dictionaries (
 id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, sha256 TEXT NOT NULL UNIQUE,
 content TEXT NOT NULL, metadata TEXT NOT NULL CHECK(json_valid(metadata)), created_at INTEGER NOT NULL
);
CREATE TABLE projects (
 id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE,
 policy TEXT NOT NULL CHECK(json_valid(policy)), next_run INTEGER, created_at INTEGER NOT NULL, last_dispatched_at INTEGER
);
CREATE TABLE roots (
 id INTEGER PRIMARY KEY AUTOINCREMENT, project_id INTEGER NOT NULL REFERENCES projects(id), name TEXT NOT NULL,
 enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)), created_at INTEGER NOT NULL, last_dispatched_at INTEGER,
 UNIQUE(project_id,name)
);
CREATE TABLE scans (
 id INTEGER PRIMARY KEY AUTOINCREMENT, project_id INTEGER NOT NULL REFERENCES projects(id),
 policy TEXT NOT NULL CHECK(json_valid(policy)), status TEXT NOT NULL DEFAULT 'queued', trigger TEXT NOT NULL,
 created_at INTEGER NOT NULL, finished_at INTEGER, cdn_config TEXT NOT NULL CHECK(json_valid(cdn_config)),
 targeted INTEGER NOT NULL DEFAULT 0 CHECK(targeted IN (0,1))
);
CREATE UNIQUE INDEX scans_active_project ON scans(project_id) WHERE status IN ('queued','running');
CREATE TABLE jobs (
 id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER NOT NULL REFERENCES scans(id), root_id INTEGER NOT NULL REFERENCES roots(id),
 stage TEXT NOT NULL, position INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'pending', attempts INTEGER NOT NULL DEFAULT 0,
 generation INTEGER NOT NULL DEFAULT 0, available_at INTEGER NOT NULL, lease_until INTEGER, worker TEXT,
 error TEXT NOT NULL DEFAULT '', result TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(result)), started_at INTEGER, finished_at INTEGER,
 UNIQUE(scan_id,root_id,position)
);
CREATE INDEX jobs_queue ON jobs(status,available_at,lease_until);
CREATE TABLE job_dependencies (
 job_id INTEGER NOT NULL REFERENCES jobs(id), depends_on INTEGER NOT NULL REFERENCES jobs(id),
 PRIMARY KEY(job_id,depends_on), CHECK(job_id<>depends_on)
);
CREATE INDEX job_dependencies_reverse ON job_dependencies(depends_on);
CREATE TABLE baselines (
 root_id INTEGER NOT NULL REFERENCES roots(id), stage TEXT NOT NULL, scan_id INTEGER NOT NULL REFERENCES scans(id),
 completed_at INTEGER NOT NULL, PRIMARY KEY(root_id,stage)
);
CREATE TABLE assets (
 id INTEGER PRIMARY KEY AUTOINCREMENT, project_id INTEGER NOT NULL REFERENCES projects(id), kind TEXT NOT NULL, key TEXT NOT NULL,
 data TEXT NOT NULL CHECK(json_valid(data)), fingerprint TEXT NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
 inactive INTEGER NOT NULL DEFAULT 0 CHECK(inactive IN (0,1)), UNIQUE(project_id,kind,key)
);
CREATE INDEX assets_project_kind ON assets(project_id,kind,last_seen DESC);
CREATE TABLE observations (
 id INTEGER PRIMARY KEY AUTOINCREMENT, asset_id INTEGER NOT NULL REFERENCES assets(id), job_id INTEGER NOT NULL REFERENCES jobs(id),
 root_id INTEGER NOT NULL REFERENCES roots(id), source TEXT NOT NULL, data TEXT NOT NULL CHECK(json_valid(data)),
 generation INTEGER NOT NULL DEFAULT 0, observed_at INTEGER NOT NULL, UNIQUE(asset_id,job_id,source)
);
CREATE INDEX observations_root_asset_latest ON observations(root_id,asset_id,observed_at DESC,id DESC);
CREATE INDEX observations_asset_root_latest ON observations(asset_id,root_id,observed_at DESC,id DESC);
CREATE INDEX observations_job ON observations(job_id,id);
-- Lists use current root-scoped evidence; history remains append/retry-safe.
CREATE TABLE asset_current (
 asset_id INTEGER NOT NULL REFERENCES assets(id), root_id INTEGER NOT NULL REFERENCES roots(id),
 observation_id INTEGER NOT NULL REFERENCES observations(id), data TEXT NOT NULL CHECK(json_valid(data)),
 observed_at INTEGER NOT NULL, PRIMARY KEY(asset_id,root_id)
);
CREATE INDEX asset_current_root ON asset_current(root_id,asset_id);
CREATE TABLE relations (
 id INTEGER PRIMARY KEY AUTOINCREMENT, project_id INTEGER NOT NULL REFERENCES projects(id), root_id INTEGER NOT NULL REFERENCES roots(id),
 from_asset INTEGER NOT NULL REFERENCES assets(id), to_asset INTEGER NOT NULL REFERENCES assets(id), type TEXT NOT NULL,
 job_id INTEGER NOT NULL REFERENCES jobs(id), first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
 UNIQUE(root_id,from_asset,to_asset,type)
);
CREATE INDEX relations_project_root_from ON relations(project_id,root_id,from_asset);
CREATE INDEX relations_project_root_to ON relations(project_id,root_id,to_asset);
CREATE INDEX relations_from_root ON relations(from_asset,root_id);
CREATE INDEX relations_to_root ON relations(to_asset,root_id);
CREATE TABLE events (
 id INTEGER PRIMARY KEY AUTOINCREMENT, project_id INTEGER NOT NULL REFERENCES projects(id), asset_id INTEGER NOT NULL REFERENCES assets(id),
 job_id INTEGER NOT NULL REFERENCES jobs(id), category TEXT NOT NULL, before_data TEXT CHECK(before_data IS NULL OR json_valid(before_data)),
 after_data TEXT NOT NULL CHECK(json_valid(after_data)), fingerprint TEXT NOT NULL, created_at INTEGER NOT NULL,
 UNIQUE(asset_id,job_id,category,fingerprint)
);
CREATE INDEX events_project_time ON events(project_id,created_at DESC);
CREATE TABLE asset_reviews (
 asset_id INTEGER PRIMARY KEY REFERENCES assets(id), status TEXT NOT NULL CHECK(status IN ('unreviewed','confirmed','dependency','excluded')),
 note TEXT NOT NULL DEFAULT '', updated_by INTEGER NOT NULL REFERENCES users(id), updated_at INTEGER NOT NULL
);
CREATE TABLE asset_review_history (
 id INTEGER PRIMARY KEY AUTOINCREMENT, asset_id INTEGER NOT NULL REFERENCES assets(id), before_status TEXT NOT NULL, before_note TEXT NOT NULL,
 status TEXT NOT NULL, note TEXT NOT NULL, updated_by INTEGER NOT NULL REFERENCES users(id), updated_at INTEGER NOT NULL
);
CREATE INDEX asset_review_history_asset ON asset_review_history(asset_id,id DESC);
CREATE TRIGGER asset_review_insert AFTER INSERT ON asset_reviews BEGIN
 INSERT INTO asset_review_history(asset_id,before_status,before_note,status,note,updated_by,updated_at)
 VALUES(NEW.asset_id,'unreviewed','',NEW.status,NEW.note,NEW.updated_by,NEW.updated_at);
END;
CREATE TRIGGER asset_review_update AFTER UPDATE ON asset_reviews BEGIN
 INSERT INTO asset_review_history(asset_id,before_status,before_note,status,note,updated_by,updated_at)
 VALUES(NEW.asset_id,OLD.status,OLD.note,NEW.status,NEW.note,NEW.updated_by,NEW.updated_at);
END;
CREATE TABLE system_events (
 id INTEGER PRIMARY KEY AUTOINCREMENT, project_id INTEGER REFERENCES projects(id), message TEXT NOT NULL, created_at INTEGER NOT NULL
);
CREATE TABLE probe_completions (
 job_id INTEGER NOT NULL REFERENCES jobs(id), generation INTEGER NOT NULL, kind TEXT NOT NULL, key TEXT NOT NULL,
 PRIMARY KEY(job_id,generation,kind,key)
);
CREATE TABLE pending_relations (
 project_id INTEGER NOT NULL REFERENCES projects(id), root_id INTEGER NOT NULL REFERENCES roots(id), job_id INTEGER NOT NULL REFERENCES jobs(id),
 generation INTEGER NOT NULL, from_kind TEXT NOT NULL, from_key TEXT NOT NULL, to_kind TEXT NOT NULL, to_key TEXT NOT NULL,
 type TEXT NOT NULL, observed_at INTEGER NOT NULL, PRIMARY KEY(job_id,from_kind,from_key,to_kind,to_key,type)
);
CREATE INDEX pending_relations_project ON pending_relations(project_id);
CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT NOT NULL CHECK(json_valid(value)));
CREATE TABLE worker_resources (
 worker_id TEXT PRIMARY KEY, resources TEXT NOT NULL CHECK(json_valid(resources)),
 state TEXT NOT NULL CHECK(state IN ('running','draining','stopped')), last_seen INTEGER NOT NULL
);
CREATE TABLE probe_tasks (
 id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER NOT NULL REFERENCES scans(id), scope_root INTEGER NOT NULL,
 kind TEXT NOT NULL, task_key TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending', owner_job INTEGER REFERENCES jobs(id),
 owner_generation INTEGER, token INTEGER NOT NULL DEFAULT 0, attempts INTEGER NOT NULL DEFAULT 0,
 result TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(result)), error TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
 UNIQUE(scan_id,scope_root,kind,task_key)
);
CREATE TABLE probe_task_consumers (
 task_id INTEGER NOT NULL REFERENCES probe_tasks(id), job_id INTEGER NOT NULL REFERENCES jobs(id), PRIMARY KEY(task_id,job_id)
);
CREATE INDEX probe_task_consumers_job ON probe_task_consumers(job_id,task_id);
CREATE TABLE probe_task_attempts (
 task_id INTEGER NOT NULL REFERENCES probe_tasks(id), token INTEGER NOT NULL, job_id INTEGER NOT NULL REFERENCES jobs(id),
 generation INTEGER NOT NULL, status TEXT NOT NULL, result TEXT NOT NULL CHECK(json_valid(result)), error TEXT NOT NULL,
 finished_at INTEGER NOT NULL, PRIMARY KEY(task_id,token)
);
CREATE TABLE risk_reviews (
 asset_id INTEGER PRIMARY KEY REFERENCES assets(id), status TEXT NOT NULL CHECK(status IN ('pending','confirmed','false_positive','fixed')),
 note TEXT NOT NULL DEFAULT '', updated_by INTEGER NOT NULL REFERENCES users(id), updated_at INTEGER NOT NULL
);
CREATE TABLE risk_review_history (
 id INTEGER PRIMARY KEY AUTOINCREMENT, asset_id INTEGER NOT NULL REFERENCES assets(id), status TEXT NOT NULL, note TEXT NOT NULL,
 updated_by INTEGER NOT NULL REFERENCES users(id), updated_at INTEGER NOT NULL
);
CREATE INDEX risk_review_history_asset ON risk_review_history(asset_id,id DESC);
CREATE TABLE known_domains (
 id INTEGER PRIMARY KEY AUTOINCREMENT, project_id INTEGER NOT NULL REFERENCES projects(id), root_id INTEGER NOT NULL REFERENCES roots(id),
 name TEXT NOT NULL, note TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1)),
 created_by INTEGER REFERENCES users(id), created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, UNIQUE(project_id,name)
);
CREATE INDEX known_domains_root ON known_domains(project_id,root_id,enabled,name);
CREATE TABLE scan_known_domains (
 scan_id INTEGER NOT NULL REFERENCES scans(id), seed_id INTEGER NOT NULL, root_id INTEGER NOT NULL REFERENCES roots(id),
 name TEXT NOT NULL, note TEXT NOT NULL DEFAULT '', created_by INTEGER, PRIMARY KEY(scan_id,root_id,name)
);
