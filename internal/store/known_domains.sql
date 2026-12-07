CREATE TABLE IF NOT EXISTS known_domains (
 id bigserial PRIMARY KEY,
 project_id bigint NOT NULL REFERENCES projects(id), root_id bigint NOT NULL REFERENCES roots(id),
 name text NOT NULL, note text NOT NULL DEFAULT '', enabled boolean NOT NULL DEFAULT true,
 created_by bigint NOT NULL REFERENCES users(id), updated_by bigint NOT NULL REFERENCES users(id),
 created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(),
 UNIQUE(project_id,name)
);
CREATE INDEX IF NOT EXISTS known_domains_root ON known_domains(root_id,enabled,id);
-- Immutable input snapshot, including attribution; disabling a seed affects future scans.
CREATE TABLE IF NOT EXISTS scan_known_domains (
 scan_id bigint NOT NULL REFERENCES scans(id), seed_id bigint NOT NULL REFERENCES known_domains(id),
 root_id bigint NOT NULL REFERENCES roots(id), name text NOT NULL, note text NOT NULL,
 created_by bigint NOT NULL REFERENCES users(id), PRIMARY KEY(scan_id,seed_id)
);
CREATE INDEX IF NOT EXISTS scan_known_domains_seed ON scan_known_domains(seed_id,scan_id DESC);
