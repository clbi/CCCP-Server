-- +goose Up

-- What the organisation knows about each machine, set by administrators.
ALTER TABLE assets ADD COLUMN criticality text NOT NULL DEFAULT 'medium' CHECK (criticality IN ('low', 'medium', 'high', 'critical'));
ALTER TABLE assets ADD COLUMN exposure text NOT NULL DEFAULT 'internal' CHECK (exposure IN ('internal', 'restricted', 'internet'));
ALTER TABLE assets ADD COLUMN owner text NOT NULL DEFAULT '';
ALTER TABLE assets ADD COLUMN notes text NOT NULL DEFAULT '';

-- The computed priority (rewritten by the priority job).
ALTER TABLE assets ADD COLUMN risk_score double precision NOT NULL DEFAULT 0;
ALTER TABLE assets ADD COLUMN bucket text NOT NULL DEFAULT 'low' CHECK (bucket IN ('patch-now', 'high', 'medium', 'low'));
ALTER TABLE assets ADD COLUMN risk_reason text NOT NULL DEFAULT '';
ALTER TABLE assets ADD COLUMN priority_at timestamptz;
CREATE INDEX assets_risk_idx ON assets (risk_score DESC);

-- Free tags; they become Ansible groups. "internet-facing" and "critical" raise the priority.
CREATE TABLE asset_tags (
    asset_id  bigint NOT NULL REFERENCES assets (id) ON DELETE CASCADE,
    tag       text   NOT NULL CHECK (tag ~ '^[a-z0-9][a-z0-9_-]{0,62}$'),
    PRIMARY KEY (asset_id, tag)
);
CREATE INDEX asset_tags_tag_idx ON asset_tags (tag);

-- An accepted risk: a vulnerability or failing check that is left out of the priority until it expires.
CREATE TABLE risk_acceptances (
    id          bigserial PRIMARY KEY,
    kind        text        NOT NULL CHECK (kind IN ('vuln', 'check')),
    ref         text        NOT NULL,                 -- vulnerability id or check id
    asset_id    bigint      REFERENCES assets (id) ON DELETE CASCADE,  -- null: every machine
    reason      text        NOT NULL CHECK (length(reason) >= 10),
    expires_on  date        NOT NULL,
    created_by  text        NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    revoked_by  text,
    revoked_at  timestamptz
);
CREATE INDEX risk_acceptances_ref_idx ON risk_acceptances (kind, ref);

-- Server settings changed in the web interface (priority weights).
CREATE TABLE settings (
    key         text PRIMARY KEY,
    value       jsonb       NOT NULL,
    updated_by  text        NOT NULL DEFAULT '',
    updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX audit_log_at_idx ON audit_log (at DESC);

-- +goose Down
DROP INDEX audit_log_at_idx;
DROP TABLE settings;
DROP TABLE risk_acceptances;
DROP TABLE asset_tags;
DROP INDEX assets_risk_idx;
ALTER TABLE assets DROP COLUMN priority_at, DROP COLUMN risk_reason, DROP COLUMN bucket, DROP COLUMN risk_score,
    DROP COLUMN notes, DROP COLUMN owner, DROP COLUMN exposure, DROP COLUMN criticality;
