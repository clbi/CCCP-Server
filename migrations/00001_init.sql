-- +goose Up

-- An asset is something that is scanned: a computer (host) or a Microsoft 365/Entra/Azure tenant.
CREATE TABLE assets (
    id            bigserial PRIMARY KEY,
    kind          text        NOT NULL DEFAULT 'host' CHECK (kind IN ('host', 'tenant')),
    machine_id    text UNIQUE,               -- stable id from the client (SMBIOS UUID / machine-id); null for old clients
    fqdn          text        NOT NULL,      -- lower-case computer name + domain, the fallback identity
    display_name  text        NOT NULL,
    os            text        NOT NULL DEFAULT '',
    os_version    text        NOT NULL DEFAULT '',
    os_build      text        NOT NULL DEFAULT '',
    family        text        NOT NULL DEFAULT '',
    platform      text        NOT NULL DEFAULT '',
    architecture  text        NOT NULL DEFAULT '',
    domain        text        NOT NULL DEFAULT '',
    first_seen    timestamptz NOT NULL DEFAULT now(),
    last_scan_at  timestamptz,
    last_scan_id  bigint,
    updated_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX assets_fqdn_idx ON assets (fqdn);

-- Per-machine upload keys. Only the SHA-256 of the key is stored.
CREATE TABLE host_keys (
    id            bigserial PRIMARY KEY,
    asset_id      bigint      NOT NULL REFERENCES assets (id) ON DELETE CASCADE,
    key_hash      bytea       NOT NULL UNIQUE,
    created_at    timestamptz NOT NULL DEFAULT now(),
    last_used_at  timestamptz,
    revoked_at    timestamptz
);
CREATE INDEX host_keys_asset_idx ON host_keys (asset_id);

-- One row per received scan, with its summary. The raw report is kept compressed for a shorter time
-- (raw retention) than the summary (scan retention).
CREATE TABLE scans (
    id                 bigserial PRIMARY KEY,
    asset_id           bigint      NOT NULL REFERENCES assets (id) ON DELETE CASCADE,
    scan_uuid          text        NOT NULL UNIQUE,
    tool_version       text        NOT NULL DEFAULT '',
    profile            text        NOT NULL DEFAULT '',
    provider           text        NOT NULL DEFAULT '',
    elevated           boolean     NOT NULL DEFAULT false,
    started_at         timestamptz NOT NULL,
    finished_at        timestamptz NOT NULL,
    received_at        timestamptz NOT NULL DEFAULT now(),
    source             text        NOT NULL CHECK (source IN ('upload', 'import')),
    total              integer     NOT NULL DEFAULT 0,
    pass               integer     NOT NULL DEFAULT 0,
    fail               integer     NOT NULL DEFAULT 0,
    error              integer     NOT NULL DEFAULT 0,
    skipped            integer     NOT NULL DEFAULT 0,
    not_applicable     integer     NOT NULL DEFAULT 0,
    manual             integer     NOT NULL DEFAULT 0,
    fail_critical      integer     NOT NULL DEFAULT 0,
    fail_high          integer     NOT NULL DEFAULT 0,
    fail_medium        integer     NOT NULL DEFAULT 0,
    fail_low           integer     NOT NULL DEFAULT 0,
    score              double precision,
    weighted_score     double precision,
    controls_compliant integer     NOT NULL DEFAULT 0,
    controls_partial   integer     NOT NULL DEFAULT 0,
    controls_noncompliant integer  NOT NULL DEFAULT 0,
    raw_gz             bytea
);
CREATE INDEX scans_asset_time_idx ON scans (asset_id, started_at DESC);

ALTER TABLE assets ADD CONSTRAINT assets_last_scan_fk FOREIGN KEY (last_scan_id) REFERENCES scans (id) ON DELETE SET NULL;

-- Check definitions, refreshed from every scan so the latest wording wins.
CREATE TABLE checks (
    id           text PRIMARY KEY,
    title        text   NOT NULL DEFAULT '',
    category     text   NOT NULL DEFAULT '',
    app          text   NOT NULL DEFAULT '',
    level        text   NOT NULL DEFAULT '',
    description  text   NOT NULL DEFAULT '',
    rationale    text   NOT NULL DEFAULT '',
    remediation  text   NOT NULL DEFAULT '',
    iso27002     text[] NOT NULL DEFAULT '{}',
    cis          text[] NOT NULL DEFAULT '{}',
    nist         text[] NOT NULL DEFAULT '{}',
    source       text   NOT NULL DEFAULT '',
    updated_at   timestamptz NOT NULL DEFAULT now()
);

-- Current result of every check on every asset (replaced by each new scan).
CREATE TABLE asset_results (
    asset_id   bigint      NOT NULL REFERENCES assets (id) ON DELETE CASCADE,
    check_id   text        NOT NULL REFERENCES checks (id),
    scan_id    bigint      NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    status     text        NOT NULL,
    severity   text        NOT NULL,
    message    text        NOT NULL DEFAULT '',
    actual     text        NOT NULL DEFAULT '',
    expected   text        NOT NULL DEFAULT '',
    since      timestamptz NOT NULL,           -- when the check got its current status on this asset
    PRIMARY KEY (asset_id, check_id)
);

-- History is kept as status changes, not as a copy of every result of every scan:
-- a few thousand machines x ~500 checks x 395 days would otherwise be hundreds of millions of rows.
CREATE TABLE result_changes (
    id          bigserial PRIMARY KEY,
    asset_id    bigint      NOT NULL REFERENCES assets (id) ON DELETE CASCADE,
    check_id    text        NOT NULL,
    scan_id     bigint      NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    at          timestamptz NOT NULL,
    old_status  text        NOT NULL DEFAULT '',
    new_status  text        NOT NULL
);
CREATE INDEX result_changes_asset_idx ON result_changes (asset_id, at DESC);

-- Application modules the scan detected (replaced by each new scan).
CREATE TABLE asset_apps (
    asset_id      bigint NOT NULL REFERENCES assets (id) ON DELETE CASCADE,
    name          text   NOT NULL,
    display_name  text   NOT NULL DEFAULT '',
    vendor        text   NOT NULL DEFAULT '',
    version       text   NOT NULL DEFAULT '',
    PRIMARY KEY (asset_id, name)
);

-- Received SBOMs (CycloneDX or SPDX, from WinCompliance or any other tool).
CREATE TABLE sboms (
    id               bigserial PRIMARY KEY,
    asset_id         bigint      NOT NULL REFERENCES assets (id) ON DELETE CASCADE,
    format           text        NOT NULL CHECK (format IN ('cyclonedx', 'spdx')),
    spec_version     text        NOT NULL DEFAULT '',
    serial           text        NOT NULL DEFAULT '',
    tool             text        NOT NULL DEFAULT '',
    received_at      timestamptz NOT NULL DEFAULT now(),
    source           text        NOT NULL CHECK (source IN ('upload', 'import')),
    component_count  integer     NOT NULL DEFAULT 0,
    raw_gz           bytea
);
CREATE INDEX sboms_asset_idx ON sboms (asset_id, received_at DESC);

-- Components of the latest SBOM of each asset (replaced by each new SBOM).
CREATE TABLE sbom_components (
    asset_id   bigint NOT NULL REFERENCES assets (id) ON DELETE CASCADE,
    sbom_id    bigint NOT NULL REFERENCES sboms (id) ON DELETE CASCADE,
    type       text   NOT NULL DEFAULT '',
    name       text   NOT NULL,
    version    text   NOT NULL DEFAULT '',
    publisher  text   NOT NULL DEFAULT '',
    purl       text   NOT NULL DEFAULT '',
    cpe        text   NOT NULL DEFAULT ''
);
CREATE INDEX sbom_components_asset_idx ON sbom_components (asset_id);
CREATE INDEX sbom_components_purl_idx ON sbom_components (purl) WHERE purl <> '';

-- Web sessions. Only the SHA-256 of the cookie value is stored.
CREATE TABLE sessions (
    token_hash  bytea       PRIMARY KEY,
    subject     text        NOT NULL,
    name        text        NOT NULL DEFAULT '',
    role        text        NOT NULL CHECK (role IN ('admin', 'reader')),
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL
);

-- Files already read from the import folder, so the share itself is never written to.
CREATE TABLE imported_files (
    path         text        NOT NULL,
    size         bigint      NOT NULL,
    mod_time     timestamptz NOT NULL,
    imported_at  timestamptz NOT NULL DEFAULT now(),
    error        text        NOT NULL DEFAULT '',
    PRIMARY KEY (path, size, mod_time)
);

-- Who did what, for audits.
CREATE TABLE audit_log (
    id      bigserial PRIMARY KEY,
    at      timestamptz NOT NULL DEFAULT now(),
    actor   text        NOT NULL,
    action  text        NOT NULL,
    target  text        NOT NULL DEFAULT '',
    detail  text        NOT NULL DEFAULT ''
);

-- +goose Down
DROP TABLE audit_log;
DROP TABLE imported_files;
DROP TABLE sessions;
DROP TABLE sbom_components;
DROP TABLE sboms;
DROP TABLE asset_apps;
DROP TABLE result_changes;
DROP TABLE asset_results;
DROP TABLE checks;
ALTER TABLE assets DROP CONSTRAINT assets_last_scan_fk;
DROP TABLE scans;
DROP TABLE host_keys;
DROP TABLE assets;
