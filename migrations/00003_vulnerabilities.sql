-- +goose Up

-- Vulnerabilities found on assets, with what the server knows about them (from the Grype database, which
-- also carries CISA KEV and EPSS, and from Microsoft's security update guide for Windows builds).
CREATE TABLE vulnerabilities (
    id               text PRIMARY KEY,           -- CVE-…, GHSA-…, ALSA-… as the source names it
    severity         text NOT NULL DEFAULT '',   -- Critical, High, Medium, Low, Negligible, Unknown
    cvss             double precision,           -- highest CVSS base score known
    epss             double precision,           -- probability of exploitation in the next 30 days (0–1)
    epss_percentile  double precision,
    kev              boolean NOT NULL DEFAULT false,
    kev_added        date,
    kev_due          date,
    kev_ransomware   boolean NOT NULL DEFAULT false,
    description      text NOT NULL DEFAULT '',
    url              text NOT NULL DEFAULT '',
    updated_at       timestamptz NOT NULL DEFAULT now()
);

-- Current findings per asset (replaced by each match run; first_seen survives).
CREATE TABLE asset_vulns (
    asset_id    bigint      NOT NULL REFERENCES assets (id) ON DELETE CASCADE,
    vuln_id     text        NOT NULL REFERENCES vulnerabilities (id),
    package     text        NOT NULL,
    version     text        NOT NULL DEFAULT '',
    fixed_in    text        NOT NULL DEFAULT '',
    source      text        NOT NULL CHECK (source IN ('grype', 'msrc')),
    confidence  text        NOT NULL CHECK (confidence IN ('exact', 'uncertain')),
    matched_by  text        NOT NULL DEFAULT '',   -- purl, cpe, guessed-cpe, distro, windows-build
    first_seen  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (asset_id, vuln_id, package, version)
);
CREATE INDEX asset_vulns_vuln_idx ON asset_vulns (vuln_id);

-- Windows security updates from the Microsoft Security Response Center: which cumulative update revision of
-- each Windows build (10.0.<build>.<revision>) fixes each CVE.
CREATE TABLE msrc_fixes (
    cve             text    NOT NULL,
    build           integer NOT NULL,             -- 19045, 22631, 26100, 20348 ...
    fixed_revision  integer NOT NULL,             -- the revision (UBR) of the first build with the fix
    kb              text    NOT NULL DEFAULT '',
    severity        text    NOT NULL DEFAULT '',  -- Microsoft's rating: Critical, Important, Moderate, Low
    cvss            double precision,
    title           text    NOT NULL DEFAULT '',
    month           text    NOT NULL DEFAULT '',  -- 2026-Nov
    PRIMARY KEY (cve, build)
);

-- Where the vulnerability data came from and how fresh it is.
CREATE TABLE vuln_feeds (
    name        text PRIMARY KEY,                 -- grype, msrc
    version     text        NOT NULL DEFAULT '',  -- data build time or last month imported
    built_at    timestamptz,
    updated_at  timestamptz,
    error       text        NOT NULL DEFAULT ''
);

-- What each asset was last matched against, so it is matched again only when its SBOM, its Windows build or
-- the vulnerability data changes.
ALTER TABLE assets ADD COLUMN vuln_match_key text NOT NULL DEFAULT '';
ALTER TABLE assets ADD COLUMN vuln_matched_at timestamptz;

-- +goose Down
ALTER TABLE assets DROP COLUMN vuln_matched_at;
ALTER TABLE assets DROP COLUMN vuln_match_key;
DROP TABLE vuln_feeds;
DROP TABLE msrc_fixes;
DROP TABLE asset_vulns;
DROP TABLE vulnerabilities;
