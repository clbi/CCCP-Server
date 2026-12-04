-- +goose Up

-- ISO/IEC 27002:2022 controls as named in the reports (refreshed from every scan).
CREATE TABLE controls (
    id          text PRIMARY KEY,
    theme       text NOT NULL DEFAULT '',
    title       text NOT NULL DEFAULT '',
    assessment  text NOT NULL DEFAULT '',
    updated_at  timestamptz NOT NULL DEFAULT now()
);

-- Daily aggregates for trend charts. They outlive scans and status changes (CCCP_AGGREGATE_RETENTION_DAYS,
-- default 3 years) and are small: one row per asset, check or control and day. Days are UTC dates.

-- The last scan of each asset on each day it was scanned.
CREATE TABLE asset_daily (
    asset_id       bigint      NOT NULL REFERENCES assets (id) ON DELETE CASCADE,
    day            date        NOT NULL,
    scan_started   timestamptz NOT NULL,
    score          double precision,
    weighted_score double precision,
    pass           integer     NOT NULL DEFAULT 0,
    fail           integer     NOT NULL DEFAULT 0,
    fail_critical  integer     NOT NULL DEFAULT 0,
    fail_high      integer     NOT NULL DEFAULT 0,
    fail_medium    integer     NOT NULL DEFAULT 0,
    fail_low       integer     NOT NULL DEFAULT 0,
    PRIMARY KEY (asset_id, day)
);

-- The state of the whole estate at the end of each day (latest scan of every asset).
CREATE TABLE fleet_daily (
    day                   date PRIMARY KEY,
    assets                integer NOT NULL DEFAULT 0,
    scanned_7d            integer NOT NULL DEFAULT 0,
    avg_weighted_score    double precision,
    assets_with_critical  integer NOT NULL DEFAULT 0,
    assets_with_high      integer NOT NULL DEFAULT 0,
    fail_critical         integer NOT NULL DEFAULT 0,
    fail_high             integer NOT NULL DEFAULT 0,
    fail_medium           integer NOT NULL DEFAULT 0,
    fail_low              integer NOT NULL DEFAULT 0
);

-- How many assets pass and fail each check at the end of each day.
CREATE TABLE check_daily (
    day      date    NOT NULL,
    check_id text    NOT NULL,
    pass     integer NOT NULL DEFAULT 0,
    fail     integer NOT NULL DEFAULT 0,
    error    integer NOT NULL DEFAULT 0,
    PRIMARY KEY (day, check_id)
);

-- Per ISO control and day: assets where every assessed check passes, and assets where at least one fails.
CREATE TABLE control_daily (
    day              date    NOT NULL,
    control_id       text    NOT NULL,
    assets_compliant integer NOT NULL DEFAULT 0,
    assets_failing   integer NOT NULL DEFAULT 0,
    failed_checks    integer NOT NULL DEFAULT 0,
    PRIMARY KEY (day, control_id)
);

CREATE INDEX result_changes_at_idx ON result_changes (at DESC);
CREATE INDEX result_changes_check_idx ON result_changes (check_id, at DESC);
CREATE INDEX asset_results_check_idx ON asset_results (check_id, status);

-- +goose Down
DROP INDEX asset_results_check_idx;
DROP INDEX result_changes_check_idx;
DROP INDEX result_changes_at_idx;
DROP TABLE control_daily;
DROP TABLE check_daily;
DROP TABLE fleet_daily;
DROP TABLE asset_daily;
DROP TABLE controls;
