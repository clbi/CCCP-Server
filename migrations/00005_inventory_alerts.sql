-- +goose Up

-- Machines known from the directory (Active Directory over LDAP, or a CSV export), in inventory mode.
ALTER TABLE assets ADD COLUMN dir_source    text NOT NULL DEFAULT '' CHECK (dir_source IN ('', 'ldap', 'csv'));
ALTER TABLE assets ADD COLUMN dir_dn        text NOT NULL DEFAULT '';
ALTER TABLE assets ADD COLUMN dir_os        text NOT NULL DEFAULT '';
ALTER TABLE assets ADD COLUMN dir_enabled   boolean NOT NULL DEFAULT true;
ALTER TABLE assets ADD COLUMN dir_last_logon timestamptz;
ALTER TABLE assets ADD COLUMN dir_seen_at   timestamptz;   -- last import that listed the machine

-- Webhooks for Slack and Mattermost (both take Slack's incoming webhook format).
CREATE TABLE webhooks (
    id           bigserial PRIMARY KEY,
    name         text        NOT NULL,
    url          text        NOT NULL,
    kind         text        NOT NULL DEFAULT 'slack' CHECK (kind IN ('slack', 'mattermost')),
    on_kev       boolean     NOT NULL DEFAULT true,   -- a machine gets a known exploited vulnerability
    on_silent    boolean     NOT NULL DEFAULT true,   -- a machine stops reporting
    silent_days  integer     NOT NULL DEFAULT 7 CHECK (silent_days BETWEEN 1 AND 365),
    created_by   text        NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_sent_at timestamptz,
    last_error   text        NOT NULL DEFAULT ''
);

-- What each webhook has already been told, so every event is sent once.
CREATE TABLE webhook_sent (
    webhook_id  bigint      NOT NULL REFERENCES webhooks (id) ON DELETE CASCADE,
    key         text        NOT NULL,   -- kev:<asset>:<vuln>, silent:<asset>:<last scan>
    sent_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (webhook_id, key)
);

-- +goose Down
DROP TABLE webhook_sent;
DROP TABLE webhooks;
ALTER TABLE assets DROP COLUMN dir_seen_at, DROP COLUMN dir_last_logon, DROP COLUMN dir_enabled, DROP COLUMN dir_os,
    DROP COLUMN dir_dn, DROP COLUMN dir_source;
