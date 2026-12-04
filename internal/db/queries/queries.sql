-- name: GetAssetByMachineID :one
SELECT * FROM assets WHERE machine_id = $1;

-- name: GetAssetByFQDNWithoutMachineID :one
SELECT * FROM assets WHERE fqdn = $1 AND machine_id IS NULL ORDER BY id LIMIT 1;

-- name: GetAssetByFQDN :one
SELECT * FROM assets WHERE fqdn = $1 ORDER BY last_scan_at DESC NULLS LAST, id DESC LIMIT 1;

-- name: GetAsset :one
SELECT * FROM assets WHERE id = $1;

-- name: CreateAsset :one
INSERT INTO assets (kind, machine_id, fqdn, display_name)
VALUES ($1, $2, $3, $4)
RETURNING *;

-- name: SetAssetMachineID :exec
UPDATE assets SET machine_id = $2, updated_at = now() WHERE id = $1;

-- name: UpdateAssetHost :exec
UPDATE assets SET
    kind = $2, display_name = $3, fqdn = $4, os = $5, os_version = $6, os_build = $7,
    family = $8, platform = $9, architecture = $10, domain = $11, updated_at = now()
WHERE id = $1;

-- name: SetAssetLastScan :exec
-- Only moves forward, so an old report imported late does not replace a newer one.
UPDATE assets SET last_scan_id = $2, last_scan_at = $3, updated_at = now()
WHERE id = $1 AND (last_scan_at IS NULL OR last_scan_at <= $3);

-- name: ListAssets :many
SELECT a.id, a.kind, a.display_name, a.fqdn, a.os, a.family, a.platform, a.last_scan_at,
       s.score, s.weighted_score, s.fail_critical, s.fail_high, s.fail_medium, s.fail_low
FROM assets a
LEFT JOIN scans s ON s.id = a.last_scan_id
WHERE (sqlc.arg(q)::text = '' OR a.display_name ILIKE '%' || sqlc.arg(q)::text || '%' OR a.fqdn ILIKE '%' || sqlc.arg(q)::text || '%' OR a.os ILIKE '%' || sqlc.arg(q)::text || '%')
ORDER BY coalesce(s.fail_critical, 0) DESC, coalesce(s.fail_high, 0) DESC, a.display_name;

-- name: CreateHostKey :one
INSERT INTO host_keys (asset_id, key_hash) VALUES ($1, $2) RETURNING id;

-- name: GetHostKey :one
SELECT * FROM host_keys WHERE key_hash = $1 AND revoked_at IS NULL;

-- name: TouchHostKey :exec
UPDATE host_keys SET last_used_at = now() WHERE id = $1;

-- name: ListHostKeys :many
SELECT * FROM host_keys WHERE asset_id = $1 ORDER BY created_at DESC;

-- name: RevokeHostKeys :execrows
UPDATE host_keys SET revoked_at = now() WHERE asset_id = $1 AND revoked_at IS NULL;

-- name: ScanExists :one
SELECT EXISTS (SELECT 1 FROM scans WHERE scan_uuid = $1);

-- name: CreateScan :one
INSERT INTO scans (
    asset_id, scan_uuid, tool_version, profile, provider, elevated, started_at, finished_at, source,
    total, pass, fail, error, skipped, not_applicable, manual,
    fail_critical, fail_high, fail_medium, fail_low, score, weighted_score,
    controls_compliant, controls_partial, controls_noncompliant, raw_gz
) VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8, $9,
    $10, $11, $12, $13, $14, $15, $16,
    $17, $18, $19, $20, $21, $22,
    $23, $24, $25, $26
) RETURNING id;

-- name: GetScan :one
SELECT id, asset_id, scan_uuid, tool_version, profile, provider, elevated, started_at, finished_at, received_at, source,
       total, pass, fail, error, skipped, not_applicable, manual,
       fail_critical, fail_high, fail_medium, fail_low, score, weighted_score,
       controls_compliant, controls_partial, controls_noncompliant
FROM scans WHERE id = $1;

-- name: ListScansForAsset :many
SELECT id, started_at, source, profile, total, pass, fail, fail_critical, fail_high, fail_medium, fail_low, score, weighted_score
FROM scans WHERE asset_id = $1 ORDER BY started_at DESC LIMIT $2;

-- name: UpsertChecks :exec
-- References are passed comma-joined, one string per check, because Postgres cannot unnest an array of arrays.
INSERT INTO checks (id, title, category, app, level, description, rationale, remediation, source, iso27002, cis, nist, updated_at)
SELECT t.id, t.title, t.category, t.app, t.level, t.description, t.rationale, t.remediation, t.source,
       coalesce(string_to_array(nullif(t.iso, ''), ','), '{}'), coalesce(string_to_array(nullif(t.cis, ''), ','), '{}'), coalesce(string_to_array(nullif(t.nist, ''), ','), '{}'), now()
FROM (SELECT unnest(@ids::text[]) AS id,
             unnest(@titles::text[]) AS title,
             unnest(@categories::text[]) AS category,
             unnest(@apps::text[]) AS app,
             unnest(@levels::text[]) AS level,
             unnest(@descriptions::text[]) AS description,
             unnest(@rationales::text[]) AS rationale,
             unnest(@remediations::text[]) AS remediation,
             unnest(@sources::text[]) AS source,
             unnest(@isos::text[]) AS iso,
             unnest(@ciss::text[]) AS cis,
             unnest(@nists::text[]) AS nist) AS t
ON CONFLICT (id) DO UPDATE SET
    title = excluded.title, category = excluded.category, app = excluded.app, level = excluded.level,
    description = excluded.description, rationale = excluded.rationale, remediation = excluded.remediation,
    source = excluded.source, iso27002 = excluded.iso27002, cis = excluded.cis, nist = excluded.nist, updated_at = now();

-- name: GetAssetResultStatuses :many
SELECT check_id, status, since FROM asset_results WHERE asset_id = $1;

-- name: DeleteAssetResults :exec
DELETE FROM asset_results WHERE asset_id = $1;

-- name: InsertAssetResults :copyfrom
INSERT INTO asset_results (asset_id, check_id, scan_id, status, severity, message, actual, expected, since)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9);

-- name: InsertResultChanges :copyfrom
INSERT INTO result_changes (asset_id, check_id, scan_id, at, old_status, new_status)
VALUES ($1, $2, $3, $4, $5, $6);

-- name: ListAssetResults :many
SELECT r.check_id, r.status, r.severity, r.message, r.actual, r.expected, r.since,
       c.title, c.category, c.app, c.remediation, c.iso27002
FROM asset_results r
JOIN checks c ON c.id = r.check_id
WHERE r.asset_id = $1 AND (sqlc.arg(status)::text = '' OR r.status = sqlc.arg(status)::text)
ORDER BY CASE r.severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 3 ELSE 4 END, r.check_id;

-- name: DeleteAssetApps :exec
DELETE FROM asset_apps WHERE asset_id = $1;

-- name: InsertAssetApps :copyfrom
INSERT INTO asset_apps (asset_id, name, display_name, vendor, version) VALUES ($1, $2, $3, $4, $5);

-- name: ListAssetApps :many
SELECT * FROM asset_apps WHERE asset_id = $1 ORDER BY display_name;

-- name: CreateSBOM :one
INSERT INTO sboms (asset_id, format, spec_version, serial, tool, source, component_count, raw_gz)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
RETURNING id;

-- name: SBOMExists :one
SELECT EXISTS (SELECT 1 FROM sboms WHERE asset_id = $1 AND serial = $2 AND serial <> '');

-- name: DeleteSBOMComponents :exec
DELETE FROM sbom_components WHERE asset_id = $1;

-- name: InsertSBOMComponents :copyfrom
INSERT INTO sbom_components (asset_id, sbom_id, type, name, version, publisher, purl, cpe)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8);

-- name: LatestSBOM :one
SELECT id, format, spec_version, tool, received_at, component_count FROM sboms
WHERE asset_id = $1 ORDER BY received_at DESC LIMIT 1;

-- name: ListSBOMComponents :many
SELECT type, name, version, publisher, purl, cpe FROM sbom_components WHERE asset_id = $1 ORDER BY lower(name), version;

-- name: CreateSession :exec
INSERT INTO sessions (token_hash, subject, name, role, expires_at) VALUES ($1, $2, $3, $4, $5);

-- name: GetSession :one
SELECT * FROM sessions WHERE token_hash = $1 AND expires_at > now();

-- name: DeleteSession :exec
DELETE FROM sessions WHERE token_hash = $1;

-- name: DeleteExpiredSessions :exec
DELETE FROM sessions WHERE expires_at <= now();

-- name: ImportedFileSeen :one
SELECT EXISTS (SELECT 1 FROM imported_files WHERE path = $1 AND size = $2 AND mod_time = $3);

-- name: MarkImportedFile :exec
INSERT INTO imported_files (path, size, mod_time, error) VALUES ($1, $2, $3, $4)
ON CONFLICT (path, size, mod_time) DO UPDATE SET imported_at = now(), error = excluded.error;

-- name: AddAudit :exec
INSERT INTO audit_log (actor, action, target, detail) VALUES ($1, $2, $3, $4);

-- name: ListAudit :many
SELECT * FROM audit_log ORDER BY at DESC LIMIT $1;
