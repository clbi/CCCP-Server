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

-- name: UpsertControls :exec
INSERT INTO controls (id, theme, title, assessment, updated_at)
SELECT t.id, t.theme, t.title, t.assessment, now()
FROM (SELECT unnest(@ids::text[]) AS id,
             unnest(@themes::text[]) AS theme,
             unnest(@titles::text[]) AS title,
             unnest(@assessments::text[]) AS assessment) AS t
ON CONFLICT (id) DO UPDATE SET theme = excluded.theme, title = excluded.title, assessment = excluded.assessment, updated_at = now();

-- History and trends (milestone 3). Days are UTC dates.

-- name: RefreshAssetDaily :execrows
-- The last scan of each asset per day, for scans received since $1 (a late, older import never replaces a newer scan).
INSERT INTO asset_daily (asset_id, day, scan_started, score, weighted_score, pass, fail, fail_critical, fail_high, fail_medium, fail_low)
SELECT DISTINCT ON (s.asset_id, (s.started_at AT TIME ZONE 'UTC')::date)
       s.asset_id, (s.started_at AT TIME ZONE 'UTC')::date, s.started_at, s.score, s.weighted_score,
       s.pass, s.fail, s.fail_critical, s.fail_high, s.fail_medium, s.fail_low
FROM scans s
WHERE s.received_at >= sqlc.arg(since)::timestamptz
ORDER BY s.asset_id, (s.started_at AT TIME ZONE 'UTC')::date, s.started_at DESC
ON CONFLICT (asset_id, day) DO UPDATE SET
    scan_started = excluded.scan_started, score = excluded.score, weighted_score = excluded.weighted_score,
    pass = excluded.pass, fail = excluded.fail, fail_critical = excluded.fail_critical, fail_high = excluded.fail_high,
    fail_medium = excluded.fail_medium, fail_low = excluded.fail_low
WHERE excluded.scan_started >= asset_daily.scan_started;

-- name: FleetNow :one
SELECT count(*)::int AS assets,
       (count(*) FILTER (WHERE a.last_scan_at >= now() - interval '7 days'))::int AS scanned_7d,
       coalesce(avg(s.weighted_score), -1)::float8 AS avg_weighted_score, -- -1: no scores yet
       (count(*) FILTER (WHERE s.fail_critical > 0))::int AS assets_with_critical,
       (count(*) FILTER (WHERE s.fail_high > 0))::int AS assets_with_high,
       coalesce(sum(s.fail_critical), 0)::int AS fail_critical,
       coalesce(sum(s.fail_high), 0)::int AS fail_high,
       coalesce(sum(s.fail_medium), 0)::int AS fail_medium,
       coalesce(sum(s.fail_low), 0)::int AS fail_low
FROM assets a
LEFT JOIN scans s ON s.id = a.last_scan_id;

-- name: UpsertFleetDaily :exec
INSERT INTO fleet_daily (day, assets, scanned_7d, avg_weighted_score, assets_with_critical, assets_with_high, fail_critical, fail_high, fail_medium, fail_low)
SELECT sqlc.arg(day)::date, count(*), count(*) FILTER (WHERE a.last_scan_at >= now() - interval '7 days'), avg(s.weighted_score),
       count(*) FILTER (WHERE s.fail_critical > 0), count(*) FILTER (WHERE s.fail_high > 0),
       coalesce(sum(s.fail_critical), 0), coalesce(sum(s.fail_high), 0), coalesce(sum(s.fail_medium), 0), coalesce(sum(s.fail_low), 0)
FROM assets a
LEFT JOIN scans s ON s.id = a.last_scan_id
ON CONFLICT (day) DO UPDATE SET
    assets = excluded.assets, scanned_7d = excluded.scanned_7d, avg_weighted_score = excluded.avg_weighted_score,
    assets_with_critical = excluded.assets_with_critical, assets_with_high = excluded.assets_with_high,
    fail_critical = excluded.fail_critical, fail_high = excluded.fail_high, fail_medium = excluded.fail_medium, fail_low = excluded.fail_low;

-- name: DeleteCheckDaily :exec
DELETE FROM check_daily WHERE day = sqlc.arg(day)::date;

-- name: InsertCheckDaily :exec
INSERT INTO check_daily (day, check_id, pass, fail, error)
SELECT sqlc.arg(day)::date, check_id, count(*) FILTER (WHERE status = 'Pass'), count(*) FILTER (WHERE status = 'Fail'), count(*) FILTER (WHERE status = 'Error')
FROM asset_results
GROUP BY check_id;

-- name: DeleteControlDaily :exec
DELETE FROM control_daily WHERE day = sqlc.arg(day)::date;

-- name: InsertControlDaily :exec
INSERT INTO control_daily (day, control_id, assets_compliant, assets_failing, failed_checks)
SELECT sqlc.arg(day)::date, ac.control_id,
       count(*) FILTER (WHERE ac.passing AND NOT ac.failing), count(*) FILTER (WHERE ac.failing), coalesce(sum(ac.failed), 0)
FROM (SELECT r.asset_id, ctl AS control_id,
             bool_or(r.status = 'Fail') AS failing, bool_or(r.status = 'Pass') AS passing,
             count(*) FILTER (WHERE r.status = 'Fail') AS failed
      FROM asset_results r
      JOIN checks c ON c.id = r.check_id
      CROSS JOIN LATERAL unnest(c.iso27002) AS ctl
      GROUP BY r.asset_id, ctl) AS ac
GROUP BY ac.control_id;

-- name: DeleteOldAggregates :one
WITH a AS (DELETE FROM asset_daily WHERE asset_daily.day < sqlc.arg(before)::date RETURNING 1),
     f AS (DELETE FROM fleet_daily WHERE fleet_daily.day < sqlc.arg(before)::date RETURNING 1),
     c AS (DELETE FROM check_daily WHERE check_daily.day < sqlc.arg(before)::date RETURNING 1),
     k AS (DELETE FROM control_daily WHERE control_daily.day < sqlc.arg(before)::date RETURNING 1)
SELECT ((SELECT count(*) FROM a) + (SELECT count(*) FROM f) + (SELECT count(*) FROM c) + (SELECT count(*) FROM k))::bigint AS removed;

-- name: FleetTrend :many
SELECT * FROM fleet_daily WHERE day >= sqlc.arg(since)::date ORDER BY day;

-- name: TopFailingChecks :many
-- The checks that fail on most assets now, worst severity first, with the number failing on an earlier day.
SELECT r.check_id, c.title, c.category,
       min(CASE r.severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 3 ELSE 4 END)::int AS sev_rank,
       (count(*) FILTER (WHERE r.status = 'Fail'))::int AS failing,
       count(*)::int AS assessed,
       coalesce((SELECT d.fail FROM check_daily d WHERE d.check_id = r.check_id AND d.day = (SELECT max(day) FROM check_daily WHERE day <= sqlc.arg(compare_day)::date)), -1)::int AS failing_before -- -1: unknown
FROM asset_results r
JOIN checks c ON c.id = r.check_id
GROUP BY r.check_id, c.title, c.category
HAVING count(*) FILTER (WHERE r.status = 'Fail') > 0
ORDER BY sev_rank, failing DESC, r.check_id
LIMIT sqlc.arg(lim);

-- name: ControlsNow :many
-- Every ISO control assessed by at least one check, with how many assets comply now and on an earlier day.
WITH ac AS (
    SELECT r.asset_id, ctl AS control_id,
           bool_or(r.status = 'Fail') AS failing, bool_or(r.status = 'Pass') AS passing,
           count(*) FILTER (WHERE r.status = 'Fail') AS failed
    FROM asset_results r
    JOIN checks c ON c.id = r.check_id
    CROSS JOIN LATERAL unnest(c.iso27002) AS ctl
    GROUP BY r.asset_id, ctl
), now_ AS (
    SELECT control_id, (count(*) FILTER (WHERE passing AND NOT failing))::int AS compliant,
           (count(*) FILTER (WHERE failing))::int AS failing, coalesce(sum(failed), 0)::int AS failed_checks
    FROM ac GROUP BY control_id
)
SELECT n.control_id::text AS control_id, coalesce(k.theme, '')::text AS theme, coalesce(k.title, '')::text AS title,
       n.compliant, n.failing, n.failed_checks,
       coalesce((SELECT d.assets_failing FROM control_daily d WHERE d.control_id = n.control_id AND d.day = (SELECT max(day) FROM control_daily WHERE day <= sqlc.arg(compare_day)::date)), -1)::int AS failing_before -- -1: unknown
FROM now_ n
LEFT JOIN controls k ON k.id = n.control_id
ORDER BY n.control_id; -- the web layer sorts naturally (5.9 before 5.10)

-- name: RecentChanges :many
SELECT ch.at, ch.old_status, ch.new_status, ch.check_id, ch.asset_id, a.display_name, coalesce(c.title, '')::text AS title
FROM result_changes ch
JOIN assets a ON a.id = ch.asset_id
LEFT JOIN checks c ON c.id = ch.check_id
WHERE ch.old_status <> '' AND ch.at >= sqlc.arg(since)::timestamptz
ORDER BY ch.at DESC, ch.id DESC
LIMIT sqlc.arg(lim);

-- name: ChangeCounts :one
-- Status changes since a time, not counting the first scan of an asset.
SELECT (count(*) FILTER (WHERE new_status = 'Fail' AND old_status <> 'Fail'))::int AS new_failures,
       (count(*) FILTER (WHERE old_status = 'Fail' AND new_status = 'Pass'))::int AS fixed
FROM result_changes
WHERE old_status <> '' AND at >= sqlc.arg(since)::timestamptz;

-- name: ListChecksOverview :many
SELECT c.id, c.title, c.category, c.app, c.iso27002,
       coalesce(min(CASE r.severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 3 ELSE 4 END), 4)::int AS sev_rank,
       (count(r.asset_id) FILTER (WHERE r.status = 'Fail'))::int AS failing,
       (count(r.asset_id) FILTER (WHERE r.status = 'Pass'))::int AS passing,
       (count(r.asset_id) FILTER (WHERE r.status = 'Error'))::int AS errors
FROM checks c
LEFT JOIN asset_results r ON r.check_id = c.id
WHERE (sqlc.arg(q)::text = '' OR c.id ILIKE '%' || sqlc.arg(q)::text || '%' OR c.title ILIKE '%' || sqlc.arg(q)::text || '%' OR c.category ILIKE '%' || sqlc.arg(q)::text || '%')
GROUP BY c.id
HAVING count(r.asset_id) > 0 OR sqlc.arg(q)::text <> ''
ORDER BY failing DESC, sev_rank, c.id;

-- name: GetCheck :one
SELECT * FROM checks WHERE id = $1;

-- name: CheckTrend :many
SELECT day, pass, fail, error FROM check_daily WHERE check_id = sqlc.arg(check_id) AND day >= sqlc.arg(since)::date ORDER BY day;

-- name: CheckAssets :many
SELECT r.asset_id, a.display_name, a.fqdn, a.os, r.status, r.severity, r.message, r.since
FROM asset_results r
JOIN assets a ON a.id = r.asset_id
WHERE r.check_id = sqlc.arg(check_id) AND (sqlc.arg(status)::text = '' OR r.status = sqlc.arg(status)::text)
ORDER BY r.since DESC, a.display_name;

-- name: CheckChanges :many
SELECT ch.at, ch.old_status, ch.new_status, ch.asset_id, a.display_name
FROM result_changes ch
JOIN assets a ON a.id = ch.asset_id
WHERE ch.check_id = sqlc.arg(check_id) AND ch.old_status <> ''
ORDER BY ch.at DESC, ch.id DESC
LIMIT sqlc.arg(lim);

-- name: GetControl :one
SELECT * FROM controls WHERE id = $1;

-- name: ControlTrend :many
SELECT day, assets_compliant, assets_failing, failed_checks FROM control_daily
WHERE control_id = sqlc.arg(control_id) AND day >= sqlc.arg(since)::date ORDER BY day;

-- name: ControlChecks :many
SELECT c.id, c.title, c.category,
       coalesce(min(CASE r.severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 WHEN 'Low' THEN 3 ELSE 4 END), 4)::int AS sev_rank,
       (count(r.asset_id) FILTER (WHERE r.status = 'Fail'))::int AS failing,
       (count(r.asset_id) FILTER (WHERE r.status = 'Pass'))::int AS passing
FROM checks c
LEFT JOIN asset_results r ON r.check_id = c.id
WHERE sqlc.arg(control_id)::text = ANY (c.iso27002)
GROUP BY c.id
ORDER BY failing DESC, sev_rank, c.id;

-- name: AssetTrend :many
SELECT day, weighted_score, score, pass, fail, fail_critical, fail_high, fail_medium, fail_low
FROM asset_daily WHERE asset_id = sqlc.arg(asset_id) AND day >= sqlc.arg(since)::date ORDER BY day;

-- name: AssetChanges :many
SELECT ch.at, ch.old_status, ch.new_status, ch.check_id, coalesce(c.title, '')::text AS title, coalesce(r.severity, '')::text AS severity
FROM result_changes ch
LEFT JOIN checks c ON c.id = ch.check_id
LEFT JOIN asset_results r ON r.asset_id = ch.asset_id AND r.check_id = ch.check_id
WHERE ch.asset_id = sqlc.arg(asset_id) AND ch.old_status <> ''
ORDER BY ch.at DESC, ch.id DESC
LIMIT sqlc.arg(lim);

-- Vulnerabilities (milestone 4).

-- name: AssetsForVulnMatch :many
-- Every asset with what its findings depend on: the latest SBOM and, for Windows, the build.
SELECT a.id, a.kind, a.family, a.os, a.os_build, a.vuln_match_key,
       coalesce((SELECT max(s.id) FROM sboms s WHERE s.asset_id = a.id), 0)::bigint AS sbom_id
FROM assets a
ORDER BY a.id;

-- name: GetSBOMRaw :one
SELECT raw_gz FROM sboms WHERE id = $1;

-- name: UpsertVulnerabilities :exec
INSERT INTO vulnerabilities (id, severity, cvss, epss, epss_percentile, kev, kev_added, kev_due, kev_ransomware, description, url, updated_at)
SELECT t.id, t.severity, nullif(t.cvss, -1), nullif(t.epss, -1), nullif(t.epss_pct, -1), t.kev,
       nullif(t.kev_added, '')::date, nullif(t.kev_due, '')::date, t.kev_ransomware, t.description, t.url, now()
FROM (SELECT unnest(@ids::text[]) AS id,
             unnest(@severities::text[]) AS severity,
             unnest(@cvss::float8[]) AS cvss,
             unnest(@epss::float8[]) AS epss,
             unnest(@epss_pcts::float8[]) AS epss_pct,
             unnest(@kevs::bool[]) AS kev,
             unnest(@kev_addeds::text[]) AS kev_added,
             unnest(@kev_dues::text[]) AS kev_due,
             unnest(@kev_ransomwares::bool[]) AS kev_ransomware,
             unnest(@descriptions::text[]) AS description,
             unnest(@urls::text[]) AS url) AS t
ON CONFLICT (id) DO UPDATE SET
    severity = excluded.severity, cvss = excluded.cvss, epss = excluded.epss, epss_percentile = excluded.epss_percentile,
    kev = excluded.kev, kev_added = excluded.kev_added, kev_due = excluded.kev_due, kev_ransomware = excluded.kev_ransomware,
    description = excluded.description, url = excluded.url, updated_at = now();

-- name: GetAssetVulnFirstSeen :many
SELECT vuln_id, package, version, first_seen FROM asset_vulns WHERE asset_id = $1;

-- name: DeleteAssetVulns :exec
DELETE FROM asset_vulns WHERE asset_id = $1;

-- name: InsertAssetVulns :copyfrom
INSERT INTO asset_vulns (asset_id, vuln_id, package, version, fixed_in, source, confidence, matched_by, first_seen)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9);

-- name: SetAssetVulnMatch :exec
UPDATE assets SET vuln_match_key = $2, vuln_matched_at = now() WHERE id = $1;

-- name: DeleteMSRCFixes :exec
DELETE FROM msrc_fixes;

-- name: InsertMSRCFixes :copyfrom
INSERT INTO msrc_fixes (cve, build, fixed_revision, kb, severity, cvss, title, month)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8);

-- name: MSRCFixesForBuild :many
SELECT cve, fixed_revision, kb, severity, cvss, title FROM msrc_fixes
WHERE build = $1 AND fixed_revision > $2
ORDER BY cve;

-- name: CountMSRCFixes :one
SELECT count(*)::int FROM msrc_fixes;

-- name: UpsertVulnFeed :exec
INSERT INTO vuln_feeds (name, version, built_at, updated_at, error) VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (name) DO UPDATE SET
    version = CASE WHEN excluded.error = '' THEN excluded.version ELSE vuln_feeds.version END,
    built_at = CASE WHEN excluded.error = '' THEN excluded.built_at ELSE vuln_feeds.built_at END,
    updated_at = CASE WHEN excluded.error = '' THEN excluded.updated_at ELSE vuln_feeds.updated_at END,
    error = excluded.error;

-- name: ListVulnFeeds :many
SELECT * FROM vuln_feeds ORDER BY name;

-- name: DeleteUnusedVulnerabilities :execrows
DELETE FROM vulnerabilities v WHERE NOT EXISTS (SELECT 1 FROM asset_vulns a WHERE a.vuln_id = v.id);

-- name: ListVulnerabilities :many
-- Vulnerabilities on at least one asset, known exploited first.
SELECT v.id, v.severity, v.cvss, v.epss, v.kev, v.kev_due, v.kev_ransomware, v.description,
       count(DISTINCT av.asset_id)::int AS assets,
       string_agg(DISTINCT av.package, ', ')::text AS packages,
       bool_and(av.confidence = 'uncertain') AS uncertain
FROM vulnerabilities v
JOIN asset_vulns av ON av.vuln_id = v.id
WHERE (sqlc.arg(q)::text = '' OR v.id ILIKE '%' || sqlc.arg(q)::text || '%' OR av.package ILIKE '%' || sqlc.arg(q)::text || '%')
  AND (NOT sqlc.arg(kev_only)::bool OR v.kev)
  AND (NOT sqlc.arg(exact_only)::bool OR av.confidence = 'exact')
GROUP BY v.id
ORDER BY v.kev DESC, coalesce(v.cvss, 0) DESC, coalesce(v.epss, 0) DESC, v.id
LIMIT sqlc.arg(lim);

-- name: GetVulnerability :one
SELECT * FROM vulnerabilities WHERE id = $1;

-- name: VulnerabilityAssets :many
SELECT av.asset_id, a.display_name, a.fqdn, a.os, av.package, av.version, av.fixed_in, av.source, av.confidence, av.matched_by, av.first_seen
FROM asset_vulns av
JOIN assets a ON a.id = av.asset_id
WHERE av.vuln_id = $1
ORDER BY a.display_name, av.package;

-- name: AssetVulnerabilities :many
SELECT av.vuln_id, av.package, av.version, av.fixed_in, av.source, av.confidence, av.matched_by, av.first_seen,
       v.severity, v.cvss, v.epss, v.kev, v.kev_due, v.kev_ransomware
FROM asset_vulns av
JOIN vulnerabilities v ON v.id = av.vuln_id
WHERE av.asset_id = sqlc.arg(asset_id) AND (NOT sqlc.arg(exact_only)::bool OR av.confidence = 'exact')
ORDER BY v.kev DESC, coalesce(v.cvss, 0) DESC, coalesce(v.epss, 0) DESC, av.vuln_id, av.package;

-- name: AssetVulnCounts :one
SELECT (count(DISTINCT av.vuln_id))::int AS total,
       (count(DISTINCT av.vuln_id) FILTER (WHERE v.kev))::int AS kev,
       (count(DISTINCT av.vuln_id) FILTER (WHERE v.cvss >= 9 OR (v.cvss IS NULL AND v.severity = 'Critical')))::int AS critical,
       (count(DISTINCT av.vuln_id) FILTER (WHERE av.confidence = 'uncertain'))::int AS uncertain
FROM asset_vulns av
JOIN vulnerabilities v ON v.id = av.vuln_id
WHERE av.asset_id = $1;

-- name: FleetVulnCounts :one
SELECT (count(DISTINCT av.vuln_id))::int AS vulns,
       (count(DISTINCT av.vuln_id) FILTER (WHERE v.kev))::int AS kev_vulns,
       (count(DISTINCT av.asset_id) FILTER (WHERE v.kev))::int AS assets_with_kev,
       (count(DISTINCT av.asset_id) FILTER (WHERE v.cvss >= 9 OR (v.cvss IS NULL AND v.severity = 'Critical')))::int AS assets_with_critical
FROM asset_vulns av
JOIN vulnerabilities v ON v.id = av.vuln_id
WHERE av.confidence = 'exact';

-- Priority, tags and risk acceptance (milestone 5).

-- name: PriorityAssets :many
SELECT a.id, a.kind, a.criticality, a.exposure,
       coalesce((SELECT array_agg(t.tag ORDER BY t.tag) FROM asset_tags t WHERE t.asset_id = a.id), '{}')::text[] AS tags
FROM assets a
ORDER BY a.id;

-- name: PriorityVulns :many
-- Exact findings that are not covered by an active risk acceptance, one row per asset and vulnerability.
SELECT DISTINCT av.asset_id, v.id, v.cvss, v.severity, v.epss, v.kev
FROM asset_vulns av
JOIN vulnerabilities v ON v.id = av.vuln_id
WHERE av.confidence = 'exact'
  AND NOT EXISTS (SELECT 1 FROM risk_acceptances ra
                  WHERE ra.kind = 'vuln' AND ra.ref = av.vuln_id AND (ra.asset_id IS NULL OR ra.asset_id = av.asset_id)
                    AND ra.revoked_at IS NULL AND ra.expires_on >= current_date);

-- name: PriorityChecks :many
-- Failing checks that are not covered by an active risk acceptance.
SELECT ar.asset_id, ar.check_id, ar.severity
FROM asset_results ar
WHERE ar.status = 'Fail'
  AND NOT EXISTS (SELECT 1 FROM risk_acceptances ra
                  WHERE ra.kind = 'check' AND ra.ref = ar.check_id AND (ra.asset_id IS NULL OR ra.asset_id = ar.asset_id)
                    AND ra.revoked_at IS NULL AND ra.expires_on >= current_date);

-- name: UpdateAssetPriorities :exec
UPDATE assets a SET risk_score = t.score, bucket = t.bucket, risk_reason = t.reason, priority_at = now()
FROM (SELECT unnest(@ids::bigint[]) AS id, unnest(@scores::float8[]) AS score,
             unnest(@buckets::text[]) AS bucket, unnest(@reasons::text[]) AS reason) AS t
WHERE a.id = t.id
  AND (a.risk_score <> t.score OR a.bucket <> t.bucket OR a.risk_reason <> t.reason OR a.priority_at IS NULL);

-- name: GetSetting :one
SELECT value FROM settings WHERE key = $1;

-- name: SetSetting :exec
INSERT INTO settings (key, value, updated_by, updated_at) VALUES ($1, $2, $3, now())
ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, updated_at = now();

-- name: UpdateAssetProperties :exec
UPDATE assets SET criticality = $2, exposure = $3, owner = $4, notes = $5, updated_at = now() WHERE id = $1;

-- name: ListAssetTags :many
SELECT tag FROM asset_tags WHERE asset_id = $1 ORDER BY tag;

-- name: DeleteAssetTags :exec
DELETE FROM asset_tags WHERE asset_id = $1;

-- name: AddAssetTags :exec
INSERT INTO asset_tags (asset_id, tag) SELECT $1, unnest(@tags::text[]) ON CONFLICT DO NOTHING;

-- name: TagCounts :many
SELECT tag, count(*)::int AS assets FROM asset_tags GROUP BY tag ORDER BY tag;

-- name: PriorityList :many
-- Machines by priority, for the priority page and the Ansible inventory.
SELECT a.id, a.kind, a.display_name, a.fqdn, a.os, a.family, a.criticality, a.exposure, a.owner,
       a.risk_score, a.bucket, a.risk_reason, a.last_scan_at,
       coalesce((SELECT array_agg(t.tag ORDER BY t.tag) FROM asset_tags t WHERE t.asset_id = a.id), '{}')::text[] AS tags
FROM assets a
WHERE (sqlc.arg(bucket)::text = '' OR a.bucket = sqlc.arg(bucket)::text)
  AND (sqlc.arg(tag)::text = '' OR EXISTS (SELECT 1 FROM asset_tags t WHERE t.asset_id = a.id AND t.tag = sqlc.arg(tag)::text))
  AND (sqlc.arg(family)::text = '' OR lower(a.family) = lower(sqlc.arg(family)::text))
  AND (NOT sqlc.arg(hosts_only)::bool OR a.kind = 'host')
  AND (sqlc.arg(q)::text = '' OR a.display_name ILIKE '%' || sqlc.arg(q)::text || '%' OR a.fqdn ILIKE '%' || sqlc.arg(q)::text || '%' OR a.os ILIKE '%' || sqlc.arg(q)::text || '%')
ORDER BY a.risk_score DESC, a.display_name;

-- name: BucketCounts :many
SELECT bucket, count(*)::int AS assets FROM assets WHERE kind = 'host' GROUP BY bucket;

-- name: CreateRiskAcceptance :one
INSERT INTO risk_acceptances (kind, ref, asset_id, reason, expires_on, created_by)
VALUES ($1, $2, $3, $4, $5, $6) RETURNING id;

-- name: RevokeRiskAcceptance :one
UPDATE risk_acceptances SET revoked_by = $2, revoked_at = now() WHERE id = $1 AND revoked_at IS NULL
RETURNING kind, ref, asset_id;

-- name: ListRiskAcceptances :many
-- Active acceptances first, then expired and revoked ones.
SELECT ra.*, coalesce(a.display_name, '')::text AS asset_name,
       coalesce(ra.revoked_at IS NULL AND ra.expires_on >= current_date, false)::bool AS active
FROM risk_acceptances ra
LEFT JOIN assets a ON a.id = ra.asset_id
WHERE (sqlc.arg(kind)::text = '' OR ra.kind = sqlc.arg(kind)::text)
  AND (sqlc.arg(ref)::text = '' OR ra.ref = sqlc.arg(ref)::text)
ORDER BY (ra.revoked_at IS NULL AND ra.expires_on >= current_date) DESC, ra.expires_on, ra.id DESC
LIMIT sqlc.arg(lim);

-- name: ListAuditFiltered :many
SELECT * FROM audit_log
WHERE (sqlc.arg(q)::text = '' OR actor ILIKE '%' || sqlc.arg(q)::text || '%' OR action ILIKE '%' || sqlc.arg(q)::text || '%'
       OR target ILIKE '%' || sqlc.arg(q)::text || '%' OR detail ILIKE '%' || sqlc.arg(q)::text || '%')
  AND (sqlc.arg(before)::bigint = 0 OR id < sqlc.arg(before)::bigint)
ORDER BY id DESC
LIMIT sqlc.arg(lim);

-- Inventory mode and alerts (milestone 6).

-- name: UpsertDirectoryAsset :one
-- A machine from the directory: matched by FQDN, created when unknown. Returns the asset id and whether it is new.
WITH found AS (
    UPDATE assets SET dir_source = @source, dir_dn = @dn, dir_os = @os, dir_enabled = @enabled,
                      dir_last_logon = @last_logon, dir_seen_at = @seen_at,
                      os = CASE WHEN os = '' THEN @os ELSE os END,
                      domain = CASE WHEN domain = '' THEN @domain ELSE domain END
    WHERE id = (SELECT x.id FROM assets x WHERE x.fqdn = @fqdn AND x.kind = 'host' ORDER BY x.id LIMIT 1)
    RETURNING id
), created AS (
    INSERT INTO assets (kind, fqdn, display_name, os, domain, dir_source, dir_dn, dir_os, dir_enabled, dir_last_logon, dir_seen_at)
    SELECT 'host', @fqdn, @name, @os, @domain, @source, @dn, @os, @enabled, @last_logon, @seen_at
    WHERE NOT EXISTS (SELECT 1 FROM found)
    RETURNING id
)
SELECT id, false AS created FROM found
UNION ALL
SELECT id, true AS created FROM created;

-- name: InventoryCounts :one
SELECT (count(*) FILTER (WHERE kind = 'host'))::int AS hosts,
       (count(*) FILTER (WHERE kind = 'host' AND last_scan_at IS NULL))::int AS never_scanned,
       (count(*) FILTER (WHERE kind = 'host' AND last_scan_at < sqlc.arg(silent_before)::timestamptz))::int AS silent,
       (count(*) FILTER (WHERE kind = 'host' AND dir_source <> '' AND NOT dir_enabled))::int AS disabled,
       (count(*) FILTER (WHERE kind = 'host' AND dir_source = '' AND last_scan_at IS NOT NULL))::int AS not_in_directory,
       (count(*) FILTER (WHERE kind = 'host' AND dir_source <> '' AND dir_seen_at < sqlc.arg(gone_before)::timestamptz))::int AS gone,
       (count(*) FILTER (WHERE kind = 'tenant'))::int AS tenants
FROM assets;

-- name: InventoryList :many
-- view: never (never scanned), silent (no scan since silent_before), disabled (disabled in the directory),
-- unlisted (scanned but not in the directory), gone (no longer listed by the directory).
SELECT id, display_name, fqdn, os, dir_os, dir_source, dir_enabled, dir_last_logon, dir_seen_at, first_seen, last_scan_at
FROM assets
WHERE kind = 'host' AND CASE sqlc.arg(view)::text
    WHEN 'never'    THEN last_scan_at IS NULL
    WHEN 'silent'   THEN last_scan_at < sqlc.arg(silent_before)::timestamptz
    WHEN 'disabled' THEN dir_source <> '' AND NOT dir_enabled
    WHEN 'unlisted' THEN dir_source = '' AND last_scan_at IS NOT NULL
    WHEN 'gone'     THEN dir_source <> '' AND dir_seen_at < sqlc.arg(gone_before)::timestamptz
    ELSE true END
ORDER BY last_scan_at NULLS FIRST, display_name
LIMIT 5000;

-- name: CreateWebhook :one
INSERT INTO webhooks (name, url, kind, on_kev, on_silent, silent_days, created_by) VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id;

-- name: DeleteWebhook :exec
DELETE FROM webhooks WHERE id = $1;

-- name: ListWebhooks :many
SELECT * FROM webhooks ORDER BY id;

-- name: GetWebhook :one
SELECT * FROM webhooks WHERE id = $1;

-- name: SetWebhookResult :exec
UPDATE webhooks SET last_sent_at = CASE WHEN sqlc.arg(error)::text = '' THEN now() ELSE last_sent_at END, last_error = sqlc.arg(error)::text
WHERE id = sqlc.arg(id);

-- name: KEVFindings :many
-- Known exploited vulnerabilities on machines (exact matches), not covered by an active risk acceptance.
SELECT av.asset_id, a.display_name, av.vuln_id, av.package, coalesce(v.kev_due, '0001-01-01'::date)::date AS kev_due, v.kev_ransomware
FROM asset_vulns av
JOIN vulnerabilities v ON v.id = av.vuln_id AND v.kev
JOIN assets a ON a.id = av.asset_id
WHERE av.confidence = 'exact'
  AND NOT EXISTS (SELECT 1 FROM risk_acceptances ra
                  WHERE ra.kind = 'vuln' AND ra.ref = av.vuln_id AND (ra.asset_id IS NULL OR ra.asset_id = av.asset_id)
                    AND ra.revoked_at IS NULL AND ra.expires_on >= current_date)
ORDER BY a.display_name, av.vuln_id;

-- name: SilentAssets :many
SELECT id, display_name, last_scan_at FROM assets
WHERE kind = 'host' AND last_scan_at < sqlc.arg(before)::timestamptz
ORDER BY last_scan_at;

-- name: WebhookSentKeys :many
SELECT key FROM webhook_sent WHERE webhook_id = $1;

-- name: AddWebhookSent :exec
INSERT INTO webhook_sent (webhook_id, key) SELECT $1, unnest(@keys::text[]) ON CONFLICT DO NOTHING;

-- name: DeleteOldWebhookSent :exec
DELETE FROM webhook_sent WHERE sent_at < $1;

-- name: ListAssetsByKind :many
SELECT a.id, a.kind, a.display_name, a.fqdn, a.os, a.family, a.platform, a.last_scan_at, a.dir_source,
       s.score, s.weighted_score, s.fail_critical, s.fail_high, s.fail_medium, s.fail_low
FROM assets a
LEFT JOIN scans s ON s.id = a.last_scan_id
WHERE (sqlc.arg(kind)::text = '' OR a.kind = sqlc.arg(kind)::text)
  AND (sqlc.arg(q)::text = '' OR a.display_name ILIKE '%' || sqlc.arg(q)::text || '%' OR a.fqdn ILIKE '%' || sqlc.arg(q)::text || '%' OR a.os ILIKE '%' || sqlc.arg(q)::text || '%')
ORDER BY coalesce(s.fail_critical, 0) DESC, coalesce(s.fail_high, 0) DESC, a.display_name;

-- name: LatestDirectorySeen :one
SELECT coalesce(max(dir_seen_at), '0001-01-01'::timestamptz)::timestamptz FROM assets WHERE dir_source <> '';

-- Breakdowns behind the charts.

-- name: ScoreDistribution :many
-- Assets per ten points of weighted score: bin 0 is 0-9, bin 9 is 90-100.
SELECT least(floor(s.weighted_score / 10), 9)::int AS bin, count(*)::int AS assets
FROM assets a
JOIN scans s ON s.id = a.last_scan_id
WHERE s.weighted_score IS NOT NULL
GROUP BY 1 ORDER BY 1;

-- name: PlatformScores :many
-- Average score per operating system family; tenants are a group of their own.
SELECT (CASE WHEN a.kind = 'tenant' THEN 'Tenants' WHEN a.family = '' THEN 'Other' ELSE a.family END)::text AS platform,
       count(*)::int AS assets, avg(s.weighted_score)::float8 AS avg_weighted_score,
       (count(*) FILTER (WHERE s.fail_critical > 0))::int AS assets_with_critical
FROM assets a
JOIN scans s ON s.id = a.last_scan_id
WHERE s.weighted_score IS NOT NULL
GROUP BY 1 ORDER BY 2 DESC, 1;

-- name: ChangesByPeriod :many
-- New failures and fixes per day, week or month (UTC), not counting the first scan of an asset.
SELECT date_trunc(sqlc.arg(unit)::text, at AT TIME ZONE 'UTC')::date AS period,
       (count(*) FILTER (WHERE new_status = 'Fail' AND old_status <> 'Fail'))::int AS new_failures,
       (count(*) FILTER (WHERE old_status = 'Fail' AND new_status = 'Pass'))::int AS fixed
FROM result_changes
WHERE old_status <> '' AND at >= sqlc.arg(since)::timestamptz
GROUP BY 1 ORDER BY 1;

-- name: VulnSeverityCounts :many
-- Vulnerabilities (exact matches) per severity.
SELECT v.severity, count(*)::int AS vulns, (count(*) FILTER (WHERE v.kev))::int AS kev
FROM vulnerabilities v
WHERE EXISTS (SELECT 1 FROM asset_vulns av WHERE av.vuln_id = v.id AND av.confidence = 'exact')
GROUP BY v.severity;

-- name: VulnAges :one
-- How long the open findings (exact matches, one per machine and vulnerability) have been known.
SELECT (count(*) FILTER (WHERE f.seen >= now() - interval '7 days'))::int AS week,
       (count(*) FILTER (WHERE f.seen < now() - interval '7 days' AND f.seen >= now() - interval '30 days'))::int AS month,
       (count(*) FILTER (WHERE f.seen < now() - interval '30 days' AND f.seen >= now() - interval '90 days'))::int AS quarter,
       (count(*) FILTER (WHERE f.seen < now() - interval '90 days'))::int AS older
FROM (SELECT min(first_seen) AS seen FROM asset_vulns WHERE confidence = 'exact' GROUP BY asset_id, vuln_id) f;
