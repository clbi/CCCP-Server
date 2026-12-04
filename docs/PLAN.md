# CCCP Server – plan

The decisions behind CCCP Server, agreed in December 2026. Read this before changing the design; record a
change of direction in `docs/adr/`.

## What it is for

CCCP Server is the central place for the results of [WinCompliance / CCCP](https://github.com/clbi/ComplianceCheckerCrossPlatform-CCCP)
scans. It:

1. keeps the **history** of every computer and tenant: trends per machine, check and ISO 27002 control;
2. shows it in a **web interface** for several people;
3. is the **source of truth** for which machines exist and which to **patch first**, and gives lists of them
   to tools such as **Ansible**.

## Decisions

| Area | Decision |
|---|---|
| Tenancy | One installation per customer. No multi-tenancy. |
| Hosting | One slim Go binary in a distroless container. On-prem with Docker + Postgres; in the cloud the same container (Fly.io, Cloud Run …) with Supabase as the Postgres. No Vercel: its upload size limit and lack of background jobs do not fit. |
| Scale | Up to a few thousand machines, one scan per day each. |
| Retention | Configurable. Defaults: scans and status changes 13 months (`CCCP_RETENTION_DAYS=395`), raw reports 30 days (`CCCP_RAW_RETENTION_DAYS`). The latest scan and SBOM of each asset are always kept. Daily aggregates for trend charts: 3 years (`CCCP_AGGREGATE_RETENTION_DAYS=1095`). |
| Ingestion | Both: clients upload over HTTPS, and the server imports from the existing file share (read-only). Scan reports and SBOMs (CycloneDX 1.4–1.6, SPDX 2.x, from WinCompliance or other tools such as Syft/Trivy). |
| Client auth | A shared enrollment token; each machine then gets its own upload key that can be revoked. |
| Machine identity | The client adds a stable id (SMBIOS UUID / `/etc/machine-id`) as `Host.MachineId`. Match on machine id first, FQDN second. A machine first seen without an id claims it when it first sends one. |
| Inventory mode | A switch (`CCCP_INVENTORY`). On: import machines from AD, show machines that never reported. Custom fields per machine (criticality, exposure, tags, owner) exist either way. |
| Vulnerabilities | In v1. Grype as a Go library (Linux packages by purl; Windows/macOS programs by guessed CPE, flagged "uncertain"); Microsoft MSRC for Windows OS builds; CISA KEV and EPSS for prioritising. Nightly feed download, plus an offline bundle import for isolated networks. |
| Priority | Risk score from KEV, EPSS, CVSS, check severity and end-of-life software, weighted by machine criticality and exposure, into four buckets: Patch now / High / Medium / Low. Weights adjustable. Rule: a machine tagged `internet-facing` or `critical` with any KEV vulnerability or CVSS ≥ 9 is always *Patch now*; anything else on it moves up one bucket. Free tags become Ansible groups. |
| Risk acceptance | Accept a vulnerability or check for a machine or group, with reason and end date. Everything is written to the audit log. |
| Ansible | Both a dynamic inventory URL (groups per bucket, OS and tag) and downloadable INI/YAML/CSV files from a saved filter. |
| Tenants | Microsoft 365 / Entra ID / Azure scans are assets of kind `tenant`: history and checks, no CVE matching. |
| Alerts | Webhooks that work with Slack and Mattermost (new KEV hit, machine silent for N days). E-mail later. |
| Web UI | Server-rendered (templ + htmx), embedded in the binary. English only. |
| Sign-in | Generic OIDC that works with Entra ID and Keycloak, plus a local admin account as fallback. Two roles, admin and reader, mapped from a configurable group/role claim. |
| Tech | Go 1.27, pgx + sqlc, goose migrations embedded in the binary, standard library router, templ + htmx. Background jobs in-process with Postgres advisory locks. Image on GHCR via GitHub Actions; `docker-compose.yml` with Postgres. |
| Licence | AGPL-3.0. |

## Data model notes

- History of check results is stored as **status changes** (`result_changes`) plus the **current state**
  per asset (`asset_results`), not a copy of every result of every scan. 2,000 machines × ~500 checks × 395
  days would otherwise be ~400 million rows.
- Each scan keeps its summary forever-ish (scan retention) and its raw report (~60 KB gzip) for the shorter
  raw retention, so reports can be re-read when the parser learns new fields.
- A report older than the asset's latest scan (a late file import) goes into history only.
- Trends use daily aggregates (UTC days): `asset_daily` (the last scan of each machine per day, rebuilt from
  `scans`, so it covers late imports and the time before an upgrade), and `fleet_daily`, `check_daily` and
  `control_daily`, rewritten for the current day every 15 minutes from the current state. A machine complies
  with an ISO control when every check of the control passes on it, and fails it when at least one fails.

## Milestones

1. **Foundation** – Go skeleton, Postgres, OIDC + local admin, enrollment and machine keys, upload API,
   file share import, retention, asset list and asset page. *(done)*
2. **Client** (other repository) – stable machine id, `upload` command and enrollment, SBOM upload. *(done)*
3. **History and dashboards** – trends per machine, check and ISO control; daily aggregates. *(done)*
4. **SBOM and CVE** – Grype, MSRC, KEV/EPSS, offline bundle. *(done)*
5. **Priority** – tags, criticality, exposure, buckets, risk acceptance, audit log UI, Ansible export. *(done; end-of-life software is not scored yet: no data source)*
6. **Inventory mode and alerts** – AD import, never-scanned list, webhooks (Slack/Mattermost). *(done)*

## API (v1)

| Call | Auth | Body | Answer |
|---|---|---|---|
| `POST /api/v1/enroll` | `Authorization: Bearer <enrollment token>` | `{"machineId", "computerName", "domain", "kind"}` | `201 {"assetId", "key"}` |
| `POST /api/v1/reports` | `Authorization: Bearer <machine key>` | scan report or SBOM JSON, optionally `Content-Encoding: gzip` | `201` stored, `200` duplicate, `400` not a report, `403` report from another machine, `413` too large |
| `GET /healthz` | none | | `200 ok` when the database answers |
