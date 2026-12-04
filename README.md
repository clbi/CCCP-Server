# CCCP-Server

Central server for [ComplianceCheckerCrossPlatform (CCCP / WinCompliance)](https://github.com/clbi/ComplianceCheckerCrossPlatform-CCCP):
collects scan reports and SBOMs from computers and Microsoft 365/Entra/Azure tenants, keeps their history and
shows it in a web interface with dashboards and trends. Coming milestones match installed software against known vulnerabilities, tell you
which machines to patch first and hand those lists to Ansible. See [docs/PLAN.md](docs/PLAN.md).

One slim Go binary in a distroless container; the only dependency is PostgreSQL (your own, or Supabase).

## Run it

```sh
cp .env.example .env      # fill in POSTGRES_PASSWORD, CCCP_ENROLLMENT_TOKEN and CCCP_ADMIN_PASSWORD (or OIDC)
docker compose up -d
```

Open http://localhost:8080 and sign in. All settings are `CCCP_*` environment variables, documented in
[.env.example](.env.example).

### Sign-in

- **Entra ID**: register an app with redirect URI `<CCCP_BASE_URL>/auth/callback`, add the *groups* claim (or
  app roles), and set `CCCP_OIDC_ISSUER=https://login.microsoftonline.com/<tenant-id>/v2.0`,
  `CCCP_OIDC_ROLE_CLAIM=groups` and the group object ids in `CCCP_OIDC_ADMIN_VALUES` / `CCCP_OIDC_READER_VALUES`.
- **Keycloak**: create a confidential client with the same redirect URI and set
  `CCCP_OIDC_ISSUER=https://<host>/realms/<realm>`, `CCCP_OIDC_ROLE_CLAIM=realm_access.roles` and the role names.
- The local admin (`CCCP_ADMIN_USER` / `CCCP_ADMIN_PASSWORD`) is the fallback; leave the password empty to
  turn it off.

## Send results to it

**Upload**: the client sends its reports and SBOMs itself (see the client's
[docs/CCCP-SERVER.md](https://github.com/clbi/ComplianceCheckerCrossPlatform-CCCP/blob/main/docs/CCCP-SERVER.md)):

```sh
pwsh -File .\wincompliance.ps1 scan --server https://cccp.example.com --enrollment-token $token --sbom
sudo sh unix/wincompliance.sh scan --server https://cccp.example.com --enrollment-token "$TOKEN" --sbom
```

The token is only needed the first time; each machine then uses its own key, which an administrator can revoke
on the machine's page. The API is described in [docs/PLAN.md](docs/PLAN.md#api-v1).

**File share import**: point `CCCP_IMPORT_DIR` at the folder scheduled self-scans already deliver to
(`\\srv\WinCompliance$\results`, mounted on the Docker host). New and changed `*.json` reports and SBOMs are
imported every `CCCP_IMPORT_INTERVAL`; the folder is never written to.

## What you see

- **Dashboard**: machines, how many reported in the last week, average score, machines with critical and
  high failures, new failures and fixes in the last 7 days, trend charts (30 days to 3 years), the most failed
  checks and the ISO 27002 controls with most failing machines, each compared with 30 days ago.
- **Assets**: every machine and tenant with its checks, applications, SBOM, score trend, status changes and scan
  history.
- **Checks**: every check with how many machines pass and fail it, its trend and the machines failing it.
- **Controls**: every ISO/IEC 27002:2022 control assessed by checks, with compliant and failing machines over time.
- **Vulnerabilities**: known CVEs on the machines, known exploited ones (CISA KEV) first, with CVSS and EPSS, the
  machines and packages affected and the version that fixes them. Each machine has a Vulnerabilities tab.

Trends come from daily aggregates that are kept for 3 years (`CCCP_AGGREGATE_RETENTION_DAYS`), longer than
scans and status changes (13 months, `CCCP_RETENTION_DAYS`). Per-machine trends are built from stored scans, so
they also cover the time before an upgrade; estate, check and control trends start when the server first runs
with them.

## Vulnerabilities

The server matches every machine against two sources:

- **SBOM packages** with [Grype](https://github.com/anchore/grype), built into the server. Linux packages carry
  a package URL and their distribution, so the match uses the distribution's own advisories. Windows and macOS
  programs have only a name, version and publisher; the server guesses their CPE name and the match is marked
  **uncertain** (hidden unless asked for). Grype's database also carries CISA KEV and EPSS.
- **Windows builds** with Microsoft's monthly security updates: a CVE applies when the machine's build revision
  (UBR, for example `22631.6000`) is older than the revision that fixes it.

The data is downloaded every night (`CCCP_VULN_UPDATE_INTERVAL`) into `CCCP_DATA_DIR` (about 1 GB, a volume in
docker-compose). Machines are matched again when their SBOM or Windows build changes, or when the data does.

**Isolated networks**: set `CCCP_VULN_OFFLINE=true`. On a computer with internet access, make a bundle, carry
it over and import it (the running server picks it up within minutes):

```sh
cccp-server vuln-bundle create cccp-vulns.tar.zst          # or: docker run --rm -v $PWD:/out ghcr.io/clbi/cccp-server vuln-bundle create /out/cccp-vulns.tar.zst
docker compose cp cccp-vulns.tar.zst cccp:/var/lib/cccp/
docker compose exec cccp /cccp-server vuln-bundle import /var/lib/cccp/cccp-vulns.tar.zst
```

## Develop

Needs Go 1.27 and a PostgreSQL to test against.

```sh
export CCCP_TEST_DATABASE_URL=postgres://user:pass@localhost:5432/cccp_test
go test ./...
sqlc generate                         # after changing internal/db/queries or migrations
(cd internal/web && templ generate)   # after changing .templ files
```

## Licence

GNU Affero General Public License v3.0 (see [LICENSE](LICENSE)).
