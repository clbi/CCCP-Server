# CCCP-Server

**Know where every machine stands, and what to fix first.**

CCCP-Server is the central server for [ComplianceCheckerCrossPlatform (CCCP / WinCompliance)](https://github.com/clbi/ComplianceCheckerCrossPlatform-CCCP).
Every Windows, Linux and macOS computer and every Microsoft 365, Entra ID and Azure tenant reports in, and you
get one place that answers the questions security and IT keep getting asked:

- **How secure are we, and is it getting better?** A score for every machine and for the whole estate, with
  trends over three years and the checks and ISO/IEC 27002 controls that fail most often.
- **Which vulnerabilities do we actually have?** Installed software and Windows builds are matched against known
  CVEs, with exploited-in-the-wild (CISA KEV) and the probability of exploitation (EPSS) shown first.
- **What do we patch first?** Every machine lands in a bucket, *Patch now*, *High*, *Medium* or *Low*, with the
  reason spelled out. Internet-facing and business-critical machines go first.
- **Which machines are we missing?** Compare with Active Directory to find machines that never reported or went
  quiet.
- **How do we act on it?** Ready-made Ansible inventories per bucket, OS and tag, and alerts in Slack or
  Mattermost.

It runs where your data should stay: one slim Go binary in a distroless container, with PostgreSQL (your own, or
Supabase) as the only dependency. It has no agents of its own, no cloud service and no per-device licence, and it
is open source under AGPL-3.0.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/dashboard-dark.png">
  <img src="docs/screenshots/dashboard.png" alt="Dashboard: security score, what to patch first, failing checks by severity and trends">
</picture>

<table>
<tr>
<td width="50%"><a href="docs/screenshots/priority.png"><img src="docs/screenshots/priority.png" alt="Priority: every machine in a bucket with the reason"></a><br><b>Priority</b>: which machines to patch first, and why</td>
<td width="50%"><a href="docs/screenshots/vulnerabilities.png"><img src="docs/screenshots/vulnerabilities.png" alt="Vulnerabilities with KEV, CVSS and EPSS"></a><br><b>Vulnerabilities</b>: known exploited CVEs first, with CVSS and EPSS</td>
</tr>
<tr>
<td><a href="docs/screenshots/asset.png"><img src="docs/screenshots/asset.png" alt="A machine with its score trend and failing checks"></a><br><b>A machine</b>: score trend, failing checks, software and history</td>
<td><a href="docs/screenshots/assets.png"><img src="docs/screenshots/assets.png" alt="Every machine and tenant with its score"></a><br><b>Assets</b>: every machine and tenant with its score</td>
</tr>
<tr>
<td><a href="docs/screenshots/controls.png"><img src="docs/screenshots/controls.png" alt="ISO 27002 controls with compliant and failing machines"></a><br><b>Controls</b>: ISO/IEC 27002:2022 across the estate</td>
<td><a href="docs/screenshots/inventory.png"><img src="docs/screenshots/inventory.png" alt="Machines in Active Directory that never reported"></a><br><b>Inventory</b>: machines in Active Directory that never reported</td>
</tr>
</table>

<sub>Screenshots from a demo installation with made-up machines.</sub>

## Use cases

**Monday morning patch meeting.** Open *Priority*, filter on *Patch now* and go through the list: each row says
why, for example "CVE-2025-59287 (KEV, CVSS 9.8, EPSS 65%)" on the WSUS server. Hand the operations team the
Ansible inventory for the same filter (`/ansible/inventory.yml?bucket=patch-now`) and run the playbook against it.

**A new exploited vulnerability hits the news.** Search for the CVE under *Vulnerabilities* to see every machine,
package and version affected and the version that fixes it. Machines that get a known exploited vulnerability
are posted to the security channel automatically, so nobody has to remember to look.

**ISO 27001 audit or NIS2 evidence.** *Controls* shows every ISO/IEC 27002:2022 control the checks assess, with
compliant and failing machines and how that changed over the last year. Accepted risks carry a reason, who accepted them
and an end date, and every change is in the audit log, which is what the auditor asks for.

**Hardening project.** Roll out a GPO or configuration change and follow it on *Checks*: how many machines fail
"SMBv1 server protocol is disabled" today compared with 30 days ago. The dashboard's *Fixed, 7 days* and *New
failures, 7 days* show whether the estate is getting better or something regressed.

**Showing management the trend.** The dashboard's average score and machines with critical and high failures,
over 30 days to 3 years, answer "are we more secure than last quarter?" with one screenshot.

**Finding the machines nobody looks at.** With inventory mode on, *Inventory* compares the server with Active
Directory: laptops that never ran a scan, servers that stopped reporting a week ago, and machines disabled in AD
that still report. Each one is a gap in patching and monitoring.

**Microsoft 365 and Entra ID next to the machines.** Tenant scans show up as their own assets, so settings such
as "users cannot register applications" are tracked and trended the same way as a laptop's firewall.

**A risk you have decided to live with.** A legacy application needs an old protocol until it is replaced? Accept
that check or CVE for one machine or all of them, with a reason and an end date. It leaves the priority until it
expires, and then comes back by itself.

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

- **Dashboard**: the average score, what to patch first, failing checks by severity, machines with critical and
  high failures and known exploited CVEs, trends over 30 days to 3 years, new failures against fixes, how the
  machines spread over the score scale, the score per platform, a heat map of the ISO 27002 controls, and the most
  failed checks and controls compared with 30 days ago.
- **Assets**: every machine and tenant (Microsoft 365 / Entra ID / Azure scans, under their own filter) with its checks, applications, SBOM, score trend, status changes and scan
  history.
- **Checks**: every check with how many machines pass and fail it, its trend and the machines failing it, and
  the failing results per category.
- **Controls**: every ISO/IEC 27002:2022 control assessed by checks, with compliant and failing machines over time
  and a heat map of the share of machines failing each one.
- **Vulnerabilities**: known CVEs on the machines, known exploited ones (CISA KEV) first, with CVSS and EPSS, the
  machines and packages affected and the version that fixes them. A map places each one by how bad it is (CVSS)
  and how likely it is to be exploited (EPSS). Each machine has a Vulnerabilities tab.
- **Priority**: every machine in a bucket, Patch now, High, Medium or Low, with the reason. Administrators set
  each machine's criticality, exposure, owner and tags, and accept risks with a reason and an end date. All
  changes are in the audit log.

The interface follows the light or dark theme of the computer, and can be switched in the side bar. Point at a
chart for exact values, or open *Show as table* below it.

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

## Priority

A machine's score (0–100) is its worst open vulnerability or failing check plus a little for each further
serious one, multiplied by its criticality and exposure:

- a vulnerability scores CVSS/10 × 40 + EPSS × 30, plus 40 when it is known exploited (CISA KEV);
- a failing check scores 50 (Critical), 35 (High), 15 (Medium) or 5 (Low);
- criticality multiplies by 0.6 / 1 / 1.3 / 1.6 (low to critical), exposure by 1 / 1.15 / 1.4 (internal,
  restricted, internet);
- Patch now from 70, High from 45, Medium from 20.

A machine tagged `internet-facing` or `critical` (or with exposure internet or criticality critical) that has a
known exploited or CVSS 9+ vulnerability is always Patch now; otherwise it moves up one bucket. Accepted risks
and uncertain matches are left out. Administrators change the weights under Priority → Change the weights.

## Ansible

The priority list exports to Ansible with the same filters (bucket, tag, OS): `/ansible/inventory.ini`, `.yml`,
`.csv`, or `.json` for a dynamic inventory. Groups are `bucket_patch_now` … `bucket_low`, `os_windows`,
`os_linux`, `os_macos`, and one group per tag (`web-servers` becomes `web_servers`). Host variables:
`cccp_bucket`, `cccp_score`, `cccp_criticality`, `cccp_exposure`, `cccp_os`, `cccp_owner`.

A dynamic inventory script, with `CCCP_ANSIBLE_TOKEN` set on the server:

```sh
#!/bin/sh
# cccp.sh: ansible-playbook -i cccp.sh patch.yml --limit bucket_patch_now
[ "$1" = "--host" ] && { echo '{}'; exit 0; }
exec curl -fsS -H "Authorization: Bearer $CCCP_ANSIBLE_TOKEN" "https://cccp.example.com/ansible/inventory.json"
```

## Inventory

With `CCCP_INVENTORY=true` the server also knows machines that never reported. It reads the computer accounts
of Active Directory over LDAP (`CCCP_LDAP_URL`, `CCCP_LDAP_BIND_DN`, `CCCP_LDAP_PASSWORD`, `CCCP_LDAP_BASE_DN`;
every `CCCP_LDAP_INTERVAL`), or an administrator uploads a CSV export on the Inventory page:

```powershell
Get-ADComputer -Filter * -Properties DNSHostName,OperatingSystem,LastLogonDate |
    Select Name,DNSHostName,OperatingSystem,Enabled,LastLogonDate,DistinguishedName |
    Export-Csv computers.csv -NoTypeInformation
```

Machines are matched by FQDN, so a machine that later reports joins its directory entry. The Inventory page
lists machines that never reported, went silent (`CCCP_SILENT_DAYS`), are disabled or gone from the
directory, or report but are not in it.

## Alerts

Administrators add Slack or Mattermost incoming webhooks under Settings. A webhook gets one message when
machines get new known exploited vulnerabilities (CISA KEV, not counting accepted risks) and when machines stop
reporting for N days. Each event is sent once; a new webhook first gets a summary of how things stand.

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
