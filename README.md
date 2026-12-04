# CCCP-Server

Central server for [ComplianceCheckerCrossPlatform (CCCP / WinCompliance)](https://github.com/clbi/ComplianceCheckerCrossPlatform-CCCP):
collects scan reports and SBOMs from computers and Microsoft 365/Entra/Azure tenants, keeps their history and
shows it in a web interface. Coming milestones match installed software against known vulnerabilities, tell you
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

**Upload** (client support comes in milestone 2; until then with curl):

```sh
# once per machine: exchange the shared enrollment token for the machine's own key
curl -s -X POST https://cccp.example.com/api/v1/enroll -H "Authorization: Bearer $ENROLLMENT_TOKEN" \
  -d '{"machineId":"<smbios-uuid>","computerName":"srv01","domain":"corp.example.com"}'
# every scan: the JSON report and/or the CycloneDX/SPDX SBOM
curl -s -X POST https://cccp.example.com/api/v1/reports -H "Authorization: Bearer $MACHINE_KEY" \
  --data-binary @reports/srv01.json
```

**File share import**: point `CCCP_IMPORT_DIR` at the folder scheduled self-scans already deliver to
(`\\srv\WinCompliance$\results`, mounted on the Docker host). New and changed `*.json` reports and SBOMs are
imported every `CCCP_IMPORT_INTERVAL`; the folder is never written to.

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
