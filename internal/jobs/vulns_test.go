package jobs_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/clbi/CCCP-Server/internal/ingest"
	"github.com/clbi/CCCP-Server/internal/jobs"
	"github.com/clbi/CCCP-Server/internal/testutil"
	"github.com/clbi/CCCP-Server/internal/vuln"
)

type fakeGrype struct {
	built   time.Time
	matches int
}

func (f *fakeGrype) Built() time.Time { return f.built }

func (f *fakeGrype) Match(_ context.Context, sbom []byte, publisher func(name, version string) string) ([]vuln.Finding, error) {
	f.matches++
	info := vuln.Info{ID: "CVE-2024-0001", Severity: "Medium", CVSS: -1, EPSS: 0.02, EPSSPct: 0.5}
	return []vuln.Finding{
		{Vuln: info, Package: "openssl-libs", Version: "1:3.0.7-27.el9", FixedIn: "1:3.0.7-28.el9", Source: "grype", Confidence: "uncertain", MatchedBy: "cpe"},
		{Vuln: info, Package: "openssl-libs", Version: "1:3.0.7-27.el9", FixedIn: "1:3.0.7-28.el9", Source: "grype", Confidence: "exact", MatchedBy: "distro"},
	}, nil
}

func (f *fakeGrype) Lookup(id string) (vuln.Info, bool) {
	switch id {
	case "CVE-2026-40001":
		return vuln.Info{ID: id, Severity: "Medium", CVSS: 7.0, EPSS: 0.3, EPSSPct: 0.97, KEV: true, KEVAdded: "2026-11-12", KEVDue: "2026-12-03", Description: "NVD text"}, true
	case "CVE-2024-0001":
		return vuln.Info{ID: id, Severity: "High", CVSS: 7.5, EPSS: -1, EPSSPct: -1, Description: "From NVD"}, true
	}
	return vuln.Info{}, false
}

func TestVulnMatch(t *testing.T) {
	pool := testutil.DB(t)
	ctx := context.Background()
	raw, err := os.ReadFile("../../testdata/sbom-rocky.cdx.json")
	if err != nil {
		t.Fatal(err)
	}
	out, err := (&ingest.Store{Pool: pool}).Ingest(ctx, raw, ingest.SourceUpload, nil)
	if err != nil {
		t.Fatal(err)
	}
	linux := out.AssetID
	var win int64
	if err := pool.QueryRow(ctx, `INSERT INTO assets (fqdn, display_name, os, os_build, family)
		VALUES ('win1.corp.example', 'WIN1', 'Microsoft Windows 11 Pro', '22631.6000', 'Windows') RETURNING id`).Scan(&win); err != nil {
		t.Fatal(err)
	}
	err = jobs.StoreMSRC(ctx, pool, []vuln.WindowsFix{
		{CVE: "CVE-2026-40001", Build: 22631, FixedRevision: 6060, KB: "5070002", Severity: "Important", CVSS: 7.8, Title: "Windows Kernel", Month: "2026-Nov"},
		{CVE: "CVE-2026-30001", Build: 22631, FixedRevision: 5000, KB: "5060002", Severity: "Critical", CVSS: 9.8, Title: "Already fixed", Month: "2026-Jun"},
		{CVE: "CVE-2026-40009", Build: 19045, FixedRevision: 6216, KB: "5070001", Severity: "Critical", CVSS: 9.8, Title: "Other build", Month: "2026-Nov"},
	}, "2026-Nov")
	if err != nil {
		t.Fatal(err)
	}
	g := &fakeGrype{built: time.Date(2026, 12, 1, 4, 0, 0, 0, time.UTC)}
	m := &jobs.VulnMatch{Pool: pool, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Grype: g}
	if err := m.Run(ctx); err != nil {
		t.Fatal(err)
	}

	if n := count(t, pool, `SELECT count(*) FROM asset_vulns WHERE asset_id = $1 AND vuln_id = 'CVE-2024-0001' AND confidence = 'exact' AND matched_by = 'distro'`, linux); n != 1 {
		t.Errorf("linux findings: %d, want one exact row", n)
	}
	if n := count(t, pool, `SELECT count(*) FROM asset_vulns WHERE asset_id = $1`, win); n != 1 {
		t.Errorf("windows findings: %d, want 1", n)
	}
	var fixed, severity, desc string
	var kev bool
	var cvss float64
	if err := pool.QueryRow(ctx, `SELECT av.fixed_in, v.severity, v.kev, v.cvss, v.description FROM asset_vulns av JOIN vulnerabilities v ON v.id = av.vuln_id
		WHERE av.asset_id = $1`, win).Scan(&fixed, &severity, &kev, &cvss, &desc); err != nil {
		t.Fatal(err)
	}
	if fixed != "22631.6060 (KB5070002)" || severity != "High" || !kev || cvss != 7.8 || desc != "NVD text" {
		t.Errorf("windows finding: fixed %q severity %q kev %v cvss %v desc %q", fixed, severity, kev, cvss, desc)
	}
	// NVD's score fills in what the distro record lacks.
	if n := count(t, pool, `SELECT count(*) FROM vulnerabilities WHERE id = 'CVE-2024-0001' AND cvss = 7.5 AND severity = 'High' AND epss = 0.02`); n != 1 {
		t.Error("CVE-2024-0001 was not merged with NVD's record")
	}

	// Nothing changed: nothing is matched again.
	if err := m.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if g.matches != 1 {
		t.Errorf("SBOM matched %d times, want 1", g.matches)
	}

	// A new database matches again and keeps first_seen.
	if _, err := pool.Exec(ctx, `UPDATE asset_vulns SET first_seen = '2026-01-01' WHERE asset_id = $1`, linux); err != nil {
		t.Fatal(err)
	}
	g.built = g.built.Add(24 * time.Hour)
	// The Windows computer installed November's update.
	if _, err := pool.Exec(ctx, `UPDATE assets SET os_build = '22631.6060' WHERE id = $1`, win); err != nil {
		t.Fatal(err)
	}
	if err := m.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if g.matches != 2 {
		t.Errorf("SBOM matched %d times, want 2", g.matches)
	}
	if n := count(t, pool, `SELECT count(*) FROM asset_vulns WHERE asset_id = $1 AND first_seen = '2026-01-01'`, linux); n != 1 {
		t.Error("first_seen was not kept")
	}
	if n := count(t, pool, `SELECT count(*) FROM asset_vulns WHERE asset_id = $1`, win); n != 0 {
		t.Errorf("patched windows computer still has %d findings", n)
	}
	if n := count(t, pool, `SELECT count(*) FROM vulnerabilities WHERE id = 'CVE-2026-40001'`); n != 0 {
		t.Error("a vulnerability on no asset was kept")
	}
}

func TestVulnFeedsRecordsErrors(t *testing.T) {
	pool := testutil.DB(t)
	ctx := context.Background()
	f := &jobs.VulnFeeds{
		Pool: pool, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Grype: &failingUpdater{}, MSRCMonths: 1,
		FetchMSRC: func(context.Context, *http.Client, int) ([]vuln.WindowsFix, string, error) {
			return []vuln.WindowsFix{{CVE: "CVE-2026-1", Build: 26100, FixedRevision: 1, Month: "2026-Nov", CVSS: -1}}, "2026-Nov", nil
		},
	}
	if err := f.Run(ctx); err == nil {
		t.Fatal("want the Grype error")
	}
	if n := count(t, pool, `SELECT count(*) FROM vuln_feeds WHERE name = 'grype' AND error <> ''`); n != 1 {
		t.Error("grype error not recorded")
	}
	if n := count(t, pool, `SELECT count(*) FROM vuln_feeds WHERE name = 'msrc' AND version = '2026-Nov' AND error = ''`); n != 1 {
		t.Error("msrc feed not recorded")
	}
	if n := count(t, pool, `SELECT count(*) FROM msrc_fixes WHERE cvss IS NULL`); n != 1 {
		t.Error("msrc fixes not stored")
	}
}

type failingUpdater struct{}

func (failingUpdater) Update() (bool, error) { return false, errors.New("no route to host") }
func (failingUpdater) Built() time.Time      { return time.Time{} }
