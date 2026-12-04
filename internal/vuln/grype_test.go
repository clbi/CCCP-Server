package vuln

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/anchore/grype/grype/db/v6/testdb"
)

// testGrype builds a small Grype database from testdata/grypedb and imports it the way an offline bundle is.
func testGrype(t *testing.T) *Grype {
	t.Helper()
	in := t.TempDir()
	for _, provider := range []string{"debian", "epss", "kev", "nvd"} {
		if err := os.CopyFS(filepath.Join(in, provider), os.DirFS(filepath.Join("testdata", "grypedb", provider))); err != nil {
			t.Fatal(err)
		}
	}
	out := t.TempDir()
	testdb.BuildFromFlatFileDir(t, time.Date(2026, 11, 30, 4, 0, 0, 0, time.UTC), out, in, "**/*.json")
	g := &Grype{Dir: t.TempDir()}
	if err := g.Import(filepath.Join(out, "vulnerability.db")); err != nil {
		t.Fatal(err)
	}
	return g
}

const testSBOM = `{
  "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
  "components": [
    {"type": "library", "name": "bind9", "version": "1:9.11.5.P4+dfsg-5.1+deb10u7",
     "purl": "pkg:deb/debian/bind9@1%3A9.11.5.P4%2Bdfsg-5.1%2Bdeb10u7?arch=amd64&distro=debian-10"},
    {"type": "application", "name": "ISC BIND 9.16.20 (x64)", "version": "9.16.20", "publisher": "Internet Systems Consortium"},
    {"type": "application", "name": "Contoso Notes", "version": "1.0", "publisher": "Contoso Ltd"}
  ]
}`

func TestGrypeMatch(t *testing.T) {
	g := testGrype(t)
	if g.Built().IsZero() {
		t.Fatal("database build time is unknown")
	}
	pubs := map[string]string{"ISC BIND 9.16.20 (x64)": "Internet Systems Consortium", "Contoso Notes": "Contoso Ltd"}
	got, err := g.Match(context.Background(), []byte(testSBOM), func(name, _ string) string { return pubs[name] })
	if err != nil {
		t.Fatal(err)
	}
	byPkg := map[string]Finding{}
	for _, f := range got {
		t.Logf("%s %s %s %s/%s fixed %q", f.Vuln.ID, f.Package, f.Version, f.Confidence, f.MatchedBy, f.FixedIn)
		if f.Vuln.ID == "CVE-2022-38178" {
			byPkg[f.Package] = f
		}
	}
	deb, ok := byPkg["bind9"]
	if !ok {
		t.Fatal("bind9 from Debian 10 is not matched")
	}
	if deb.Confidence != "exact" || deb.MatchedBy != "distro" || deb.FixedIn != "1:9.11.5.P4+dfsg-5.1+deb10u8" {
		t.Errorf("bind9: %+v", deb)
	}
	if deb.Vuln.EPSS <= 0 {
		t.Errorf("bind9: EPSS missing: %+v", deb.Vuln)
	}
	win, ok := byPkg["ISC BIND 9.16.20 (x64)"]
	if !ok {
		t.Fatal("the Windows program is not matched through its guessed CPE")
	}
	if win.Confidence != "uncertain" || win.MatchedBy != "guessed-cpe" {
		t.Errorf("windows program: %+v", win)
	}
}

func TestGrypeLookupKEV(t *testing.T) {
	g := testGrype(t)
	in, ok := g.Lookup("CVE-2025-0282")
	if !ok {
		t.Fatal("CVE-2025-0282 not found")
	}
	if !in.KEV || !in.Ransomware || in.KEVAdded != "2025-01-08" || in.KEVDue != "2025-01-15" {
		t.Errorf("KEV fields: %+v", in)
	}
	if in.EPSS < 0.9 || in.CVSS < 9 {
		t.Errorf("EPSS/CVSS: %+v", in)
	}
	if _, ok := g.Lookup("CVE-1999-0001"); ok {
		t.Error("unknown CVE found")
	}
	changed, err := g.ReloadIfChanged()
	if err != nil || changed {
		t.Errorf("ReloadIfChanged on an unchanged database = %v, %v", changed, err)
	}
}

func TestBundleRoundTrip(t *testing.T) {
	src := testGrype(t)
	fixes := []WindowsFix{{CVE: "CVE-2025-21335", Build: 26100, FixedRevision: 2894, KB: "5050009", Severity: "Important", CVSS: 7.8, Title: "Hyper-V", Month: "2025-Jan"}}
	var buf bytes.Buffer
	m := BundleManifest{Created: time.Now().UTC(), GrypeBuilt: src.Built(), MSRCMonth: "2025-Jan"}
	if err := WriteBundle(&buf, m, src.DBFile(), fixes); err != nil {
		t.Fatal(err)
	}
	b, err := ReadBundle(&buf, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if b.Manifest.MSRCMonth != "2025-Jan" || b.Manifest.MSRCFixes != 1 || !reflect.DeepEqual(b.Fixes, fixes) {
		t.Errorf("bundle: %+v %+v", b.Manifest, b.Fixes)
	}
	dst := &Grype{Dir: t.TempDir()}
	if err := dst.Import(b.DBFile); err != nil {
		t.Fatal(err)
	}
	if !dst.Built().Equal(src.Built()) {
		t.Errorf("imported database built %v, want %v", dst.Built(), src.Built())
	}
	if _, err := ReadBundle(strings.NewReader("not a bundle"), t.TempDir()); err == nil {
		t.Error("garbage accepted as a bundle")
	}
}
