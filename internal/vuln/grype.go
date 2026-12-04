// Package vuln finds known vulnerabilities on assets: SBOM components with Grype (whose database also carries
// CISA KEV and EPSS), and Windows builds with Microsoft's security update data.
package vuln

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/anchore/clio"
	"github.com/anchore/grype/grype"
	"github.com/anchore/grype/grype/db/v6/distribution"
	"github.com/anchore/grype/grype/db/v6/installation"
	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/matcher"
	"github.com/anchore/grype/grype/matcher/stock"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/vulnerability"
)

// ErrNoDatabase means no Grype database has been downloaded or imported yet.
var ErrNoDatabase = errors.New("no vulnerability database yet: it is downloaded on the first update, or imported from an offline bundle")

// Info is what the server stores about a vulnerability.
type Info struct {
	ID          string
	Severity    string
	CVSS        float64 // -1 when unknown
	EPSS        float64 // -1 when unknown
	EPSSPct     float64 // -1 when unknown
	KEV         bool
	KEVAdded    string // YYYY-MM-DD or ""
	KEVDue      string
	Ransomware  bool
	Description string
	URL         string
}

// Finding is one vulnerability in one package of an asset.
type Finding struct {
	Vuln       Info
	Package    string
	Version    string
	FixedIn    string
	Source     string // grype, msrc
	Confidence string // exact, uncertain
	MatchedBy  string // distro, purl, cpe, guessed-cpe, windows-build
}

// Grype holds the Grype vulnerability database, kept in Dir.
type Grype struct {
	Dir string

	// mu is held for reading while the provider is in use, so Load can close the old one safely.
	mu        sync.RWMutex
	provider  vulnerability.Provider
	built     time.Time
	loadedMod time.Time
}

func (g *Grype) installConfig() installation.Config {
	c := installation.DefaultConfig(clio.Identification{Name: "cccp-server"})
	c.DBRootDir = filepath.Join(g.Dir, "grype")
	// Isolated networks update from offline bundles now and then; an older database is better than none.
	c.ValidateAge = false
	c.UpdateCheckMaxFrequency = time.Minute
	return c
}

func distConfig() distribution.Config {
	c := distribution.DefaultConfig()
	c.ID = clio.Identification{Name: "cccp-server"}
	return c
}

// Load opens the database on disk, if there is one. It is safe to call again to pick up a new database.
func (g *Grype) Load() error {
	cfg := g.installConfig()
	st, err := os.Stat(cfg.DBFilePath())
	if err != nil {
		return ErrNoDatabase
	}
	p, status, err := grype.LoadVulnerabilityDB(distConfig(), cfg, false)
	if err != nil {
		return fmt.Errorf("open vulnerability database: %w", err)
	}
	g.mu.Lock()
	old := g.provider
	g.provider = p
	g.loadedMod = st.ModTime()
	if status != nil {
		g.built = status.Built
	}
	g.mu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	return nil
}

// Built is when the loaded database was built (zero when none is loaded).
func (g *Grype) Built() time.Time {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.built
}

// Update downloads a newer database when one is published, and loads it. It reports whether it changed.
func (g *Grype) Update() (bool, error) {
	cfg := g.installConfig()
	if err := os.MkdirAll(cfg.DBRootDir, 0o750); err != nil {
		return false, err
	}
	client, err := distribution.NewClient(distConfig())
	if err != nil {
		return false, err
	}
	cur, err := installation.NewCurator(cfg, client)
	if err != nil {
		return false, err
	}
	updated, err := cur.Update()
	if err != nil {
		return false, fmt.Errorf("update vulnerability database: %w", err)
	}
	if updated || g.Built().IsZero() {
		return updated, g.Load()
	}
	return false, nil
}

// Import installs a database archive (from an offline bundle) and loads it.
func (g *Grype) Import(archive string) error {
	cfg := g.installConfig()
	if err := os.MkdirAll(cfg.DBRootDir, 0o750); err != nil {
		return err
	}
	cur, err := installation.NewCurator(cfg, nil)
	if err != nil {
		return err
	}
	if err := cur.Import(archive); err != nil {
		return fmt.Errorf("import vulnerability database: %w", err)
	}
	return g.Load()
}

// DBFile is where the installed database file is kept.
func (g *Grype) DBFile() string { return g.installConfig().DBFilePath() }

// ReloadIfChanged loads the database again when the file on disk changed since it was loaded, which happens
// when an offline bundle is imported from the command line while the server runs. It reports a reload.
func (g *Grype) ReloadIfChanged() (bool, error) {
	st, err := os.Stat(g.DBFile())
	if err != nil {
		return false, nil
	}
	g.mu.RLock()
	same := g.provider != nil && st.ModTime().Equal(g.loadedMod)
	g.mu.RUnlock()
	if same {
		return false, nil
	}
	return true, g.Load()
}

// Match finds the vulnerabilities of an SBOM's packages.
func (g *Grype) Match(ctx context.Context, sbom []byte, publisher func(name, version string) string) ([]Finding, error) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	p := g.provider
	if p == nil {
		return nil, ErrNoDatabase
	}
	pkgs, guessed, err := Packages(sbom, publisher)
	if err != nil {
		return nil, err
	}
	if len(pkgs) == 0 {
		return nil, nil
	}
	m := grype.VulnerabilityMatcher{
		VulnerabilityProvider: p,
		Matchers:              matcher.NewDefaultMatchers(matcher.Config{Stock: stock.MatcherConfig{UseCPEs: true}}),
		NormalizeByCVE:        true,
	}
	found, _, err := m.FindMatchesContext(ctx, pkgs, pkg.Context{})
	if err != nil {
		return nil, fmt.Errorf("match: %w", err)
	}
	if found == nil {
		return nil, nil
	}
	var out []Finding
	for _, mt := range found.Sorted() {
		out = append(out, findingOf(mt, guessed[mt.Package.ID]))
	}
	return out, nil
}

func findingOf(mt match.Match, guessed bool) Finding {
	f := Finding{
		Vuln: infoOf(mt.Vulnerability.ID, mt.Vulnerability.Metadata), Package: mt.Package.Name, Version: mt.Package.Version,
		Source: "grype", Confidence: "exact", MatchedBy: "purl",
	}
	if vs := mt.Vulnerability.Fix.Versions; len(vs) > 0 {
		f.FixedIn = strings.Join(vs, ", ")
	}
	cpeOnly := true
	for _, d := range mt.Details {
		if d.Type != match.CPEMatch {
			cpeOnly = false
		}
	}
	switch {
	case cpeOnly && guessed:
		f.Confidence, f.MatchedBy = "uncertain", "guessed-cpe"
	case cpeOnly:
		f.MatchedBy = "cpe"
	case mt.Package.Distro != nil:
		f.MatchedBy = "distro"
	}
	return f
}

// Lookup returns what the database knows about a vulnerability id (used for Windows CVEs from Microsoft's
// data, to add KEV and EPSS). ok is false when the id is unknown.
func (g *Grype) Lookup(id string) (Info, bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	p := g.provider
	if p == nil {
		return Info{}, false
	}
	for _, ns := range []string{"nvd:cpe", ""} {
		m, err := p.VulnerabilityMetadata(vulnerability.Reference{ID: id, Namespace: ns})
		// An unknown id comes back as an empty record rather than an error.
		if err == nil && m != nil && (m.Description != "" || len(m.Cvss) > 0 || len(m.KnownExploited) > 0 || len(m.EPSS) > 0) {
			return infoOf(id, m), true
		}
	}
	return Info{}, false
}

func infoOf(id string, m *vulnerability.Metadata) Info {
	in := Info{ID: id, CVSS: -1, EPSS: -1, EPSSPct: -1}
	if m == nil {
		return in
	}
	in.Severity = normalSeverity(m.Severity)
	in.Description = m.Description
	in.URL = m.DataSource
	for _, c := range m.Cvss {
		if c.Metrics.BaseScore > in.CVSS {
			in.CVSS = c.Metrics.BaseScore
		}
	}
	for _, k := range m.KnownExploited {
		in.KEV = true
		if k.DateAdded != nil {
			in.KEVAdded = k.DateAdded.Format("2006-01-02")
		}
		if k.DueDate != nil {
			in.KEVDue = k.DueDate.Format("2006-01-02")
		}
		if strings.EqualFold(k.KnownRansomwareCampaignUse, "known") {
			in.Ransomware = true
		}
	}
	if len(m.EPSS) > 0 {
		e := m.EPSS
		sort.Slice(e, func(i, j int) bool { return e[i].Date.After(e[j].Date) })
		in.EPSS, in.EPSSPct = e[0].EPSS, e[0].Percentile
	}
	return in
}

func normalSeverity(s string) string {
	switch strings.ToLower(s) {
	case "critical":
		return "Critical"
	case "high", "important":
		return "High"
	case "medium", "moderate":
		return "Medium"
	case "low":
		return "Low"
	case "negligible":
		return "Negligible"
	}
	return "Unknown"
}
