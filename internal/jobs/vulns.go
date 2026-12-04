package jobs

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/clbi/CCCP-Server/internal/db"
	"github.com/clbi/CCCP-Server/internal/vuln"
)

// VulnSource is what matching needs from the Grype database.
type VulnSource interface {
	Match(ctx context.Context, sbom []byte, publisher func(name, version string) string) ([]vuln.Finding, error)
	Lookup(id string) (vuln.Info, bool)
	Built() time.Time
}

// VulnMatch finds the vulnerabilities of every asset: Grype for the packages and programs of its latest SBOM,
// and Microsoft's fixes for the build of a Windows computer. An asset is matched again only when its SBOM, its
// Windows build or the vulnerability data changed since the last match.
type VulnMatch struct {
	Pool  *pgxpool.Pool
	Log   *slog.Logger
	Grype VulnSource
	// Reload picks up a database imported from the command line while the server runs (optional).
	Reload func() (bool, error)
}

// Run is the job function.
func (m *VulnMatch) Run(ctx context.Context) error {
	if m.Reload != nil {
		if changed, err := m.Reload(); err != nil {
			m.Log.Warn("vulnerability database could not be loaded", "err", err)
		} else if changed {
			m.Log.Info("vulnerability database loaded", "built", m.Grype.Built())
		}
	}
	q := db.New(m.Pool)
	feeds, err := q.ListVulnFeeds(ctx)
	if err != nil {
		return err
	}
	msrcVersion := ""
	for _, f := range feeds {
		if f.Name == "msrc" && f.UpdatedAt != nil {
			msrcVersion = fmt.Sprintf("%s@%d", f.Version, f.UpdatedAt.Unix())
		}
	}
	built := m.Grype.Built()
	assets, err := q.AssetsForVulnMatch(ctx)
	if err != nil {
		return err
	}
	matched, failed := 0, 0
	for _, a := range assets {
		if err := ctx.Err(); err != nil {
			return err
		}
		winBuild := ""
		if strings.EqualFold(a.Family, "windows") {
			winBuild = a.OsBuild
		}
		var grypeVersion int64
		if !built.IsZero() {
			grypeVersion = built.Unix()
		}
		key := fmt.Sprintf("sbom=%d;build=%s;grype=%d;msrc=%s", a.SbomID, winBuild, grypeVersion, msrcVersion)
		if key == a.VulnMatchKey {
			continue
		}
		findings, err := m.findings(ctx, q, a.ID, a.SbomID, a.Os, winBuild)
		if err == nil {
			err = m.store(ctx, a.ID, key, findings)
		}
		if err != nil {
			// The key stays as it was, so the asset is tried again on the next run.
			m.Log.Error("vulnerability match failed", "asset", a.ID, "err", err)
			failed++
			continue
		}
		matched++
	}
	if matched > 0 {
		n, err := q.DeleteUnusedVulnerabilities(ctx)
		if err != nil {
			return err
		}
		m.Log.Info("vulnerability match", "assets", matched, "failed", failed, "unused removed", n)
	}
	if failed > 0 {
		return fmt.Errorf("%d assets could not be matched", failed)
	}
	return nil
}

func (m *VulnMatch) findings(ctx context.Context, q *db.Queries, assetID, sbomID int64, osName, winBuild string) ([]vuln.Finding, error) {
	var out []vuln.Finding
	if sbomID > 0 && !m.Grype.Built().IsZero() {
		gz, err := q.GetSBOMRaw(ctx, sbomID)
		if err != nil {
			return nil, err
		}
		if len(gz) > 0 {
			raw, err := gunzip(gz)
			if err != nil {
				return nil, fmt.Errorf("SBOM %d: %w", sbomID, err)
			}
			comps, err := q.ListSBOMComponents(ctx, assetID)
			if err != nil {
				return nil, err
			}
			pubs := make(map[string]string, len(comps))
			for _, c := range comps {
				pubs[c.Name+"\x00"+c.Version] = c.Publisher
			}
			found, err := m.Grype.Match(ctx, raw, func(name, version string) string { return pubs[name+"\x00"+version] })
			if err != nil && !errors.Is(err, vuln.ErrNoDatabase) {
				return nil, fmt.Errorf("SBOM %d: %w", sbomID, err)
			}
			out = append(out, found...)
		}
	}
	if b, r, ok := vuln.ParseWindowsBuild(winBuild); ok {
		fixes, err := q.MSRCFixesForBuild(ctx, db.MSRCFixesForBuildParams{Build: int32(b), FixedRevision: int32(r)})
		if err != nil {
			return nil, err
		}
		if osName == "" {
			osName = "Windows"
		}
		for _, fx := range fixes {
			out = append(out, vuln.Finding{
				Vuln: m.windowsInfo(fx), Package: osName, Version: winBuild,
				FixedIn: fmt.Sprintf("%d.%d (KB%s)", b, fx.FixedRevision, fx.Kb),
				Source:  "msrc", Confidence: "exact", MatchedBy: "windows-build",
			})
		}
	}
	return out, nil
}

// windowsInfo combines Microsoft's rating with what the Grype database knows (KEV, EPSS, NVD's description).
func (m *VulnMatch) windowsInfo(fx db.MSRCFixesForBuildRow) vuln.Info {
	in, ok := m.Grype.Lookup(fx.Cve)
	if !ok {
		in = vuln.Info{ID: fx.Cve, CVSS: -1, EPSS: -1, EPSSPct: -1}
	}
	if fx.Severity != "" {
		in.Severity = vuln.WindowsSeverity(fx.Severity)
	}
	if fx.Cvss != nil && *fx.Cvss > in.CVSS {
		in.CVSS = *fx.Cvss
	}
	if in.Description == "" {
		in.Description = fx.Title
	}
	in.URL = "https://msrc.microsoft.com/update-guide/vulnerability/" + fx.Cve
	return in
}

type findingKey struct{ vuln, pkg, version string }

func (m *VulnMatch) store(ctx context.Context, assetID int64, key string, findings []vuln.Finding) error {
	// One row per vulnerability, package and version; an exact match wins over an uncertain one.
	rows := map[findingKey]vuln.Finding{}
	var order []findingKey
	infos := map[string]vuln.Info{}
	for _, f := range findings {
		k := findingKey{f.Vuln.ID, f.Package, f.Version}
		if old, ok := rows[k]; !ok {
			order = append(order, k)
			rows[k] = f
		} else if old.Confidence != "exact" && f.Confidence == "exact" {
			rows[k] = f
		}
		in, ok := infos[f.Vuln.ID]
		if !ok {
			in = f.Vuln
			// A distro or ecosystem record often lacks NVD's score; fill it in from NVD's record.
			if n, ok := m.Grype.Lookup(f.Vuln.ID); ok && f.Source != "msrc" {
				in = mergeInfo(in, n)
			}
		} else {
			in = mergeInfo(in, f.Vuln)
		}
		infos[f.Vuln.ID] = in
	}
	return pgx.BeginFunc(ctx, m.Pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		prev, err := q.GetAssetVulnFirstSeen(ctx, assetID)
		if err != nil {
			return err
		}
		first := make(map[findingKey]time.Time, len(prev))
		for _, p := range prev {
			first[findingKey{p.VulnID, p.Package, p.Version}] = p.FirstSeen
		}
		if len(infos) > 0 {
			var p db.UpsertVulnerabilitiesParams
			for _, in := range infos {
				p.Ids = append(p.Ids, in.ID)
				p.Severities = append(p.Severities, in.Severity)
				p.Cvss = append(p.Cvss, in.CVSS)
				p.Epss = append(p.Epss, in.EPSS)
				p.EpssPcts = append(p.EpssPcts, in.EPSSPct)
				p.Kevs = append(p.Kevs, in.KEV)
				p.KevAddeds = append(p.KevAddeds, in.KEVAdded)
				p.KevDues = append(p.KevDues, in.KEVDue)
				p.KevRansomwares = append(p.KevRansomwares, in.Ransomware)
				p.Descriptions = append(p.Descriptions, in.Description)
				p.Urls = append(p.Urls, in.URL)
			}
			if err := q.UpsertVulnerabilities(ctx, p); err != nil {
				return fmt.Errorf("store vulnerabilities: %w", err)
			}
		}
		if err := q.DeleteAssetVulns(ctx, assetID); err != nil {
			return err
		}
		now := time.Now()
		ins := make([]db.InsertAssetVulnsParams, 0, len(order))
		for _, k := range order {
			f := rows[k]
			seen, ok := first[k]
			if !ok {
				seen = now
			}
			ins = append(ins, db.InsertAssetVulnsParams{
				AssetID: assetID, VulnID: k.vuln, Package: k.pkg, Version: k.version, FixedIn: f.FixedIn,
				Source: f.Source, Confidence: f.Confidence, MatchedBy: f.MatchedBy, FirstSeen: seen,
			})
		}
		if len(ins) > 0 {
			if _, err := q.InsertAssetVulns(ctx, ins); err != nil {
				return fmt.Errorf("store findings: %w", err)
			}
		}
		return q.SetAssetVulnMatch(ctx, db.SetAssetVulnMatchParams{ID: assetID, VulnMatchKey: key})
	})
}

var severityOrder = map[string]int{"Critical": 5, "High": 4, "Medium": 3, "Low": 2, "Negligible": 1}

// mergeInfo keeps the most informative value of each field.
func mergeInfo(a, b vuln.Info) vuln.Info {
	if severityOrder[b.Severity] > severityOrder[a.Severity] {
		a.Severity = b.Severity
	}
	if a.Severity == "" {
		a.Severity = b.Severity
	}
	if b.CVSS > a.CVSS {
		a.CVSS = b.CVSS
	}
	if b.EPSS > a.EPSS {
		a.EPSS, a.EPSSPct = b.EPSS, b.EPSSPct
	}
	if b.KEV && !a.KEV {
		a.KEV, a.KEVAdded, a.KEVDue = true, b.KEVAdded, b.KEVDue
	}
	a.Ransomware = a.Ransomware || b.Ransomware
	if a.Description == "" {
		a.Description = b.Description
	}
	if a.URL == "" {
		a.URL = b.URL
	}
	return a
}

func gunzip(b []byte) ([]byte, error) {
	r, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(io.LimitReader(r, 1<<30))
}

// GrypeUpdater is what the feed job needs from the Grype database.
type GrypeUpdater interface {
	Update() (bool, error)
	Built() time.Time
}

// VulnFeeds downloads new vulnerability data: Grype's database (with CISA KEV and EPSS) and Microsoft's
// monthly Windows security updates. It is not run in offline mode, where bundles bring the data instead.
type VulnFeeds struct {
	Pool       *pgxpool.Pool
	Log        *slog.Logger
	Grype      GrypeUpdater
	HTTP       *http.Client
	MSRCMonths int
	// FetchMSRC defaults to vuln.FetchMSRC; tests replace it.
	FetchMSRC func(ctx context.Context, client *http.Client, months int) ([]vuln.WindowsFix, string, error)
}

// Run is the job function.
func (f *VulnFeeds) Run(ctx context.Context) error {
	var errs []error
	updated, err := f.Grype.Update()
	if err := RecordGrypeFeed(ctx, f.Pool, f.Grype.Built(), err); err != nil {
		errs = append(errs, err)
	}
	if err != nil {
		errs = append(errs, err)
	} else if updated {
		f.Log.Info("vulnerability database updated", "built", f.Grype.Built())
	}
	fetch := f.FetchMSRC
	if fetch == nil {
		fetch = vuln.FetchMSRC
	}
	fixes, month, err := fetch(ctx, f.HTTP, f.MSRCMonths)
	if err != nil {
		errs = append(errs, err)
		if rerr := db.New(f.Pool).UpsertVulnFeed(ctx, db.UpsertVulnFeedParams{Name: "msrc", Error: err.Error()}); rerr != nil {
			errs = append(errs, rerr)
		}
	} else if err := StoreMSRC(ctx, f.Pool, fixes, month); err != nil {
		errs = append(errs, err)
	} else {
		f.Log.Info("Windows security updates", "newest", month, "fixes", len(fixes))
	}
	return errors.Join(errs...)
}

// RecordGrypeFeed records the state of the Grype database (after an update attempt or an import).
func RecordGrypeFeed(ctx context.Context, pool *pgxpool.Pool, built time.Time, updateErr error) error {
	p := db.UpsertVulnFeedParams{Name: "grype"}
	if updateErr != nil {
		p.Error = updateErr.Error()
	} else {
		now := time.Now()
		p.UpdatedAt = &now
		if !built.IsZero() {
			p.Version = built.UTC().Format(time.RFC3339)
			p.BuiltAt = &built
		}
	}
	return db.New(pool).UpsertVulnFeed(ctx, p)
}

// StoreMSRC replaces the Windows fixes with a new set (from Microsoft or an offline bundle).
func StoreMSRC(ctx context.Context, pool *pgxpool.Pool, fixes []vuln.WindowsFix, month string) error {
	if len(fixes) == 0 {
		return errors.New("no Windows fixes in the data; keeping the ones stored")
	}
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		if err := q.DeleteMSRCFixes(ctx); err != nil {
			return err
		}
		rows := make([]db.InsertMSRCFixesParams, 0, len(fixes))
		for _, f := range fixes {
			var cvss *float64
			if f.CVSS >= 0 {
				c := f.CVSS
				cvss = &c
			}
			rows = append(rows, db.InsertMSRCFixesParams{
				Cve: f.CVE, Build: int32(f.Build), FixedRevision: int32(f.FixedRevision), Kb: f.KB,
				Severity: f.Severity, Cvss: cvss, Title: f.Title, Month: f.Month,
			})
		}
		if _, err := q.InsertMSRCFixes(ctx, rows); err != nil {
			return fmt.Errorf("store Windows fixes: %w", err)
		}
		now := time.Now()
		return q.UpsertVulnFeed(ctx, db.UpsertVulnFeedParams{Name: "msrc", Version: month, UpdatedAt: &now})
	})
}
