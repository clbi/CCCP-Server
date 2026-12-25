package web

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/a-h/templ"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/clbi/CCCP-Server/internal/auth"
	"github.com/clbi/CCCP-Server/internal/db"
)

// vulnListLimit caps the vulnerability list; filters narrow it down.
const vulnListLimit = 1000

type vulnsView struct {
	Q         string
	KEVOnly   bool
	ExactOnly bool
	Rows      []db.ListVulnerabilitiesRow
	Feeds     []db.VulnFeed
	Counts    db.FleetVulnCountsRow
	Limit     int
	Sevs      []db.VulnSeverityCountsRow
	Ages      db.VulnAgesRow
}

// filterURL is the list URL with one filter changed.
func (v vulnsView) filterURL(kev, exact bool) templ.SafeURL {
	p := url.Values{}
	if v.Q != "" {
		p.Set("q", v.Q)
	}
	if kev {
		p.Set("kev", "1")
	}
	if !exact {
		p.Set("uncertain", "1")
	}
	if len(p) == 0 {
		return "/vulnerabilities"
	}
	return templ.SafeURL("/vulnerabilities?" + p.Encode())
}

func (h *Web) vulnerabilities(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	qs := r.URL.Query()
	v := vulnsView{Q: strings.TrimSpace(qs.Get("q")), KEVOnly: qs.Get("kev") == "1", ExactOnly: qs.Get("uncertain") != "1", Limit: vulnListLimit}
	q := db.New(h.Pool)
	var err error
	if v.Rows, err = q.ListVulnerabilities(ctx, db.ListVulnerabilitiesParams{Q: v.Q, KevOnly: v.KEVOnly, ExactOnly: v.ExactOnly, Lim: vulnListLimit}); err != nil {
		h.fail(w, err)
		return
	}
	if v.Feeds, err = q.ListVulnFeeds(ctx); err != nil {
		h.fail(w, err)
		return
	}
	if v.Counts, err = q.FleetVulnCounts(ctx); err != nil {
		h.fail(w, err)
		return
	}
	if v.Sevs, err = q.VulnSeverityCounts(ctx); err != nil {
		h.fail(w, err)
		return
	}
	if v.Ages, err = q.VulnAges(ctx); err != nil {
		h.fail(w, err)
		return
	}
	h.render(w, r, vulnsPage(auth.UserFrom(ctx), v))
}

type vulnView struct {
	Vuln    db.Vulnerability
	Assets  []db.VulnerabilityAssetsRow
	Accepts []db.ListRiskAcceptancesRow
}

func (v vulnView) choices() []assetChoice {
	var out []assetChoice
	seen := map[int64]bool{}
	for _, a := range v.Assets {
		if !seen[a.AssetID] {
			seen[a.AssetID] = true
			out = append(out, assetChoice{a.AssetID, a.DisplayName})
		}
	}
	return out
}

func (h *Web) vulnerability(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := db.New(h.Pool)
	vu, err := q.GetVulnerability(ctx, r.PathValue("id"))
	if errors.Is(err, pgx.ErrNoRows) {
		http.Error(w, "No asset has this vulnerability.", http.StatusNotFound)
		return
	} else if err != nil {
		h.fail(w, err)
		return
	}
	v := vulnView{Vuln: vu}
	if v.Assets, err = q.VulnerabilityAssets(ctx, vu.ID); err != nil {
		h.fail(w, err)
		return
	}
	if v.Accepts, err = h.acceptancesFor(r, "vuln", vu.ID); err != nil {
		h.fail(w, err)
		return
	}
	h.render(w, r, vulnPage(auth.UserFrom(ctx), v))
}

// Template helpers for vulnerabilities.

func cvss(s *float64) string {
	if s == nil {
		return "–"
	}
	return fmt.Sprintf("%.1f", *s)
}

func epss(s *float64) string {
	if s == nil {
		return "–"
	}
	p := *s * 100
	if p < 0.1 {
		return "<0.1%"
	}
	return fmt.Sprintf("%.1f%%", p)
}

func pdate(d pgtype.Date) string {
	if !d.Valid {
		return ""
	}
	return d.Time.Format("2006-01-02")
}

// kevOverdue reports whether CISA's due date for federal agencies has passed: a useful deadline for everyone.
func kevOverdue(d pgtype.Date) bool { return d.Valid && d.Time.Before(time.Now()) }

func vulnURL(id string) templ.SafeURL { return templ.SafeURL("/vulnerabilities/" + url.PathEscape(id)) }

// sourceURL is a vulnerability's reference link, only when it is an http(s) URL.
func sourceURL(u string) templ.SafeURL {
	if strings.HasPrefix(u, "https://") || strings.HasPrefix(u, "http://") {
		return templ.SafeURL(u)
	}
	return ""
}

var matchedByText = map[string]string{
	"distro":        "OS package",
	"purl":          "package URL",
	"cpe":           "CPE",
	"guessed-cpe":   "CPE guessed from name and publisher",
	"windows-build": "Windows build",
}

func matchedBy(s string) string {
	if t, ok := matchedByText[s]; ok {
		return t
	}
	return s
}

func feedLine(f db.VulnFeed) string {
	name := map[string]string{"grype": "Vulnerability database (Grype, with CISA KEV and EPSS)", "msrc": "Microsoft security updates"}[f.Name]
	if name == "" {
		name = f.Name
	}
	switch {
	case f.Name == "grype" && f.BuiltAt != nil:
		return fmt.Sprintf("%s: built %s, checked %s", name, f.BuiltAt.Format("2006-01-02"), ago(f.UpdatedAt))
	case f.Name == "msrc" && f.Version != "":
		return fmt.Sprintf("%s: up to %s, checked %s", name, f.Version, ago(f.UpdatedAt))
	}
	return name + ": not loaded yet"
}

type pgtypeDate = pgtype.Date

func uniqueAssets(rows []db.VulnerabilityAssetsRow) map[int64]bool {
	m := map[int64]bool{}
	for _, r := range rows {
		m[r.AssetID] = true
	}
	return m
}

func vulnTabLabel(v assetView) string {
	if v.VulnCounts.Total == 0 {
		return "Vulnerabilities"
	}
	if v.VulnCounts.Kev > 0 {
		return fmt.Sprintf("Vulnerabilities (%d, %d KEV)", v.VulnCounts.Total, v.VulnCounts.Kev)
	}
	return fmt.Sprintf("Vulnerabilities (%d)", v.VulnCounts.Total)
}
