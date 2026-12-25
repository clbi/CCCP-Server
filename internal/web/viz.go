package web

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/a-h/templ"

	"github.com/clbi/CCCP-Server/internal/db"
	"github.com/clbi/CCCP-Server/internal/priority"
)

// Charts other than trends: gauges, segmented bars, columns, the vulnerability scatter and heat maps. Same
// rules as chart.go: SVG from the server, colours from CSS classes, data-tip for the tooltip in app.js.

type pathKey struct{}

// withPath lets the layout mark the current page in the navigation.
func withPath(r *http.Request) context.Context {
	return context.WithValue(r.Context(), pathKey{}, r.URL.Path)
}

func navClass(ctx context.Context, href string) string {
	p, _ := ctx.Value(pathKey{}).(string)
	if p == href || (href != "/" && strings.HasPrefix(p, href+"/")) {
		return "active"
	}
	return ""
}

// gauge is a score from 0 to 100 on a three-quarter ring. A negative value means there is no score yet.
func gauge(label string, v float64) templ.Component {
	return raw(func() string {
		const sweep = 75.0 // percent of the circle
		text, on := "–", 0.0
		if v >= 0 {
			v = math.Min(v, 100)
			text, on = f(math.Round(v)), sweep*v/100
		}
		var b strings.Builder
		fmt.Fprintf(&b, `<svg class="gauge" viewBox="0 0 200 180" role="img" aria-label="%s: %s of 100">`, esc(label), text)
		fmt.Fprintf(&b, `<circle class="gauge-track" cx="100" cy="100" r="82" pathLength="100" stroke-dasharray="%s 100" transform="rotate(135 100 100)"/>`, f(sweep))
		if on > 0 {
			fmt.Fprintf(&b, `<circle class="gauge-value" cx="100" cy="100" r="82" stroke="url(#grad-accent)" pathLength="100" stroke-dasharray="%s 100" transform="rotate(135 100 100)"/>`, f(on))
		}
		fmt.Fprintf(&b, `<text class="gauge-number" x="100" y="116" text-anchor="middle">%s</text><text class="gauge-unit" x="100" y="142" text-anchor="middle">of 100</text></svg>`, text)
		return b.String()
	})
}

// scoreOr turns an optional score into a gauge value.
func scoreOr(v *float64) float64 {
	if v == nil {
		return -1
	}
	return *v
}

// part is one part of a whole.
type part struct {
	Name  string
	Class string // c-crit, c-high, c-med, c-low, c-ok, c-accent, c-muted
	N     int32
	Href  string
}

func total(ps []part) (n int32) {
	for _, p := range ps {
		n += p.N
	}
	return n
}

// minPart is the least width of a part, in percent of the bar.
const minPart = 1.0

// segBar is a bar split into parts in proportion to their counts. The list beside it carries the numbers.
func segBar(label string, ps []part) templ.Component { return segBarOf(label, ps, total(ps)) }

// segBarOf draws the parts against a larger whole, so that several bars share one scale.
func segBarOf(label string, ps []part, whole int32) templ.Component {
	return raw(func() string {
		sum := total(ps)
		var b strings.Builder
		names := make([]string, len(ps))
		for i, p := range ps {
			names[i] = fmt.Sprintf("%s %d", p.Name, p.N)
		}
		fmt.Fprintf(&b, `<svg class="segbar" role="img" aria-label="%s: %s">`, esc(label), esc(strings.Join(names, ", ")))
		if sum == 0 {
			b.WriteString(`<rect class="c-track" width="100%" height="100%"/>`)
		}
		// Every part gets a sliver, so that one critical failure among thousands can still be seen. The rest of
		// the bar is shared in proportion.
		spare := 100.0
		for _, p := range ps {
			if p.N > 0 {
				spare -= minPart
			}
		}
		at := 0.0
		for _, p := range ps {
			if p.N == 0 {
				continue
			}
			w := minPart + float64(p.N)*spare/float64(max(whole, sum))
			fmt.Fprintf(&b, `<rect class="%s" x="%.2f%%" width="%.2f%%" height="100%%" data-tip="%s"/>`, esc(p.Class), at, w, esc(fmt.Sprintf("%s: %d (%s)", p.Name, p.N, pct(p.N, sum))))
			at += w
		}
		b.WriteString(`</svg>`)
		return b.String()
	})
}

// meter is a thin bar filled to part/whole. It repeats a number next to it, so it is hidden from screen readers.
func meter(class string, part, whole float64) templ.Component {
	return raw(func() string {
		w := 0.0
		if whole > 0 {
			w = math.Max(0, math.Min(100, part*100/whole))
		}
		return fmt.Sprintf(`<svg class="meter" aria-hidden="true"><rect class="c-track" width="100%%" height="100%%" rx="3"/><rect class="%s" width="%.2f%%" height="100%%" rx="3"/></svg>`, esc(class), w)
	})
}

func scoreMeter(s *float64) templ.Component {
	if s == nil {
		return templ.NopComponent
	}
	return meter("c-accent", *s, 100)
}

// sparkline is the shape of a trend, without axes.
func sparkline(class string, vs []float64) templ.Component {
	return raw(func() string {
		if len(vs) < 2 {
			return ""
		}
		lo, hi := slices.Min(vs), slices.Max(vs)
		if hi == lo {
			lo, hi = lo-1, hi+1
		}
		xy := make([]string, len(vs))
		for i, v := range vs {
			xy[i] = f(float64(i)*120/float64(len(vs)-1)) + "," + f(3+22*(1-(v-lo)/(hi-lo)))
		}
		line := strings.Join(xy, " ")
		return fmt.Sprintf(`<svg class="spark %s" viewBox="0 0 120 28" preserveAspectRatio="none" aria-hidden="true"><polygon fill="url(#wash-%s)" points="0,28 %s 120,28"/><polyline points="%s"/></svg>`,
			esc(class), esc(class), line, line)
	})
}

// kpi is a number with its trend over the chosen range.
type kpi struct {
	Label, Value, Href string
	Class              string    // colour of the number
	Line               string    // series class of the sparkline
	Trend              []float64 // oldest first
	Days               int       // how far back the trend starts
	UpIsGood, Neutral  bool
	Part, Whole        int32 // a share, drawn as a meter when there is no trend
}

func (k kpi) change() (text, class string) {
	if len(k.Trend) < 2 || k.Days < 1 {
		return "", ""
	}
	d := math.Round(k.Trend[len(k.Trend)-1]) - math.Round(k.Trend[0])
	switch {
	case d == 0:
		return fmt.Sprintf("±0 in %d days", k.Days), "delta"
	case k.Neutral:
		class = "delta"
	case (d > 0) == k.UpIsGood:
		class = "delta better"
	default:
		class = "delta worse"
	}
	arrow := "▲ +"
	if d < 0 {
		arrow = "▼ −"
	}
	return fmt.Sprintf("%s%d in %d days", arrow, int(math.Abs(d)), k.Days), class
}

func fleetKPIs(v dashboardView) []kpi {
	days := 0
	if n := len(v.Trend); n > 1 {
		days = int(v.Trend[n-1].Day.Sub(v.Trend[0].Day) / dayLen)
	}
	trend := func(get func(db.FleetDaily) int32) []float64 {
		out := make([]float64, len(v.Trend))
		for i, r := range v.Trend {
			out[i] = float64(get(r))
		}
		return out
	}
	return []kpi{
		{Label: "Machines", Value: fmt.Sprint(v.Now.Assets), Href: "/assets", Line: "s-accent", Neutral: true, Days: days,
			Trend: trend(func(r db.FleetDaily) int32 { return r.Assets })},
		{Label: "Machines with critical failures", Value: fmt.Sprint(v.Now.AssetsWithCritical), Class: sevClass("Critical", v.Now.AssetsWithCritical), Line: "s-crit", Days: days,
			Trend: trend(func(r db.FleetDaily) int32 { return r.AssetsWithCritical })},
		{Label: "Machines with high failures", Value: fmt.Sprint(v.Now.AssetsWithHigh), Class: sevClass("High", v.Now.AssetsWithHigh), Line: "s-high", Days: days,
			Trend: trend(func(r db.FleetDaily) int32 { return r.AssetsWithHigh })},
		{Label: "Reported in the last 7 days", Value: fmt.Sprintf("%d / %d", v.Now.Scanned7d, v.Now.Assets), Part: v.Now.Scanned7d, Whole: v.Now.Assets, Line: "c-accent"},
		{Label: "Machines with known exploited CVEs", Value: fmt.Sprint(v.Vulns.AssetsWithKev), Class: sevClass("Critical", v.Vulns.AssetsWithKev), Href: "/vulnerabilities?kev=1",
			Part: v.Vulns.AssetsWithKev, Whole: v.Now.Assets, Line: "c-crit"},
		{Label: "Machines with critical CVEs", Value: fmt.Sprint(v.Vulns.AssetsWithCritical), Class: sevClass("High", v.Vulns.AssetsWithCritical), Href: "/vulnerabilities",
			Part: v.Vulns.AssetsWithCritical, Whole: v.Now.Assets, Line: "c-high"},
	}
}

// scoreChange is how the average score moved over the shown trend.
func scoreChange(rows []db.FleetDaily) (text, class string) {
	s := fleetScoreSeries(rows).Points
	if len(s) < 2 {
		return "", ""
	}
	first, last := s[0], s[len(s)-1]
	d := math.Round((last.V-first.V)*10) / 10
	days := int(last.Day.Sub(first.Day) / dayLen)
	switch {
	case d > 0:
		return fmt.Sprintf("▲ +%s points in %d days", f(d), days), "delta better"
	case d < 0:
		return fmt.Sprintf("▼ −%s points in %d days", f(-d), days), "delta worse"
	}
	return fmt.Sprintf("±0 in %d days", days), "delta"
}

func bucketParts(n map[string]int32) []part {
	classes := map[string]string{"patch-now": "c-crit", "high": "c-high", "medium": "c-med", "low": "c-low"}
	var out []part
	for _, b := range priority.Buckets {
		out = append(out, part{Name: bucketLabel(b), Class: classes[b], N: n[b], Href: "/priority?bucket=" + b})
	}
	return out
}

func severityParts(crit, high, med, low int32) []part {
	return []part{{Name: "Critical", Class: "c-crit", N: crit}, {Name: "High", Class: "c-high", N: high},
		{Name: "Medium", Class: "c-med", N: med}, {Name: "Low", Class: "c-low", N: low}}
}

func vulnSeverityParts(rows []db.VulnSeverityCountsRow) []part {
	ps := append(severityParts(0, 0, 0, 0), part{Name: "Other or unknown", Class: "c-muted"})
	for _, r := range rows {
		i := slices.Index(sevNames[:4], r.Severity)
		if i < 0 {
			i = 4
		}
		ps[i].N += r.Vulns
	}
	if ps[4].N == 0 {
		ps = ps[:4]
	}
	return ps
}

// Status changes over time.

// changeUnit is the column width that keeps the change chart readable for a range in days.
func changeUnit(days int) string {
	switch {
	case days <= 90:
		return "day"
	case days <= 365:
		return "week"
	}
	return "month"
}

func periodStart(unit string, t time.Time) time.Time {
	switch unit {
	case "week": // Monday, like date_trunc
		return t.AddDate(0, 0, -(int(t.Weekday())+6)%7)
	case "month":
		return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
	}
	return t
}

func nextPeriod(unit string, t time.Time) time.Time {
	switch unit {
	case "week":
		return t.AddDate(0, 0, 7)
	case "month":
		return t.AddDate(0, 1, 0)
	}
	return t.AddDate(0, 0, 1)
}

func periodLabel(unit string, t time.Time) string {
	switch unit {
	case "week":
		return "Week of " + t.Format("2 Jan 2006")
	case "month":
		return t.Format("January 2006")
	}
	return t.Format("2 Jan 2006")
}

// changesChart has new failures above the line and fixes below it.
func changesChart(rows []db.ChangesByPeriodRow, unit string, since, until time.Time) templ.Component {
	return raw(func() string { return renderChanges(rows, unit, since, until) })
}

func renderChanges(rows []db.ChangesByPeriodRow, unit string, since, until time.Time) string {
	if len(rows) == 0 {
		return `<p class="muted small chart-empty">No check has changed status in this period.</p>`
	}
	// Changes are kept as long as scans, which is shorter than the longest range: start at the oldest one there.
	if unit == "month" && rows[0].Period.After(since) {
		since = rows[0].Period
	}
	got := map[string]db.ChangesByPeriodRow{}
	for _, r := range rows {
		got[r.Period.Format(time.DateOnly)] = r
	}
	var cols []db.ChangesByPeriodRow
	maxUp, maxDown := 0.0, 0.0
	for t := periodStart(unit, since); !t.After(until); t = nextPeriod(unit, t) {
		r := got[t.Format(time.DateOnly)]
		r.Period = t
		cols = append(cols, r)
		maxUp, maxDown = math.Max(maxUp, float64(r.NewFailures)), math.Max(maxDown, float64(r.Fixed))
	}
	step := math.Max(1, niceStep((maxUp+maxDown)/gridLines))
	up, down := math.Ceil(maxUp/step), math.Ceil(maxDown/step)
	plotW := chartWidth - padL - padR
	slot := plotW / float64(len(cols))
	bar := math.Max(1, math.Min(24, slot-2))
	unitH := plotH / ((up + down) * step)
	zero := padT + up*step*unitH

	var b strings.Builder
	fmt.Fprintf(&b, `<svg class="chart" viewBox="0 0 %s %s" role="img" aria-label="New failures and fixed checks per %s">`, f(chartWidth), f(chartH), unit)
	for i := -down; i <= up; i++ {
		class := "grid"
		if i == 0 {
			class = "grid zero"
		}
		y := zero - i*step*unitH
		fmt.Fprintf(&b, `<line class="%s" x1="%s" x2="%s" y1="%s" y2="%s"/>`, class, f(padL), f(chartWidth-padR), f(y), f(y))
		fmt.Fprintf(&b, `<text class="axis" x="%s" y="%s" text-anchor="end">%s</text>`, f(padL-8), f(y+4), f(math.Abs(i*step)))
	}
	var table [][]string
	for i, c := range cols {
		x := padL + float64(i)*slot
		h1, h2 := float64(c.NewFailures)*unitH, float64(c.Fixed)*unitH
		fmt.Fprintf(&b, `<g class="col" data-tip="%s"><rect class="hit" x="%s" y="%s" width="%s" height="%s"/>`,
			esc(fmt.Sprintf("%s\n%d new failures\n%d fixed", periodLabel(unit, c.Period), c.NewFailures, c.Fixed)), f(x), f(padT), f(slot), f(plotH))
		bx := x + (slot-bar)/2
		if h1 > 0 {
			fmt.Fprintf(&b, `<path class="c-crit" d="%s"/>`, columnPath(bx, zero-1, bar, -h1))
		}
		if h2 > 0 {
			fmt.Fprintf(&b, `<path class="c-ok" d="%s"/>`, columnPath(bx, zero+1, bar, h2))
		}
		b.WriteString(`</g>`)
		table = append(table, []string{periodLabel(unit, c.Period), fmt.Sprint(c.NewFailures), fmt.Sprint(c.Fixed)})
	}
	fmt.Fprintf(&b, `<text class="axis" x="%s" y="%s">%s</text>`, f(padL), f(chartH-8), cols[0].Period.Format("2 Jan 2006"))
	if len(cols) > 1 {
		fmt.Fprintf(&b, `<text class="axis" x="%s" y="%s" text-anchor="end">%s</text>`, f(chartWidth-padR), f(chartH-8), cols[len(cols)-1].Period.Format("2 Jan 2006"))
	}
	b.WriteString(`</svg><ul class="legend"><li class="s-crit">New failures (up)</li><li class="s-ok">Fixed (down)</li></ul>`)
	slices.Reverse(table)
	b.WriteString(tableTwin([]string{"Period", "New failures", "Fixed"}, table))
	return b.String()
}

// columnPath is a column from the baseline y with height h (negative: upwards), rounded at its far end.
func columnPath(x, y, w, h float64) string {
	r := math.Min(math.Min(4, w/2), math.Abs(h))
	s := 1.0
	if h < 0 {
		s = -1
	}
	return fmt.Sprintf("M%s %sV%sQ%s %s %s %sH%sQ%s %s %s %sV%sZ", f(x), f(y), f(y+h-s*r), f(x), f(y+h), f(x+r), f(y+h), f(x+w-r), f(x+w), f(y+h), f(x+w), f(y+h-s*r), f(y))
}

// column is one bar of a column chart.
type column struct {
	Label, Tip string
	N          int32
}

func columnChart(label, rowName, colName string, cols []column) templ.Component {
	return raw(func() string {
		var most int32
		for _, c := range cols {
			most = max(most, c.N)
		}
		if most == 0 {
			return `<p class="muted small chart-empty">Nothing to show yet.</p>`
		}
		const base, top = chartH - padB, 26.0
		slot := (chartWidth - 2*padR) / float64(len(cols))
		bar := math.Min(56, slot*0.62)
		var b strings.Builder
		fmt.Fprintf(&b, `<svg class="chart" viewBox="0 0 %s %s" role="img" aria-label="%s">`, f(chartWidth), f(chartH), esc(label))
		fmt.Fprintf(&b, `<line class="grid zero" x1="%s" x2="%s" y1="%s" y2="%s"/>`, f(padR), f(chartWidth-padR), f(base), f(base))
		var table [][]string
		for i, c := range cols {
			x := padR + float64(i)*slot
			h := (base - top) * float64(c.N) / float64(most)
			fmt.Fprintf(&b, `<g class="col" data-tip="%s"><rect class="hit" x="%s" y="%s" width="%s" height="%s"/>`, esc(c.Tip), f(x), f(padT), f(slot), f(base-padT))
			if c.N > 0 {
				fmt.Fprintf(&b, `<path class="c-accent" d="%s"/>`, columnPath(x+(slot-bar)/2, base, bar, -h))
			}
			if c.N > 0 {
				fmt.Fprintf(&b, `<text class="cap" x="%s" y="%s" text-anchor="middle">%d</text>`, f(x+slot/2), f(base-h-7), c.N)
			}
			b.WriteString(`</g>`)
			class := "axis"
			if len(cols) > 5 && i%2 == 1 {
				class = "axis every-other" // hidden on narrow screens, where the labels would touch
			}
			fmt.Fprintf(&b, `<text class="%s" x="%s" y="%s" text-anchor="middle">%s</text>`, class, f(x+slot/2), f(chartH-8), esc(c.Label))
			table = append(table, []string{c.Label, fmt.Sprint(c.N)})
		}
		b.WriteString(`</svg>`)
		b.WriteString(tableTwin([]string{rowName, colName}, table))
		return b.String()
	})
}

func scoreColumns(rows []db.ScoreDistributionRow) []column {
	out := make([]column, 10)
	for i := range out {
		out[i].Label = fmt.Sprintf("%d–%d", i*10, i*10+9)
	}
	out[9].Label = "90–100"
	for _, r := range rows {
		if r.Bin >= 0 && int(r.Bin) < len(out) {
			out[r.Bin].N = r.Assets
		}
	}
	for i := range out {
		out[i].Tip = fmt.Sprintf("Score %s\n%d machines", out[i].Label, out[i].N)
	}
	return out
}

func ageColumns(a db.VulnAgesRow) []column {
	out := []column{{Label: "7 days or less", N: a.Week}, {Label: "8–30 days", N: a.Month}, {Label: "31–90 days", N: a.Quarter}, {Label: "Over 90 days", N: a.Older}}
	for i := range out {
		out[i].Tip = fmt.Sprintf("Known for %s\n%d open findings", strings.ToLower(out[i].Label), out[i].N)
	}
	return out
}

// scatterMinEPSS is the bottom of the logarithmic EPSS axis; lower values sit on it.
const scatterMinEPSS = 0.0001

// vulnScatter places every vulnerability by how bad it is (CVSS) and how likely it is to be exploited (EPSS).
func vulnScatter(rows []db.ListVulnerabilitiesRow) templ.Component {
	return raw(func() string { return renderScatter(rows) })
}

func renderScatter(rows []db.ListVulnerabilitiesRow) string {
	const w, h, left, bottom = chartWide, 340.0, 58.0, 48.0
	x := func(v float64) float64 { return left + (w-left-padR)*math.Max(0, math.Min(10, v))/10 }
	y := func(v float64) float64 {
		v = math.Max(scatterMinEPSS, math.Min(1, v))
		return padT + (h-padT-bottom)*(math.Log10(v)/math.Log10(scatterMinEPSS))
	}
	var plain, kev strings.Builder
	shown := 0
	for _, r := range rows {
		if r.Cvss == nil || r.Epss == nil {
			continue
		}
		shown++
		tip := fmt.Sprintf("%s\nCVSS %s, EPSS %s\n%d machines", r.ID, cvss(r.Cvss), epss(r.Epss), r.Assets)
		b, class := &plain, "dot"
		if r.Kev {
			b, class = &kev, "dot kev"
			tip += "\nKnown exploited"
		}
		cx, cy, rad := x(*r.Cvss), y(*r.Epss), math.Min(14, 4+math.Sqrt(float64(r.Assets)))
		fmt.Fprintf(b, `<a href="%s" tabindex="-1" data-tip="%s"><circle class="hit" cx="%s" cy="%s" r="12"/>`,
			esc(string(vulnURL(r.ID))), esc(tip), f(cx), f(cy))
		if r.Kev { // a diamond, so exploited ones stand out without colour too
			fmt.Fprintf(b, `<path class="%s" d="M%s %sL%s %sL%s %sL%s %sZ"/></a>`, class, f(cx), f(cy-rad-1), f(cx+rad+1), f(cy), f(cx), f(cy+rad+1), f(cx-rad-1), f(cy))
		} else {
			fmt.Fprintf(b, `<circle class="%s" cx="%s" cy="%s" r="%s"/></a>`, class, f(cx), f(cy), f(rad))
		}
	}
	if shown == 0 {
		return `<p class="muted small chart-empty">No vulnerability in this list has both a CVSS and an EPSS score.</p>`
	}
	var b strings.Builder
	fmt.Fprintf(&b, `<div class="scroll-x"><svg class="chart scatter" viewBox="0 0 %s %s" role="img" aria-label="Vulnerabilities by CVSS and EPSS score">`, f(w), f(h))
	fmt.Fprintf(&b, `<rect class="zone" x="%s" y="%s" width="%s" height="%s" rx="6"/><text class="zone-label" x="%s" y="%s" text-anchor="end">CVSS 7+ and EPSS 10%%+</text>`,
		f(x(7)), f(y(1)), f(x(10)-x(7)), f(y(0.1)-y(1)), f(x(7)-10), f(y(1)+20))
	for _, g := range []struct {
		v     float64
		label string
	}{{1, "100%"}, {0.1, "10%"}, {0.01, "1%"}, {0.001, "0.1%"}, {0.0001, "0.01%"}} {
		fmt.Fprintf(&b, `<line class="grid" x1="%s" x2="%s" y1="%s" y2="%s"/><text class="axis" x="%s" y="%s" text-anchor="end">%s</text>`,
			f(left), f(w-padR), f(y(g.v)), f(y(g.v)), f(left-8), f(y(g.v)+4), g.label)
	}
	for v := 0.0; v <= 10; v += 2 {
		fmt.Fprintf(&b, `<text class="axis" x="%s" y="%s" text-anchor="middle">%s</text>`, f(x(v)), f(h-bottom+20), f(v))
	}
	fmt.Fprintf(&b, `<text class="axis" x="%s" y="%s" text-anchor="middle">CVSS: how bad it is</text>`, f(left+(w-left-padR)/2), f(h-6))
	b.WriteString(plain.String())
	b.WriteString(kev.String())
	b.WriteString(`</svg></div><ul class="legend"><li class="s-crit diamond">Known exploited (CISA KEV)</li><li class="s-accent round">Other vulnerabilities</li><li class="plain">Up: more likely to be exploited in 30 days (EPSS, logarithmic). Larger: more machines.</li></ul>`)
	if shown < len(rows) {
		fmt.Fprintf(&b, `<p class="muted small">%d of %d have both scores and are drawn. The list below has them all.</p>`, shown, len(rows))
	}
	return b.String()
}

// Heat maps.

// heatClass shades a share from 0 to 1 in six steps.
func heatClass(share float64) string {
	switch {
	case share <= 0:
		return "heat h0"
	case share < 0.1:
		return "heat h1"
	case share < 0.25:
		return "heat h2"
	case share < 0.5:
		return "heat h3"
	case share < 0.75:
		return "heat h4"
	}
	return "heat h5"
}

type themeGroup struct {
	Theme string
	Rows  []db.ControlsNowRow
}

// byTheme groups controls by ISO theme, both in natural order.
func byTheme(rows []db.ControlsNowRow) []themeGroup {
	rows = slices.Clone(rows)
	sortControls(rows)
	var out []themeGroup
	for _, r := range rows {
		theme := r.Theme
		if theme == "" {
			theme = "Other"
		}
		i := slices.IndexFunc(out, func(g themeGroup) bool { return g.Theme == theme })
		if i < 0 {
			i, out = len(out), append(out, themeGroup{Theme: theme})
		}
		out[i].Rows = append(out[i].Rows, r)
	}
	return out
}

func controlShare(c db.ControlsNowRow) float64 {
	if n := c.Compliant + c.Failing; n > 0 {
		return float64(c.Failing) / float64(n)
	}
	return 0
}

func controlTip(c db.ControlsNowRow) string {
	return fmt.Sprintf("%s %s\n%d of %d machines failing", c.ControlID, c.Title, c.Failing, c.Compliant+c.Failing)
}

// matrixCell counts the listed machines with one criticality and exposure.
func matrixCell(rows []db.PriorityListRow, criticality, exposure string) (n int) {
	for _, r := range rows {
		if r.Criticality == criticality && r.Exposure == exposure {
			n++
		}
	}
	return n
}

func share(n, of int) float64 {
	if of <= 0 {
		return 0
	}
	return float64(n) / float64(of)
}

// categoryBar is the failing results of one check category, split by severity.
type categoryBar struct {
	Name  string
	Parts []part
	N     int32
}

// failingByCategory sums failing results per category, worst first, at most ten.
func failingByCategory(rows []db.ListChecksOverviewRow) []categoryBar {
	idx := map[string]int{}
	var out []categoryBar
	for _, r := range rows {
		if r.Failing == 0 || r.SevRank < 0 || r.SevRank > 3 {
			continue
		}
		i, ok := idx[r.Category]
		if !ok {
			i = len(out)
			idx[r.Category] = i
			out = append(out, categoryBar{Name: r.Category, Parts: severityParts(0, 0, 0, 0)})
		}
		out[i].Parts[r.SevRank].N += r.Failing
		out[i].N += r.Failing
	}
	slices.SortStableFunc(out, func(a, b categoryBar) int { return int(b.N - a.N) })
	return out[:min(len(out), 10)]
}

func (p part) url() templ.SafeURL { return templ.SafeURL(p.Href) }

func checkURL(id string) templ.SafeURL   { return templ.SafeURL("/checks/" + url.PathEscape(id)) }
func controlURL(id string) templ.SafeURL { return templ.SafeURL("/controls/" + url.PathEscape(id)) }
