package web

import (
	"strings"
	"testing"
	"time"

	"github.com/clbi/CCCP-Server/internal/db"
)

func day(s string) time.Time { t, _ := time.Parse("2006-01-02", s); return t }

func TestChartEmpty(t *testing.T) {
	if got := renderChart(chartOpts{}, []series{{Name: "x"}}); !strings.Contains(got, "No history yet") {
		t.Fatalf("empty chart: %s", got)
	}
}

func TestChartGapsAndEscaping(t *testing.T) {
	s := series{Name: `<script>`, Class: "s-crit", Points: []point{
		{day("2026-01-01"), 1}, {day("2026-01-02"), 2}, // a line
		{day("2026-01-20"), 5}, // alone after a gap: a marker, no line
	}}
	got := renderChart(chartOpts{Label: `a "b"`, Min: ptr(0), Integer: true}, []series{s, {Name: "y", Class: "s-ok", Points: []point{{day("2026-01-01"), 0}}}})
	if strings.Contains(got, "<script>") {
		t.Fatal("series name not escaped")
	}
	if n := strings.Count(got, "<polyline"); n != 1 {
		t.Fatalf("%d lines, want 1 (the gap breaks the series)", n)
	}
	if !strings.Contains(got, `aria-label="a &#34;b&#34;"`) {
		t.Fatalf("label: %s", got)
	}
	if !strings.Contains(got, `class="legend"`) {
		t.Fatal("two series need a legend")
	}
}

func TestNiceStep(t *testing.T) {
	for raw, want := range map[float64]float64{0.3: 0.5, 7: 10, 12: 20, 25: 50, 0: 1} {
		if got := niceStep(raw); got != want {
			t.Errorf("niceStep(%v) = %v, want %v", raw, got, want)
		}
	}
}

func TestControlOrder(t *testing.T) {
	ids := []string{"5.10", "8.1", "5.9", "7.14", "5.1"}
	want := []string{"5.1", "5.9", "5.10", "7.14", "8.1"}
	for i := range ids {
		for j := range ids {
			if (i < j) != controlLess(want[i], want[j]) && i != j {
				t.Fatalf("controlLess(%s, %s) wrong", want[i], want[j])
			}
		}
	}
}

func TestDelta(t *testing.T) {
	cases := []struct {
		now, before int32
		text, class string
	}{{5, 3, "+2", "delta worse"}, {3, 5, "-2", "delta better"}, {4, 4, "±0", "delta"}, {4, -1, "", "delta"}}
	for _, c := range cases {
		if delta(c.now, c.before) != c.text || deltaClass(c.now, c.before) != c.class {
			t.Errorf("delta(%d, %d) = %q %q", c.now, c.before, delta(c.now, c.before), deltaClass(c.now, c.before))
		}
	}
	if parseRange("365") != 365 || parseRange("7") != 90 || parseRange("") != 90 {
		t.Error("parseRange")
	}
}

func TestStackedChart(t *testing.T) {
	a := series{Name: "a", Class: "s-crit", Points: []point{{day("2026-01-01"), 1}, {day("2026-01-02"), 2}, {day("2026-01-20"), 4}}}
	c := series{Name: "b", Class: "s-high", Points: []point{{day("2026-01-01"), 10}, {day("2026-01-02"), 20}, {day("2026-01-20"), 5}}}
	_, up := stack([]series{a, c})
	if up[1][0].V != 11 || up[1][1].V != 22 || up[1][2].V != 9 {
		t.Fatalf("stacked edges: %v", up[1])
	}
	got := renderChart(chartOpts{Min: ptr(0), Integer: true, Stacked: true}, []series{a, c})
	if n := strings.Count(got, "<polygon"); n != 2 {
		t.Errorf("%d areas, want one per series before the gap", n)
	}
	if n := strings.Count(got, "<rect"); n != 2 {
		t.Errorf("%d columns, want one per series for the lone day", n)
	}
	if !strings.Contains(got, "<td>2026-01-20</td><td class=\"num\">4</td><td class=\"num\">5</td>") {
		t.Error("the table must show the values, not the stacked sums")
	}
}

func TestChangesChart(t *testing.T) {
	rows := []db.ChangesByPeriodRow{{Period: day("2026-01-05"), NewFailures: 3, Fixed: 7}}
	got := renderChanges(rows, "week", day("2026-01-01"), day("2026-01-14"))
	// 29 December, 5 January and 12 January; only the middle one has columns.
	if n := strings.Count(got, `class="col"`); n != 3 {
		t.Errorf("%d weeks, want 3", n)
	}
	if strings.Count(got, `class="c-crit"`) != 1 || strings.Count(got, `class="c-ok"`) != 1 {
		t.Errorf("columns: %s", got)
	}
	if !strings.Contains(got, "Week of 5 Jan 2026\n3 new failures\n7 fixed") {
		t.Error("tooltip")
	}
	if got := renderChanges(nil, "day", day("2026-01-01"), day("2026-01-14")); !strings.Contains(got, "No check has changed") {
		t.Errorf("empty: %s", got)
	}
}

func TestScatter(t *testing.T) {
	rows := []db.ListVulnerabilitiesRow{
		{ID: `CVE-1"><script>`, Cvss: ptr(9.8), Epss: ptr(0.9), Kev: true, Assets: 3},
		{ID: "CVE-2", Cvss: ptr(5), Epss: ptr(0), Assets: 1},
		{ID: "CVE-3", Cvss: ptr(5)},
	}
	got := renderScatter(rows)
	if strings.Contains(got, "<script>") {
		t.Fatal("id not escaped")
	}
	if strings.Count(got, `class="dot kev"`) != 1 || strings.Count(got, `class="dot"`) != 1 {
		t.Error("one exploited and one other dot expected")
	}
	if strings.Contains(got, "NaN") || strings.Contains(got, "Inf") {
		t.Error("an EPSS of zero must sit on the axis")
	}
	if !strings.Contains(got, "2 of 3 have both scores") {
		t.Error("the undrawn vulnerability must be mentioned")
	}
}

func TestParts(t *testing.T) {
	ps := vulnSeverityParts([]db.VulnSeverityCountsRow{{Severity: "High", Vulns: 2}, {Severity: "Negligible", Vulns: 1}, {Severity: "", Vulns: 4}})
	if len(ps) != 5 || ps[1].N != 2 || ps[4].N != 5 {
		t.Errorf("severities: %v", ps)
	}
	cats := failingByCategory([]db.ListChecksOverviewRow{
		{Category: "A", SevRank: 0, Failing: 1}, {Category: "B", SevRank: 1, Failing: 5}, {Category: "A", SevRank: 3, Failing: 2}, {Category: "C", SevRank: 1},
	})
	if len(cats) != 2 || cats[0].Name != "B" || cats[1].N != 3 || cats[1].Parts[3].N != 2 {
		t.Errorf("categories: %v", cats)
	}
	if text, class := (kpi{Trend: []float64{5, 3}, Days: 30}).change(); text != "▼ −2 in 30 days" || class != "delta better" {
		t.Errorf("change: %q %q", text, class)
	}
}
