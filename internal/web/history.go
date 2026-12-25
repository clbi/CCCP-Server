package web

import (
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/clbi/CCCP-Server/internal/auth"
	"github.com/clbi/CCCP-Server/internal/db"
)

// compareDays is how far back "change" columns look (failing now versus this many days ago).
const compareDays = 30

type dashboardView struct {
	Range       int
	Now         db.FleetNowRow
	Trend       []db.FleetDaily
	Changes     db.ChangeCountsRow
	Recent      []db.RecentChangesRow
	TopChecks   []db.TopFailingChecksRow
	Controls    []db.ControlsNowRow
	WorstCtrls  []db.ControlsNowRow
	CompareDays int
	Vulns       db.FleetVulnCountsRow
	Buckets     map[string]int32
	Scores      []db.ScoreDistributionRow
	Platforms   []db.PlatformScoresRow
	Periods     []db.ChangesByPeriodRow
	VulnSevs    []db.VulnSeverityCountsRow
}

func (h *Web) dashboard(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := db.New(h.Pool)
	v := dashboardView{Range: parseRange(r.URL.Query().Get("range")), CompareDays: compareDays}
	compare := today().AddDate(0, 0, -compareDays)
	var err error
	if v.Now, err = q.FleetNow(ctx); err != nil {
		h.fail(w, err)
		return
	}
	counts, err := q.BucketCounts(ctx)
	if err != nil {
		h.fail(w, err)
		return
	}
	v.Buckets = map[string]int32{}
	for _, c := range counts {
		v.Buckets[c.Bucket] = c.Assets
	}
	if v.Vulns, err = q.FleetVulnCounts(ctx); err != nil {
		h.fail(w, err)
		return
	}
	if v.Trend, err = q.FleetTrend(ctx, today().AddDate(0, 0, -v.Range)); err != nil {
		h.fail(w, err)
		return
	}
	if v.Scores, err = q.ScoreDistribution(ctx); err != nil {
		h.fail(w, err)
		return
	}
	if v.Platforms, err = q.PlatformScores(ctx); err != nil {
		h.fail(w, err)
		return
	}
	since := periodStart(changeUnit(v.Range), today().AddDate(0, 0, -v.Range))
	if v.Periods, err = q.ChangesByPeriod(ctx, db.ChangesByPeriodParams{Unit: changeUnit(v.Range), Since: since}); err != nil {
		h.fail(w, err)
		return
	}
	if v.VulnSevs, err = q.VulnSeverityCounts(ctx); err != nil {
		h.fail(w, err)
		return
	}
	week := time.Now().Add(-7 * 24 * time.Hour)
	if v.Changes, err = q.ChangeCounts(ctx, week); err != nil {
		h.fail(w, err)
		return
	}
	if v.Recent, err = q.RecentChanges(ctx, db.RecentChangesParams{Since: week, Lim: 10}); err != nil {
		h.fail(w, err)
		return
	}
	if v.TopChecks, err = q.TopFailingChecks(ctx, db.TopFailingChecksParams{CompareDay: compare, Lim: 10}); err != nil {
		h.fail(w, err)
		return
	}
	if v.Controls, err = q.ControlsNow(ctx, compare); err != nil {
		h.fail(w, err)
		return
	}
	worst := append([]db.ControlsNowRow(nil), v.Controls...)
	sort.SliceStable(worst, func(i, j int) bool { return worst[i].Failing > worst[j].Failing })
	for _, c := range worst {
		if c.Failing == 0 || len(v.WorstCtrls) == 10 {
			break
		}
		v.WorstCtrls = append(v.WorstCtrls, c)
	}
	h.render(w, r, dashboardPage(auth.UserFrom(ctx), v))
}

func (h *Web) checks(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	rows, err := db.New(h.Pool).ListChecksOverview(r.Context(), q)
	if err != nil {
		h.fail(w, err)
		return
	}
	h.render(w, r, checksPage(auth.UserFrom(r.Context()), q, rows))
}

type checkView struct {
	Check   db.Check
	Range   int
	Status  string
	Trend   []db.CheckTrendRow
	Assets  []db.CheckAssetsRow
	Changes []db.CheckChangesRow
	Accepts []db.ListRiskAcceptancesRow
	Failing []assetChoice
}

func (h *Web) check(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := db.New(h.Pool)
	c, err := q.GetCheck(ctx, r.PathValue("id"))
	if errors.Is(err, pgx.ErrNoRows) {
		http.NotFound(w, r)
		return
	} else if err != nil {
		h.fail(w, err)
		return
	}
	v := checkView{Check: c, Range: parseRange(r.URL.Query().Get("range")), Status: "Fail"}
	if s, ok := r.URL.Query()["status"]; ok {
		v.Status = s[0]
	}
	if v.Trend, err = q.CheckTrend(ctx, db.CheckTrendParams{CheckID: c.ID, Since: today().AddDate(0, 0, -v.Range)}); err != nil {
		h.fail(w, err)
		return
	}
	if v.Assets, err = q.CheckAssets(ctx, db.CheckAssetsParams{CheckID: c.ID, Status: v.Status}); err != nil {
		h.fail(w, err)
		return
	}
	if v.Changes, err = q.CheckChanges(ctx, db.CheckChangesParams{CheckID: c.ID, Lim: 50}); err != nil {
		h.fail(w, err)
		return
	}
	if v.Accepts, err = h.acceptancesFor(r, "check", c.ID); err != nil {
		h.fail(w, err)
		return
	}
	failing, err := q.CheckAssets(ctx, db.CheckAssetsParams{CheckID: c.ID, Status: "Fail"})
	if err != nil {
		h.fail(w, err)
		return
	}
	for _, a := range failing {
		v.Failing = append(v.Failing, assetChoice{a.AssetID, a.DisplayName})
	}
	h.render(w, r, checkPage(auth.UserFrom(ctx), v))
}

func (h *Web) controls(w http.ResponseWriter, r *http.Request) {
	rows, err := db.New(h.Pool).ControlsNow(r.Context(), today().AddDate(0, 0, -compareDays))
	if err != nil {
		h.fail(w, err)
		return
	}
	sortControls(rows)
	h.render(w, r, controlsPage(auth.UserFrom(r.Context()), rows))
}

type controlView struct {
	ID     string
	Ctrl   *db.Control
	Range  int
	Trend  []db.ControlTrendRow
	Checks []db.ControlChecksRow
}

func (h *Web) control(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := db.New(h.Pool)
	v := controlView{ID: r.PathValue("id"), Range: parseRange(r.URL.Query().Get("range"))}
	c, err := q.GetControl(ctx, v.ID)
	if err == nil {
		v.Ctrl = &c
	} else if !errors.Is(err, pgx.ErrNoRows) {
		h.fail(w, err)
		return
	}
	if v.Checks, err = q.ControlChecks(ctx, v.ID); err != nil {
		h.fail(w, err)
		return
	}
	if v.Ctrl == nil && len(v.Checks) == 0 {
		http.NotFound(w, r)
		return
	}
	if v.Trend, err = q.ControlTrend(ctx, db.ControlTrendParams{ControlID: v.ID, Since: today().AddDate(0, 0, -v.Range)}); err != nil {
		h.fail(w, err)
		return
	}
	h.render(w, r, controlPage(auth.UserFrom(ctx), v))
}

// sortControls orders ISO control ids naturally: 5.9 before 5.10, 8.1 after 7.14.
func sortControls(rows []db.ControlsNowRow) {
	sort.SliceStable(rows, func(i, j int) bool { return controlLess(rows[i].ControlID, rows[j].ControlID) })
}

func controlLess(a, b string) bool {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for k := 0; k < len(pa) && k < len(pb); k++ {
		na, ea := strconv.Atoi(pa[k])
		nb, eb := strconv.Atoi(pb[k])
		if ea == nil && eb == nil {
			if na != nb {
				return na < nb
			}
			continue
		}
		if pa[k] != pb[k] {
			return pa[k] < pb[k]
		}
	}
	return len(pa) < len(pb)
}

// Series builders for the charts.

func fleetScoreSeries(rows []db.FleetDaily) series {
	s := series{Name: "Average weighted score", Class: "s-accent"}
	for _, r := range rows {
		if r.AvgWeightedScore != nil {
			s.Points = append(s.Points, point{r.Day, *r.AvgWeightedScore})
		}
	}
	return s
}

// fleetSeveritySeries is the number of failing checks on all machines, by severity.
func fleetSeveritySeries(rows []db.FleetDaily) []series {
	ss := severitySeries()
	for _, r := range rows {
		for i, n := range []int32{r.FailCritical, r.FailHigh, r.FailMedium, r.FailLow} {
			ss[i].Points = append(ss[i].Points, point{r.Day, float64(n)})
		}
	}
	return ss
}

func severitySeries() []series {
	return []series{{Name: "Critical", Class: "s-crit"}, {Name: "High", Class: "s-high"}, {Name: "Medium", Class: "s-med"}, {Name: "Low", Class: "s-low"}}
}

func checkSeries(rows []db.CheckTrendRow) []series {
	fail := series{Name: "Failing", Class: "s-crit"}
	pass := series{Name: "Passing", Class: "s-calm"}
	for _, r := range rows {
		fail.Points = append(fail.Points, point{r.Day, float64(r.Fail)})
		pass.Points = append(pass.Points, point{r.Day, float64(r.Pass)})
	}
	return []series{fail, pass}
}

func controlSeries(rows []db.ControlTrendRow) []series {
	fail := series{Name: "Machines failing", Class: "s-crit"}
	ok := series{Name: "Machines compliant", Class: "s-calm"}
	for _, r := range rows {
		fail.Points = append(fail.Points, point{r.Day, float64(r.AssetsFailing)})
		ok.Points = append(ok.Points, point{r.Day, float64(r.AssetsCompliant)})
	}
	return []series{fail, ok}
}

func assetScoreSeries(rows []db.AssetTrendRow) series {
	s := series{Name: "Weighted score", Class: "s-accent"}
	for _, r := range rows {
		if r.WeightedScore != nil {
			s.Points = append(s.Points, point{r.Day, *r.WeightedScore})
		}
	}
	return s
}

func assetFailSeries(rows []db.AssetTrendRow) []series {
	ss := severitySeries()
	for _, r := range rows {
		for i, n := range []int32{r.FailCritical, r.FailHigh, r.FailMedium, r.FailLow} {
			ss[i].Points = append(ss[i].Points, point{r.Day, float64(n)})
		}
	}
	return ss
}

// Template helpers.

var sevNames = []string{"Critical", "High", "Medium", "Low", ""}

func sevName(rank int32) string {
	if rank >= 0 && int(rank) < len(sevNames) {
		return sevNames[rank]
	}
	return ""
}

// delta describes the change from before to now; positive means more failing. Empty when unknown.
func delta(now, before int32) string {
	if before < 0 {
		return ""
	}
	switch d := now - before; {
	case d > 0:
		return "+" + strconv.Itoa(int(d))
	case d < 0:
		return strconv.Itoa(int(d))
	}
	return "±0"
}

func deltaClass(now, before int32) string {
	if before < 0 || now == before {
		return "delta"
	}
	if now > before {
		return "delta worse"
	}
	return "delta better"
}

func avgScore(v float64) string {
	if v < 0 {
		return "–"
	}
	return score(&v)
}

func pct(part, whole int32) string {
	if whole <= 0 {
		return "–"
	}
	return strconv.Itoa(int(float64(part)*100/float64(whole)+0.5)) + "%"
}

func changeClass(newStatus string) string {
	switch newStatus {
	case "Fail", "Error":
		return "change worse"
	case "Pass":
		return "change better"
	}
	return "change"
}

func itoa(n int) string { return strconv.Itoa(n) }

func titleOr(title, id string) string {
	if title != "" {
		return title
	}
	return id
}

func failClass(n int32) string {
	if n > 0 {
		return "has-fail"
	}
	return ""
}
