package web

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/a-h/templ"
)

// Trend charts are drawn on the server as inline SVG, so they show without JavaScript and work under the
// strict Content-Security-Policy (no inline styles or scripts). Colours come from CSS classes so they follow
// the light and dark themes. static/app.js adds the crosshair and tooltip from the data-chart attribute.

type point struct {
	Day time.Time
	V   float64
}

type series struct {
	Name   string
	Class  string // s-accent, s-crit, s-high, s-med, s-low, s-ok, s-muted, s-calm (the good part under a problem)
	Points []point
}

type chartOpts struct {
	Label   string // accessible name of the chart
	Min     *float64
	Max     *float64
	Integer bool // y labels without decimals
	Stacked bool // areas on top of each other, first series at the bottom; the series share their days
	Wide    bool // the chart has the full page width to itself
	Since   time.Time
	Until   time.Time
}

const (
	chartWidth, chartWide  = 640.0, 1160.0
	chartH                 = 230.0
	padL, padR, padT, padB = 44.0, 14.0, 14.0, 30.0
	plotH                  = chartH - padT - padB
	dayLen                 = 24 * time.Hour
	maxGapDays             = 3 // a line breaks where more days than this have no value
	gridLines              = 4
	tableRows              = 60 // rows in a chart's table, before days are skipped
)

func f(v float64) string { return strconv.FormatFloat(math.Round(v*10)/10, 'f', -1, 64) }

func esc(s string) string { return html.EscapeString(s) }

// raw is a component from a function that builds HTML. The function escapes what it is given.
func raw(render func() string) templ.Component {
	return templ.ComponentFunc(func(_ context.Context, w io.Writer) error {
		_, err := io.WriteString(w, render())
		return err
	})
}

// lineChart draws one or more series over days. Days without a value leave a gap.
func lineChart(o chartOpts, ss ...series) templ.Component {
	return raw(func() string { return renderChart(o, ss) })
}

// segments splits points into runs without gaps longer than maxGapDays.
func segments(ps []point) [][]point {
	var out [][]point
	for i, p := range ps {
		if i == 0 || p.Day.Sub(ps[i-1].Day) > maxGapDays*dayLen {
			out = append(out, nil)
		}
		out[len(out)-1] = append(out[len(out)-1], p)
	}
	return out
}

// stack returns, per series, its lower and upper edge when the series are stacked in order.
func stack(ss []series) (lower, upper [][]point) {
	sum := map[time.Time]float64{}
	for _, s := range ss {
		var lo, up []point
		for _, p := range s.Points {
			lo = append(lo, point{p.Day, sum[p.Day]})
			sum[p.Day] += p.V
			up = append(up, point{p.Day, sum[p.Day]})
		}
		lower, upper = append(lower, lo), append(upper, up)
	}
	return lower, upper
}

func renderChart(o chartOpts, ss []series) string {
	var b strings.Builder
	has := false
	lo, hi := math.Inf(1), math.Inf(-1)
	first, last := o.Since, o.Until
	lines := make([][]point, len(ss)) // where each series is drawn: its values, or its upper edge
	var lower [][]point
	if o.Stacked {
		lower, lines = stack(ss)
		lo = 0
	} else {
		for i, s := range ss {
			lines[i] = s.Points
		}
	}
	for _, ps := range lines {
		for _, p := range ps {
			has = true
			lo, hi = math.Min(lo, p.V), math.Max(hi, p.V)
			if first.IsZero() || p.Day.Before(first) {
				first = p.Day
			}
			if p.Day.After(last) {
				last = p.Day
			}
		}
	}
	if !has {
		return `<p class="muted small chart-empty">No history yet. Trends fill in as machines report, one point per day.</p>`
	}
	if o.Min != nil {
		lo = *o.Min
	}
	if o.Max != nil {
		hi = *o.Max
	}
	if hi <= lo {
		hi = lo + 1
	}
	step := niceStep((hi - lo) / gridLines)
	if o.Integer && step < 1 {
		step = 1
	}
	if o.Min == nil {
		lo = math.Floor(lo/step) * step
	}
	if o.Max == nil {
		hi = math.Ceil(hi/step) * step
		if hi <= lo {
			hi = lo + step
		}
	}
	span := last.Sub(first)
	if span < dayLen {
		span = dayLen
		first = last.Add(-dayLen)
	}
	width := chartWidth
	if o.Wide {
		width = chartWide
	}
	plotW := width - padL - padR
	x := func(t time.Time) float64 { return padL + plotW*float64(t.Sub(first))/float64(span) }
	y := func(v float64) float64 { return padT + plotH*(1-(v-lo)/(hi-lo)) }
	path := func(ps []point) string {
		xy := make([]string, len(ps))
		for i, p := range ps {
			xy[i] = f(x(p.Day)) + "," + f(y(p.V))
		}
		return strings.Join(xy, " ")
	}

	hover := chartData(ss, x)
	fmt.Fprintf(&b, `<svg class="chart" viewBox="0 0 %s %s" role="img" tabindex="0" aria-label="%s" data-top="%s" data-bottom="%s" data-chart="%s">`,
		f(width), f(chartH), esc(o.Label), f(padT), f(padT+plotH), esc(hover))
	for v := lo; v <= hi+step/2; v += step {
		fmt.Fprintf(&b, `<line class="grid" x1="%s" x2="%s" y1="%s" y2="%s"/>`, f(padL), f(width-padR), f(y(v)), f(y(v)))
		fmt.Fprintf(&b, `<text class="axis" x="%s" y="%s" text-anchor="end">%s</text>`, f(padL-8), f(y(v)+4), axisLabel(v, o.Integer))
	}
	for i, t := range []time.Time{first, first.Add(span / 2), last} {
		anchor := []string{"start", "middle", "end"}[i]
		fmt.Fprintf(&b, `<text class="axis" x="%s" y="%s" text-anchor="%s">%s</text>`, f(x(t)), f(chartH-8), anchor, t.Format("2 Jan 2006"))
	}
	for i, s := range ss {
		class := esc(s.Class)
		fmt.Fprintf(&b, `<g class="%s">`, class)
		n := 0
		for _, seg := range segments(lines[i]) {
			from := n
			n += len(seg)
			if o.Stacked {
				edge := slices.Clone(lower[i][from:n])
				slices.Reverse(edge)
				if len(seg) == 1 { // a lone day: a thin column instead of an area
					fmt.Fprintf(&b, `<rect class="band" x="%s" y="%s" width="4" height="%s"/>`, f(x(seg[0].Day)-2), f(y(seg[0].V)), f(y(edge[0].V)-y(seg[0].V)))
					continue
				}
				fmt.Fprintf(&b, `<polygon class="band" points="%s %s"/>`, path(seg), path(edge))
				continue
			}
			if len(seg) == 1 {
				fmt.Fprintf(&b, `<circle cx="%s" cy="%s" r="3"/>`, f(x(seg[0].Day)), f(y(seg[0].V)))
				continue
			}
			if len(ss) == 1 && lo == 0 { // a wash under a single line, only when the axis starts at zero
				fmt.Fprintf(&b, `<polygon class="area" fill="url(#wash-%s)" points="%s,%s %s %s,%s"/>`, class,
					f(x(seg[0].Day)), f(y(lo)), path(seg), f(x(seg[len(seg)-1].Day)), f(y(lo)))
			}
			fmt.Fprintf(&b, `<polyline points="%s"/>`, path(seg))
		}
		if ps := lines[i]; !o.Stacked && len(ps) > 0 {
			p := ps[len(ps)-1]
			fmt.Fprintf(&b, `<circle class="end" cx="%s" cy="%s" r="4.5"/>`, f(x(p.Day)), f(y(p.V)))
			if len(ss) == 1 {
				fmt.Fprintf(&b, `<text class="endlabel" x="%s" y="%s" text-anchor="end">%s</text>`, f(x(p.Day)), f(math.Max(y(p.V)-12, 14)), axisLabel(p.V, o.Integer))
			}
		}
		b.WriteString(`</g>`)
	}
	b.WriteString(`</svg>`)
	if len(ss) > 1 {
		b.WriteString(`<ul class="legend">`)
		for _, s := range ss {
			now := ""
			if n := len(s.Points); n > 0 {
				now = " <strong>" + axisLabel(s.Points[n-1].V, o.Integer) + "</strong>"
			}
			fmt.Fprintf(&b, `<li class="%s">%s%s</li>`, esc(s.Class), esc(s.Name), now)
		}
		b.WriteString(`</ul>`)
	}
	b.WriteString(seriesTable(o, ss))
	return b.String()
}

// byDay lines the series up on their days, oldest first.
func byDay(ss []series) ([]time.Time, []map[time.Time]float64) {
	var days []time.Time
	seen := map[time.Time]bool{}
	vals := make([]map[time.Time]float64, len(ss))
	for i, s := range ss {
		vals[i] = map[time.Time]float64{}
		for _, p := range s.Points {
			vals[i][p.Day] = p.V
			if !seen[p.Day] {
				seen[p.Day] = true
				days = append(days, p.Day)
			}
		}
	}
	slices.SortFunc(days, time.Time.Compare)
	return days, vals
}

// chartData is what app.js needs for the crosshair and tooltip: the days, where they are, and the values.
func chartData(ss []series, x func(time.Time) float64) string {
	type hoverSeries struct {
		Name   string     `json:"n"`
		Class  string     `json:"c"`
		Values []*float64 `json:"v"`
	}
	d := struct {
		Days   []string      `json:"d"`
		X      []float64     `json:"x"`
		Series []hoverSeries `json:"s"`
	}{}
	days, vals := byDay(ss)
	for _, t := range days {
		d.Days = append(d.Days, t.Format("2 Jan 2006"))
		d.X = append(d.X, math.Round(x(t)*10)/10)
	}
	for i, s := range ss {
		h := hoverSeries{Name: s.Name, Class: s.Class}
		for _, t := range days {
			if v, ok := vals[i][t]; ok {
				h.Values = append(h.Values, ptr(math.Round(v*10)/10))
			} else {
				h.Values = append(h.Values, nil)
			}
		}
		d.Series = append(d.Series, h)
	}
	j, err := json.Marshal(d)
	if err != nil {
		return "{}"
	}
	return string(j)
}

// seriesTable is the chart as a table, newest day first. Long ranges show every n-th day.
func seriesTable(o chartOpts, ss []series) string {
	days, vals := byDay(ss)
	every := (len(days) + tableRows - 1) / tableRows
	head := []string{"Day"}
	for _, s := range ss {
		head = append(head, s.Name)
	}
	var rows [][]string
	for i := len(days) - 1; i >= 0; i -= max(every, 1) {
		row := []string{days[i].Format("2006-01-02")}
		for k := range ss {
			if v, ok := vals[k][days[i]]; ok {
				row = append(row, axisLabel(v, o.Integer))
			} else {
				row = append(row, "–")
			}
		}
		rows = append(rows, row)
	}
	return tableTwin(head, rows)
}

// tableTwin is the folded-up table every chart carries, for screen readers and exact values.
func tableTwin(head []string, rows [][]string) string {
	var b strings.Builder
	b.WriteString(`<details class="twin"><summary>Show as table</summary><div class="twin-scroll"><table><thead><tr>`)
	for i, h := range head {
		class := ""
		if i > 0 {
			class = ` class="num"`
		}
		fmt.Fprintf(&b, `<th%s>%s</th>`, class, esc(h))
	}
	b.WriteString(`</tr></thead><tbody>`)
	for _, r := range rows {
		b.WriteString(`<tr>`)
		for i, c := range r {
			class := ""
			if i > 0 {
				class = ` class="num"`
			}
			fmt.Fprintf(&b, `<td%s>%s</td>`, class, esc(c))
		}
		b.WriteString(`</tr>`)
	}
	b.WriteString(`</tbody></table></div></details>`)
	return b.String()
}

// niceStep rounds a raw grid step to 1, 2 or 5 times a power of ten.
func niceStep(raw float64) float64 {
	if raw <= 0 || math.IsNaN(raw) || math.IsInf(raw, 0) {
		return 1
	}
	p := math.Pow(10, math.Floor(math.Log10(raw)))
	switch n := raw / p; {
	case n <= 1:
		return p
	case n <= 2:
		return 2 * p
	case n <= 5:
		return 5 * p
	}
	return 10 * p
}

func axisLabel(v float64, integer bool) string {
	if integer || v == math.Trunc(v) {
		return strconv.Itoa(int(math.Round(v)))
	}
	return f(v)
}

// Chart ranges offered on the pages, in days.
var ranges = []int{30, 90, 365, 1095}

func parseRange(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		return 90
	}
	for _, r := range ranges {
		if n == r {
			return n
		}
	}
	return 90
}

func rangeLabel(days int) string {
	switch days {
	case 30:
		return "30 days"
	case 90:
		return "90 days"
	case 365:
		return "1 year"
	}
	return "3 years"
}

func today() time.Time {
	n := time.Now().UTC()
	return time.Date(n.Year(), n.Month(), n.Day(), 0, 0, 0, 0, time.UTC)
}

func ptr(v float64) *float64 { return &v }
