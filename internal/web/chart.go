package web

import (
	"context"
	"fmt"
	"html"
	"io"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/a-h/templ"
)

// Trend charts are drawn on the server as inline SVG: no JavaScript, and they work under the strict
// Content-Security-Policy. Colours come from CSS classes so they follow the light and dark themes.

type point struct {
	Day time.Time
	V   float64
}

type series struct {
	Name   string
	Class  string // s-accent, s-crit, s-high, s-ok, s-muted
	Points []point
}

type chartOpts struct {
	Label   string // accessible name of the chart
	Min     *float64
	Max     *float64
	Integer bool // y labels without decimals
	Since   time.Time
	Until   time.Time
}

const (
	chartW, chartH         = 800.0, 220.0
	padL, padR, padT, padB = 48.0, 12.0, 12.0, 30.0
	plotW, plotH           = chartW - padL - padR, chartH - padT - padB
	dayLen                 = 24 * time.Hour
	maxGapDays             = 3  // a line breaks where more days than this have no value
	markersUpTo            = 60 // points get hover markers when a series has at most this many
	gridLines              = 4
)

func f(v float64) string { return strconv.FormatFloat(math.Round(v*10)/10, 'f', -1, 64) }

// lineChart draws one or more series over days. Days without a value leave a gap.
func lineChart(o chartOpts, ss ...series) templ.Component {
	return templ.ComponentFunc(func(_ context.Context, w io.Writer) error {
		_, err := io.WriteString(w, renderChart(o, ss))
		return err
	})
}

func renderChart(o chartOpts, ss []series) string {
	var b strings.Builder
	has := false
	lo, hi := math.Inf(1), math.Inf(-1)
	first, last := o.Since, o.Until
	for _, s := range ss {
		for _, p := range s.Points {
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
	x := func(t time.Time) float64 { return padL + plotW*float64(t.Sub(first))/float64(span) }
	y := func(v float64) float64 { return padT + plotH*(1-(v-lo)/(hi-lo)) }

	fmt.Fprintf(&b, `<svg class="chart" viewBox="0 0 %s %s" role="img" aria-label="%s">`, f(chartW), f(chartH), html.EscapeString(o.Label))
	for v := lo; v <= hi+step/2; v += step {
		fmt.Fprintf(&b, `<line class="grid" x1="%s" x2="%s" y1="%s" y2="%s"/>`, f(padL), f(chartW-padR), f(y(v)), f(y(v)))
		fmt.Fprintf(&b, `<text class="axis" x="%s" y="%s" text-anchor="end">%s</text>`, f(padL-6), f(y(v)+4), axisLabel(v, o.Integer))
	}
	for i, t := range []time.Time{first, first.Add(span / 2), last} {
		anchor := []string{"start", "middle", "end"}[i]
		fmt.Fprintf(&b, `<text class="axis" x="%s" y="%s" text-anchor="%s">%s</text>`, f(x(t)), f(chartH-8), anchor, t.Format("2 Jan 2006"))
	}
	for _, s := range ss {
		fmt.Fprintf(&b, `<g class="%s">`, html.EscapeString(s.Class))
		var seg []string
		flush := func() {
			if len(seg) > 1 {
				fmt.Fprintf(&b, `<polyline points="%s"/>`, strings.Join(seg, " "))
			}
			seg = seg[:0]
		}
		for i, p := range s.Points {
			if i > 0 && p.Day.Sub(s.Points[i-1].Day) > maxGapDays*dayLen {
				flush()
			}
			seg = append(seg, f(x(p.Day))+","+f(y(p.V)))
		}
		flush()
		marks := len(s.Points) <= markersUpTo
		for i, p := range s.Points {
			alone := (i == 0 || p.Day.Sub(s.Points[i-1].Day) > maxGapDays*dayLen) &&
				(i == len(s.Points)-1 || s.Points[i+1].Day.Sub(p.Day) > maxGapDays*dayLen)
			if marks || alone {
				fmt.Fprintf(&b, `<circle cx="%s" cy="%s" r="3"><title>%s %s: %s</title></circle>`,
					f(x(p.Day)), f(y(p.V)), html.EscapeString(s.Name), p.Day.Format("2006-01-02"), axisLabel(p.V, o.Integer))
			}
		}
		b.WriteString(`</g>`)
	}
	b.WriteString(`</svg>`)
	if len(ss) > 1 {
		b.WriteString(`<ul class="legend">`)
		for _, s := range ss {
			fmt.Fprintf(&b, `<li class="%s">%s</li>`, html.EscapeString(s.Class), html.EscapeString(s.Name))
		}
		b.WriteString(`</ul>`)
	}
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
