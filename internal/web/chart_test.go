package web

import (
	"strings"
	"testing"
	"time"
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
