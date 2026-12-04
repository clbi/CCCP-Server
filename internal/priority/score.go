// Package priority turns what is known about a machine into a risk score and a bucket: which machines to
// patch first. The score comes from the machine's worst open vulnerability or failing check (KEV, EPSS, CVSS,
// check severity), a little for how many there are, and is weighted by the machine's criticality and exposure.
package priority

import (
	"fmt"
	"math"
	"sort"
	"strings"
)

// Buckets, most urgent first.
const (
	PatchNow = "patch-now"
	High     = "high"
	Medium   = "medium"
	Low      = "low"
)

// Buckets lists the buckets in order.
var Buckets = []string{PatchNow, High, Medium, Low}

// Tags that raise a machine's priority (as do exposure "internet" and criticality "critical").
const (
	TagInternetFacing = "internet-facing"
	TagCritical       = "critical"
)

// Weights are the adjustable parts of the score. Item scores are points out of 100.
type Weights struct {
	// A vulnerability scores CVSS/10*CVSS + EPSS*EPSS + KEV (when known exploited).
	CVSS float64 `json:"cvss"`
	EPSS float64 `json:"epss"`
	KEV  float64 `json:"kev"`
	// A failing check scores by its severity.
	CheckCritical float64 `json:"checkCritical"`
	CheckHigh     float64 `json:"checkHigh"`
	CheckMedium   float64 `json:"checkMedium"`
	CheckLow      float64 `json:"checkLow"`
	// Each further item scoring at least the Medium threshold adds Breadth points, up to BreadthMax.
	Breadth    float64 `json:"breadth"`
	BreadthMax float64 `json:"breadthMax"`
	// Multipliers by the machine's criticality and exposure.
	Criticality map[string]float64 `json:"criticality"`
	Exposure    map[string]float64 `json:"exposure"`
	// Lowest score of each bucket.
	PatchNowAt float64 `json:"patchNowAt"`
	HighAt     float64 `json:"highAt"`
	MediumAt   float64 `json:"mediumAt"`
}

// DefaultWeights is what a new server uses. A known exploited CVE with CVSS 9.8 on an ordinary internal machine
// scores 80 (patch now); an unexploited CVSS 7.5 scores 30 plus its EPSS share (medium).
func DefaultWeights() Weights {
	return Weights{
		CVSS: 40, EPSS: 30, KEV: 40,
		CheckCritical: 50, CheckHigh: 35, CheckMedium: 15, CheckLow: 5,
		Breadth: 1, BreadthMax: 10,
		Criticality: map[string]float64{"low": 0.6, "medium": 1, "high": 1.3, "critical": 1.6},
		Exposure:    map[string]float64{"internal": 1, "restricted": 1.15, "internet": 1.4},
		PatchNowAt:  70, HighAt: 45, MediumAt: 20,
	}
}

// Criticalities and Exposures are the allowed values, lowest first.
var (
	Criticalities = []string{"low", "medium", "high", "critical"}
	Exposures     = []string{"internal", "restricted", "internet"}
)

// Validate reports the first problem with the weights, or nil.
func (w Weights) Validate() error {
	for name, v := range map[string]float64{"CVSS": w.CVSS, "EPSS": w.EPSS, "KEV": w.KEV, "critical check": w.CheckCritical,
		"high check": w.CheckHigh, "medium check": w.CheckMedium, "low check": w.CheckLow, "breadth": w.Breadth, "breadth max": w.BreadthMax} {
		if v < 0 || v > 100 || math.IsNaN(v) {
			return fmt.Errorf("%s weight must be between 0 and 100", name)
		}
	}
	for _, c := range Criticalities {
		if v := w.Criticality[c]; v <= 0 || v > 5 {
			return fmt.Errorf("criticality %s multiplier must be above 0 and at most 5", c)
		}
	}
	for _, e := range Exposures {
		if v := w.Exposure[e]; v <= 0 || v > 5 {
			return fmt.Errorf("exposure %s multiplier must be above 0 and at most 5", e)
		}
	}
	if !(w.PatchNowAt > w.HighAt && w.HighAt > w.MediumAt && w.MediumAt > 0 && w.PatchNowAt <= 100) {
		return fmt.Errorf("bucket thresholds must fall: patch now > high > medium > 0, and patch now at most 100")
	}
	return nil
}

// Vuln is an open vulnerability on a machine. CVSS is -1 when unknown.
type Vuln struct {
	ID       string
	CVSS     float64
	Severity string
	EPSS     float64
	KEV      bool
}

// Check is a failing check on a machine.
type Check struct {
	ID       string
	Severity string // Critical, High, Medium, Low, Info
}

// Asset is what the score needs to know about a machine.
type Asset struct {
	Criticality string
	Exposure    string
	Tags        []string
	Vulns       []Vuln
	Checks      []Check
}

// Result is a machine's priority.
type Result struct {
	Score  float64
	Bucket string
	Reason string
}

var severityCVSS = map[string]float64{"Critical": 9.5, "High": 7.5, "Medium": 5, "Low": 2.5}

// cvssOf is the CVSS score, or one derived from the severity when the score is unknown.
func (v Vuln) cvssOf() float64 {
	if v.CVSS >= 0 {
		return v.CVSS
	}
	return severityCVSS[v.Severity]
}

type item struct {
	score float64
	label string
}

// Flagged reports whether the machine is internet-facing or critical, by tag or by its properties.
func (a Asset) Flagged() bool {
	if a.Exposure == "internet" || a.Criticality == "critical" {
		return true
	}
	for _, t := range a.Tags {
		if t == TagInternetFacing || t == TagCritical {
			return true
		}
	}
	return false
}

// Score computes a machine's priority.
func (w Weights) Score(a Asset) Result {
	items := make([]item, 0, len(a.Vulns)+len(a.Checks))
	severe := false // known exploited or CVSS >= 9
	for _, v := range a.Vulns {
		c := v.cvssOf()
		s := c/10*w.CVSS + clamp01(v.EPSS)*w.EPSS
		var notes []string
		if v.KEV {
			s += w.KEV
			notes = append(notes, "KEV")
			severe = true
		}
		if c >= 9 {
			severe = true
		}
		if c > 0 {
			notes = append(notes, fmt.Sprintf("CVSS %.1f", c))
		}
		if v.EPSS >= 0.01 {
			notes = append(notes, fmt.Sprintf("EPSS %.0f%%", v.EPSS*100))
		}
		label := v.ID
		if len(notes) > 0 {
			label += " (" + strings.Join(notes, ", ") + ")"
		}
		items = append(items, item{math.Min(s, 100), label})
	}
	for _, c := range a.Checks {
		var s float64
		switch c.Severity {
		case "Critical":
			s = w.CheckCritical
		case "High":
			s = w.CheckHigh
		case "Medium":
			s = w.CheckMedium
		case "Low":
			s = w.CheckLow
		}
		if s > 0 {
			items = append(items, item{s, fmt.Sprintf("check %s (%s)", c.ID, c.Severity)})
		}
	}
	if len(items) == 0 {
		return Result{Bucket: Low}
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].score > items[j].score })
	base := items[0].score
	more := 0
	for _, it := range items[1:] {
		if it.score >= w.MediumAt {
			more++
		}
	}
	base += math.Min(w.BreadthMax, w.Breadth*float64(more))

	crit, ok := w.Criticality[a.Criticality]
	if !ok {
		crit = 1
	}
	exp, ok := w.Exposure[a.Exposure]
	if !ok {
		exp = 1
	}
	score := math.Round(math.Min(100, base*crit*exp)*10) / 10
	r := Result{Score: score, Bucket: w.bucket(score), Reason: items[0].label}
	if more > 0 {
		r.Reason += fmt.Sprintf(" and %d more", more)
	}
	if a.Flagged() {
		switch {
		case severe:
			r.Bucket = PatchNow
			r.Reason += "; internet-facing or critical machine"
		case r.Bucket != PatchNow:
			r.Bucket = Buckets[bucketIndex(r.Bucket)-1]
			r.Reason += "; raised one step: internet-facing or critical machine"
		}
	}
	return r
}

func (w Weights) bucket(score float64) string {
	switch {
	case score >= w.PatchNowAt:
		return PatchNow
	case score >= w.HighAt:
		return High
	case score >= w.MediumAt:
		return Medium
	}
	return Low
}

func bucketIndex(b string) int {
	for i, x := range Buckets {
		if x == b {
			return i
		}
	}
	return len(Buckets) - 1
}

func clamp01(f float64) float64 { return math.Max(0, math.Min(1, f)) }

// BucketLabel is a bucket's name for people.
func BucketLabel(b string) string {
	switch b {
	case PatchNow:
		return "Patch now"
	case High:
		return "High"
	case Medium:
		return "Medium"
	}
	return "Low"
}
