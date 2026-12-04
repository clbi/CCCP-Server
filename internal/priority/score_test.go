package priority

import (
	"strings"
	"testing"
)

func TestScore(t *testing.T) {
	w := DefaultWeights()
	kev := Vuln{ID: "CVE-2025-0282", CVSS: 9.0, EPSS: 0.94, KEV: true}
	plain := Vuln{ID: "CVE-2024-1", CVSS: 7.5, EPSS: 0.001}
	cases := []struct {
		name   string
		asset  Asset
		bucket string
		reason string
	}{
		{"nothing open", Asset{Criticality: "medium", Exposure: "internal"}, Low, ""},
		{"known exploited", Asset{Criticality: "medium", Exposure: "internal", Vulns: []Vuln{plain, kev}}, PatchNow, "CVE-2025-0282 (KEV, CVSS 9.0, EPSS 94%) and 1 more"},
		{"plain CVSS 7.5", Asset{Criticality: "medium", Exposure: "internal", Vulns: []Vuln{plain}}, Medium, "CVE-2024-1 (CVSS 7.5)"},
		{"plain CVSS 7.5 on a high machine on the internet", Asset{Criticality: "high", Exposure: "restricted", Vulns: []Vuln{plain}}, Medium, ""},
		{"low criticality halves", Asset{Criticality: "low", Exposure: "internal", Checks: []Check{{"WC-1", "Critical"}}}, Medium, "check WC-1 (Critical)"},
		{"tagged internet-facing, severe", Asset{Criticality: "low", Exposure: "internal", Tags: []string{"internet-facing"},
			Vulns: []Vuln{{ID: "CVE-2", CVSS: 9.8}}}, PatchNow, "internet-facing or critical"},
		{"tagged critical, not severe: up one step", Asset{Criticality: "medium", Exposure: "internal", Tags: []string{"critical"},
			Vulns: []Vuln{plain}}, High, "raised one step"},
		{"unknown CVSS falls back to severity", Asset{Criticality: "medium", Exposure: "internal", Vulns: []Vuln{{ID: "X", CVSS: -1, Severity: "Critical"}}}, Medium, "X (CVSS 9.5)"},
		{"info checks do not count", Asset{Criticality: "medium", Exposure: "internal", Checks: []Check{{"WC-2", "Info"}}}, Low, ""},
	}
	for _, c := range cases {
		r := w.Score(c.asset)
		if r.Bucket != c.bucket || !strings.Contains(r.Reason, c.reason) {
			t.Errorf("%s: %+v, want bucket %s and reason containing %q", c.name, r, c.bucket, c.reason)
		}
		if r.Score < 0 || r.Score > 100 {
			t.Errorf("%s: score %v out of range", c.name, r.Score)
		}
	}
	// The flag never lowers an asset already at patch now, and an asset on the internet counts as flagged.
	r := w.Score(Asset{Criticality: "medium", Exposure: "internet", Vulns: []Vuln{plain}})
	if r.Bucket != High {
		t.Errorf("internet exposure: %+v", r)
	}
}

func TestBreadthIsCapped(t *testing.T) {
	w := DefaultWeights()
	var vs []Vuln
	for i := 0; i < 50; i++ {
		vs = append(vs, Vuln{ID: "CVE", CVSS: 7.5})
	}
	r := w.Score(Asset{Criticality: "medium", Exposure: "internal", Vulns: vs})
	if r.Score != 40 { // 30 for the worst + at most 10 for the rest
		t.Errorf("score %v, want 40", r.Score)
	}
}

func TestValidate(t *testing.T) {
	if err := DefaultWeights().Validate(); err != nil {
		t.Fatal(err)
	}
	w := DefaultWeights()
	w.HighAt = 80
	if w.Validate() == nil {
		t.Error("thresholds out of order accepted")
	}
	w = DefaultWeights()
	w.Exposure = map[string]float64{"internal": 1}
	if w.Validate() == nil {
		t.Error("missing exposure multiplier accepted")
	}
}
