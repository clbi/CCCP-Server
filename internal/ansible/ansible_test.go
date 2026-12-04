package ansible

import (
	"encoding/json"
	"strings"
	"testing"
)

var hosts = []Host{
	{Name: "web1.corp.example", ID: 1, OS: "Ubuntu 24.04", Family: "Linux", Bucket: "patch-now", Score: 82.5, Criticality: "high", Exposure: "internet", Tags: []string{"internet-facing", "web-servers"}},
	{Name: "pc7.corp.example", ID: 2, OS: "Windows 11", Family: "Windows", Bucket: "low", Criticality: "medium", Exposure: "internal", Owner: "=cmd()", Tags: []string{"2nd-floor"}},
}

func TestGroupName(t *testing.T) {
	for in, want := range map[string]string{"web-servers": "web_servers", "Patch-Now": "patch_now", "2nd floor": "tag_2nd_floor", "--": "", "ÅÄÖ db": "db"} {
		if got := GroupName(in); got != want {
			t.Errorf("GroupName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestJSON(t *testing.T) {
	b, err := JSON(hosts)
	if err != nil {
		t.Fatal(err)
	}
	var inv map[string]struct {
		Hosts    []string                  `json:"hosts"`
		Children []string                  `json:"children"`
		Hostvars map[string]map[string]any `json:"hostvars"`
	}
	if err := json.Unmarshal(b, &inv); err != nil {
		t.Fatal(err)
	}
	if h := inv["bucket_patch_now"].Hosts; len(h) != 1 || h[0] != "web1.corp.example" {
		t.Errorf("bucket group: %v", h)
	}
	for _, g := range []string{"os_windows", "os_linux", "web_servers", "internet_facing", "tag_2nd_floor", "bucket_low"} {
		if len(inv[g].Hosts) != 1 {
			t.Errorf("group %s: %v", g, inv[g].Hosts)
		}
	}
	if v := inv["_meta"].Hostvars["web1.corp.example"]; v["cccp_score"] != 82.5 || v["cccp_exposure"] != "internet" {
		t.Errorf("hostvars: %v", v)
	}
}

func TestFiles(t *testing.T) {
	ini := string(INI(hosts))
	if !strings.Contains(ini, "[web_servers]\nweb1.corp.example cccp_id=1 cccp_bucket=patch-now cccp_score=82.5") {
		t.Errorf("INI:\n%s", ini)
	}
	y := string(YAML(hosts))
	if !strings.Contains(y, "    os_windows:\n      hosts:\n        \"pc7.corp.example\":\n          cccp_id: 2") {
		t.Errorf("YAML:\n%s", y)
	}
	c, err := CSV(hosts)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(c), ",'=cmd(),2nd-floor") {
		t.Errorf("CSV does not defuse a formula:\n%s", c)
	}
}
