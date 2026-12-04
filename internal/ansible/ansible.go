// Package ansible turns machines into Ansible inventories: the JSON a dynamic inventory script prints, and
// INI, YAML and CSV files. Machines are grouped by priority bucket (bucket_patch_now ...), operating system
// family (os_windows, os_linux, os_macos) and tag (a tag "web-servers" becomes the group web_servers).
package ansible

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Host is one machine in an inventory.
type Host struct {
	Name        string // fqdn, or the display name when there is none
	ID          int64
	OS          string
	Family      string
	Bucket      string
	Score       float64
	Criticality string
	Exposure    string
	Owner       string
	Tags        []string
}

var nonGroup = regexp.MustCompile(`[^a-z0-9_]+`)

// GroupName makes a valid Ansible group name: lower case letters, digits and underscores, not starting with a digit.
func GroupName(s string) string {
	g := strings.Trim(nonGroup.ReplaceAllString(strings.ToLower(s), "_"), "_")
	if g == "" {
		return ""
	}
	if g[0] >= '0' && g[0] <= '9' {
		g = "tag_" + g
	}
	return g
}

func (h Host) groups() []string {
	gs := []string{"bucket_" + GroupName(h.Bucket)}
	if f := GroupName(h.Family); f != "" {
		gs = append(gs, "os_"+f)
	}
	for _, t := range h.Tags {
		if g := GroupName(t); g != "" {
			gs = append(gs, g)
		}
	}
	return gs
}

func (h Host) vars() map[string]any {
	v := map[string]any{
		"cccp_id": h.ID, "cccp_bucket": h.Bucket, "cccp_score": h.Score,
		"cccp_criticality": h.Criticality, "cccp_exposure": h.Exposure, "cccp_os": h.OS,
	}
	if h.Owner != "" {
		v["cccp_owner"] = h.Owner
	}
	return v
}

// groupHosts maps each group to its host names, sorted.
func groupHosts(hosts []Host) (map[string][]string, []string) {
	m := map[string][]string{}
	for _, h := range hosts {
		for _, g := range h.groups() {
			m[g] = append(m[g], h.Name)
		}
	}
	names := make([]string, 0, len(m))
	for g := range m {
		sort.Strings(m[g])
		names = append(names, g)
	}
	sort.Strings(names)
	return m, names
}

// JSON is the output of a dynamic inventory script (ansible-inventory --list format).
func JSON(hosts []Host) ([]byte, error) {
	m, names := groupHosts(hosts)
	out := map[string]any{}
	all := make([]string, 0, len(names))
	for _, g := range names {
		out[g] = map[string]any{"hosts": m[g]}
		all = append(all, g)
	}
	hostvars := map[string]any{}
	for _, h := range hosts {
		hostvars[h.Name] = h.vars()
	}
	out["all"] = map[string]any{"children": append([]string{"ungrouped"}, all...)}
	out["_meta"] = map[string]any{"hostvars": hostvars}
	return json.MarshalIndent(out, "", "  ")
}

// INI is a static inventory file in INI format.
func INI(hosts []Host) []byte {
	var b bytes.Buffer
	b.WriteString("# Exported from CCCP Server\n")
	m, names := groupHosts(hosts)
	vars := map[string]Host{}
	for _, h := range hosts {
		vars[h.Name] = h
	}
	for _, g := range names {
		fmt.Fprintf(&b, "\n[%s]\n", g)
		for _, n := range m[g] {
			h := vars[n]
			fmt.Fprintf(&b, "%s cccp_id=%d cccp_bucket=%s cccp_score=%s cccp_criticality=%s cccp_exposure=%s\n",
				n, h.ID, h.Bucket, strconv.FormatFloat(h.Score, 'f', -1, 64), h.Criticality, h.Exposure)
		}
	}
	return b.Bytes()
}

// YAML is a static inventory file in YAML format.
func YAML(hosts []Host) []byte {
	var b bytes.Buffer
	b.WriteString("# Exported from CCCP Server\nall:\n  children:\n")
	m, names := groupHosts(hosts)
	vars := map[string]Host{}
	for _, h := range hosts {
		vars[h.Name] = h
	}
	q := func(s string) string { j, _ := json.Marshal(s); return string(j) } // a JSON string is a valid YAML scalar
	for _, g := range names {
		fmt.Fprintf(&b, "    %s:\n      hosts:\n", g)
		for _, n := range m[g] {
			h := vars[n]
			fmt.Fprintf(&b, "        %s:\n", q(n))
			fmt.Fprintf(&b, "          cccp_id: %d\n          cccp_bucket: %s\n          cccp_score: %s\n          cccp_criticality: %s\n          cccp_exposure: %s\n          cccp_os: %s\n",
				h.ID, q(h.Bucket), strconv.FormatFloat(h.Score, 'f', -1, 64), q(h.Criticality), q(h.Exposure), q(h.OS))
		}
	}
	return b.Bytes()
}

// CSV is one line per machine, for spreadsheets and other tools.
func CSV(hosts []Host) ([]byte, error) {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	_ = w.Write([]string{"host", "id", "os", "family", "bucket", "score", "criticality", "exposure", "owner", "tags"})
	for _, h := range hosts {
		_ = w.Write([]string{csvSafe(h.Name), strconv.FormatInt(h.ID, 10), csvSafe(h.OS), csvSafe(h.Family), h.Bucket,
			strconv.FormatFloat(h.Score, 'f', -1, 64), h.Criticality, h.Exposure, csvSafe(h.Owner), strings.Join(h.Tags, " ")})
	}
	w.Flush()
	return b.Bytes(), w.Error()
}

// csvSafe keeps a spreadsheet from reading a value as a formula.
func csvSafe(s string) string {
	if s != "" && strings.ContainsAny(s[:1], "=+-@\t\r") {
		return "'" + s
	}
	return s
}
