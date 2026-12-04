package server_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/clbi/CCCP-Server/internal/db"
	"github.com/clbi/CCCP-Server/internal/priority"
)

func signIn(t *testing.T, base string) *http.Client {
	t.Helper()
	c := browser(t)
	resp, err := c.PostForm(base+"/login/local", url.Values{"username": {"admin"}, "password": {"correct horse battery"}, "next": {"/"}})
	if err != nil || resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("sign in: %v %v", resp, err)
	}
	return c
}

func get(t *testing.T, c *http.Client, u string, hdr map[string]string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, u, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestPriorityTagsRiskAndAnsible(t *testing.T) {
	s, ts := newServer(t)
	ctx := context.Background()
	if _, err := s.Store.Ingest(ctx, testdata(t, "scan-linux-weak.json"), "import", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := priority.Compute(ctx, s.Pool); err != nil {
		t.Fatal(err)
	}
	var id int64
	var fqdn, bucket string
	if err := s.Pool.QueryRow(ctx, `SELECT id, fqdn, bucket FROM assets WHERE display_name = 'srv-weak'`).Scan(&id, &fqdn, &bucket); err != nil {
		t.Fatal(err)
	}
	if bucket == "low" {
		t.Fatalf("a machine with critical failures is in bucket %s", bucket)
	}
	c := signIn(t, ts.URL)
	page := func(path string) string {
		t.Helper()
		code, body := get(t, c, ts.URL+path, nil)
		if code != http.StatusOK {
			t.Fatalf("%s: %d %s", path, code, body)
		}
		return body
	}
	post := func(path string, form url.Values) (int, string) {
		t.Helper()
		resp, err := c.PostForm(ts.URL+path, form)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if !strings.Contains(page("/priority"), "srv-weak") {
		t.Fatal("priority page misses the machine")
	}

	// Properties and tags.
	assetPath := fmt.Sprintf("/assets/%d/properties", id)
	if code, _ := post(assetPath, url.Values{"criticality": {"critical"}, "exposure": {"internet"}, "tags": {"Internet-Facing, web-servers web-servers"}, "owner": {"Web team"}}); code != http.StatusSeeOther {
		t.Fatalf("save properties: %d", code)
	}
	if code, _ := post(assetPath, url.Values{"criticality": {"critical"}, "exposure": {"internet"}, "tags": {"bad tag!"}}); code != http.StatusBadRequest {
		t.Fatalf("bad tag: %d", code)
	}
	if code, _ := post(assetPath, url.Values{"criticality": {"extreme"}, "exposure": {"internet"}}); code != http.StatusBadRequest {
		t.Fatalf("bad criticality: %d", code)
	}
	q := db.New(s.Pool)
	tags, _ := q.ListAssetTags(ctx, id)
	if strings.Join(tags, " ") != "internet-facing web-servers" {
		t.Fatalf("tags: %v", tags)
	}
	a, _ := q.GetAsset(ctx, id)
	if a.Bucket != priority.PatchNow || a.Owner != "Web team" {
		t.Fatalf("after marking it critical and internet-facing: bucket %s, owner %q", a.Bucket, a.Owner)
	}
	if p := page(fmt.Sprintf("/assets/%d?tab=properties", id)); !strings.Contains(p, "Patch now") || !strings.Contains(p, "internet-facing web-servers") {
		t.Fatal("properties tab")
	}
	if !strings.Contains(page("/priority?bucket=patch-now&tag=web-servers"), "srv-weak") || strings.Contains(page("/priority?bucket=low"), "srv-weak") {
		t.Fatal("priority filters")
	}

	// Ansible inventories: by token without a session, or signed in.
	anon := browser(t)
	code, inv := get(t, anon, ts.URL+"/ansible/inventory.json", map[string]string{"Authorization": "Bearer " + ansibleToken})
	if code != http.StatusOK || !strings.Contains(inv, `"web_servers"`) || !strings.Contains(inv, fqdn) || !strings.Contains(inv, `"bucket_patch_now"`) {
		t.Fatalf("dynamic inventory: %d %s", code, inv)
	}
	if code, _ := get(t, anon, ts.URL+"/ansible/inventory.json", map[string]string{"Authorization": "Bearer wrong"}); code != http.StatusUnauthorized {
		t.Fatalf("wrong token: %d", code)
	}
	if code, _ := get(t, anon, ts.URL+"/ansible/inventory.ini", nil); code != http.StatusSeeOther {
		t.Fatalf("no token, no session: %d", code)
	}
	if ini := page("/ansible/inventory.ini?tag=web-servers&download=1"); !strings.Contains(ini, "[internet_facing]") {
		t.Fatalf("INI: %s", ini)
	}
	if !strings.Contains(page("/ansible/inventory.csv"), "host,id,os") || !strings.Contains(page("/ansible/inventory.yml"), "all:") {
		t.Fatal("CSV or YAML")
	}
	if code, _ := get(t, c, ts.URL+"/ansible/inventory.exe", nil); code != http.StatusNotFound {
		t.Fatalf("unknown format: %d", code)
	}

	// Risk acceptance of one failing check on this machine.
	var check string
	if err := s.Pool.QueryRow(ctx, `SELECT check_id FROM asset_results WHERE asset_id = $1 AND status = 'Fail' ORDER BY check_id LIMIT 1`, id).Scan(&check); err != nil {
		t.Fatal(err)
	}
	open := func() int {
		rows, _ := q.PriorityChecks(ctx)
		n := 0
		for _, r := range rows {
			if r.AssetID == id {
				n++
			}
		}
		return n
	}
	before := open()
	until := time.Now().AddDate(0, 1, 0).Format("2006-01-02")
	form := url.Values{"kind": {"check"}, "ref": {check}, "asset": {fmt.Sprint(id)}, "reason": {"Compensated by the firewall in front of it."}, "expires": {until}, "back": {"/checks/" + check}}
	if code, _ := post("/risk", form); code != http.StatusSeeOther {
		t.Fatalf("accept: %d", code)
	}
	if open() != before-1 {
		t.Fatalf("accepted check still counts: %d open, had %d", open(), before)
	}
	bad := url.Values{"kind": {"check"}, "ref": {check}, "reason": {"short"}, "expires": {until}}
	if code, _ := post("/risk", bad); code != http.StatusBadRequest {
		t.Fatalf("short reason: %d", code)
	}
	bad.Set("reason", "A long enough reason.")
	bad.Set("expires", "2020-01-01")
	if code, _ := post("/risk", bad); code != http.StatusBadRequest {
		t.Fatalf("past end date: %d", code)
	}
	if p := page("/checks/" + check); !strings.Contains(p, "Compensated by the firewall") {
		t.Fatal("check page misses the acceptance")
	}
	rows, _ := q.ListRiskAcceptances(ctx, db.ListRiskAcceptancesParams{Lim: 10})
	if len(rows) != 1 || !rows[0].Active {
		t.Fatalf("acceptances: %+v", rows)
	}
	if !strings.Contains(page("/risk"), check) {
		t.Fatal("accepted risks page")
	}
	if code, _ := post(fmt.Sprintf("/risk/%d/revoke", rows[0].ID), nil); code != http.StatusSeeOther {
		t.Fatalf("revoke: %d", code)
	}
	if open() != before {
		t.Fatal("a revoked acceptance still hides the check")
	}

	// Weights.
	if !strings.Contains(page("/settings/priority"), "Known exploited") {
		t.Fatal("weights page")
	}
	if code, body := post("/settings/priority", url.Values{"cvss": {"40"}, "epss": {"30"}, "kev": {"40"}, "checkCritical": {"50"}, "checkHigh": {"35"},
		"checkMedium": {"15"}, "checkLow": {"5"}, "breadth": {"1"}, "breadthMax": {"10"}, "crit-low": {"0.6"}, "crit-medium": {"1"}, "crit-high": {"1.3"},
		"crit-critical": {"1.6"}, "exp-internal": {"1"}, "exp-restricted": {"1.15"}, "exp-internet": {"1.4"}, "patchNowAt": {"70"}, "highAt": {"90"}, "mediumAt": {"20"}}); code != http.StatusBadRequest || !strings.Contains(body, "thresholds") {
		t.Fatalf("thresholds out of order: %d", code)
	}
	if code, _ := post("/settings/priority", url.Values{"reset": {"1"}}); code != http.StatusSeeOther {
		t.Fatalf("reset weights: %d", code)
	}

	audit := page("/audit?q=risk")
	for _, want := range []string{"risk.accepted", "risk.revoked"} {
		if !strings.Contains(audit, want) {
			t.Fatalf("audit log misses %s", want)
		}
	}
	if !strings.Contains(page("/audit"), "asset.updated") {
		t.Fatal("audit log misses the property change")
	}
}
