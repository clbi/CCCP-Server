package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

func TestInventoryAndWebhooks(t *testing.T) {
	s, ts := newServer(t)
	ctx := context.Background()
	c := signIn(t, ts.URL)
	page := func(path string) string {
		t.Helper()
		code, body := get(t, c, ts.URL+path, nil)
		if code != http.StatusOK {
			t.Fatalf("%s: %d %s", path, code, body)
		}
		return body
	}
	upload := func(csv string) (int, string) {
		t.Helper()
		var b bytes.Buffer
		mw := multipart.NewWriter(&b)
		fw, _ := mw.CreateFormFile("file", "computers.csv")
		_, _ = fw.Write([]byte(csv))
		_ = mw.Close()
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/inventory/import", &b)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}

	// The scanned machine and one that never reported, from a directory export.
	if _, err := s.Store.Ingest(ctx, testdata(t, "scan-linux-weak.json"), "import", nil); err != nil {
		t.Fatal(err)
	}
	var fqdn string
	if err := s.Pool.QueryRow(ctx, `SELECT fqdn FROM assets WHERE display_name = 'srv-weak'`).Scan(&fqdn); err != nil {
		t.Fatal(err)
	}
	csv := "Name,DNSHostName,OperatingSystem,Enabled,LastLogonDate\n" +
		"SRV-WEAK," + strings.ToUpper(fqdn) + ",Rocky Linux,True,2026-12-01 10:00:00\n" +
		"PC9,pc9.corp.example,Windows 11 Pro,False,\n"
	if code, body := upload(csv); code != http.StatusSeeOther {
		t.Fatalf("import: %d %s", code, body)
	}
	var hosts int
	_ = s.Pool.QueryRow(ctx, `SELECT count(*) FROM assets WHERE kind = 'host'`).Scan(&hosts)
	if hosts != 2 {
		t.Fatalf("the scanned machine was not matched by its FQDN: %d hosts", hosts)
	}
	if p := page("/inventory?view=never"); !strings.Contains(p, "PC9") || strings.Contains(p, ">srv-weak<") {
		t.Fatal("never-scanned view")
	}
	if !strings.Contains(page("/inventory?view=disabled"), "PC9") {
		t.Fatal("disabled view")
	}
	if !strings.Contains(page("/assets?kind=host"), "never scanned") {
		t.Fatal("asset list does not mark the never-scanned machine")
	}
	if strings.Contains(page("/assets?kind=tenant"), "PC9") {
		t.Fatal("tenant filter")
	}
	if code, body := upload("Foo\n1\n"); code != http.StatusBadRequest || !strings.Contains(body, "Name or DNSHostName") {
		t.Fatalf("bad CSV: %d", code)
	}

	// Webhooks.
	var mu sync.Mutex
	var got []string
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m struct{ Text string }
		_ = json.NewDecoder(r.Body).Decode(&m)
		mu.Lock()
		got = append(got, m.Text)
		mu.Unlock()
	}))
	defer hook.Close()
	s.Alerts.Client = hook.Client()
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
	if code, _ := post("/settings/webhooks", url.Values{"name": {"#sec"}, "url": {"javascript:alert(1)"}, "silent_days": {"7"}, "on_kev": {"1"}}); code != http.StatusBadRequest {
		t.Fatalf("bad URL: %d", code)
	}
	if code, _ := post("/settings/webhooks", url.Values{"name": {"#sec"}, "url": {hook.URL + "/hooks/SECRETPATH"}, "kind": {"mattermost"}, "silent_days": {"7"}, "on_kev": {"1"}, "on_silent": {"1"}}); code != http.StatusSeeOther {
		t.Fatalf("add webhook: %d", code)
	}
	settings := page("/settings")
	if !strings.Contains(settings, "#sec") || strings.Contains(settings, "SECRETPATH") {
		t.Fatal("settings page should list the webhook without its secret path")
	}
	mu.Lock()
	if len(got) != 1 || !strings.Contains(got[0], "CCCP Server is connected") {
		t.Fatalf("first message: %q", got)
	}
	mu.Unlock()
	var id string
	_ = s.Pool.QueryRow(ctx, `SELECT id::text FROM webhooks`).Scan(&id)
	if code, _ := post("/settings/webhooks/"+id+"/test", nil); code != http.StatusSeeOther {
		t.Fatalf("test: %d", code)
	}
	if code, _ := post("/settings/webhooks/"+id+"/delete", nil); code != http.StatusSeeOther {
		t.Fatalf("delete: %d", code)
	}
	if strings.Contains(page("/settings"), "#sec</td>") {
		t.Fatal("webhook not deleted")
	}
	audit := page("/audit")
	for _, want := range []string{"inventory.imported", "webhook.added", "webhook.deleted"} {
		if !strings.Contains(audit, want) {
			t.Errorf("audit log misses %s", want)
		}
	}
}
