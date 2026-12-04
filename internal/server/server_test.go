package server_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/clbi/CCCP-Server/internal/config"
	"github.com/clbi/CCCP-Server/internal/fileimport"
	"github.com/clbi/CCCP-Server/internal/jobs"
	"github.com/clbi/CCCP-Server/internal/server"
	"github.com/clbi/CCCP-Server/internal/testutil"
)

const (
	enrollToken  = "test-enrollment-token-0123456789"
	ansibleToken = "test-ansible-token-0123456789abc"
)

func newServer(t *testing.T) (*server.Server, *httptest.Server) {
	t.Helper()
	pool := testutil.DB(t)
	dataDir := t.TempDir()
	cfg, err := config.Load(func(k string) string {
		return map[string]string{
			"CCCP_DATABASE_URL":     "postgres://unused",
			"CCCP_ENROLLMENT_TOKEN": enrollToken,
			"CCCP_ADMIN_PASSWORD":   "correct horse battery",
			"CCCP_MAX_UPLOAD_MB":    "8",
			"CCCP_DATA_DIR":         dataDir,
			"CCCP_ANSIBLE_TOKEN":    ansibleToken,
			"CCCP_INVENTORY":        "true",
		}[k]
	})
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s, err := server.New(context.Background(), cfg, pool, log)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler)
	t.Cleanup(ts.Close)
	return s, ts
}

func testdata(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func post(t *testing.T, url, token string, body []byte, hdr map[string]string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&m)
	return resp.StatusCode, m
}

func TestEnrollAndUpload(t *testing.T) {
	_, ts := newServer(t)
	enroll := []byte(`{"machineId":"4C4C4544-0042","computerName":"srv-weak"}`)

	if code, _ := post(t, ts.URL+"/api/v1/enroll", "wrong", enroll, nil); code != http.StatusUnauthorized {
		t.Fatalf("enroll with wrong token: %d", code)
	}
	code, body := post(t, ts.URL+"/api/v1/enroll", enrollToken, enroll, nil)
	if code != http.StatusCreated {
		t.Fatalf("enroll: %d %v", code, body)
	}
	key, _ := body["key"].(string)
	if !strings.HasPrefix(key, "cccp_") {
		t.Fatalf("key: %q", key)
	}

	// The report has no machine id yet (old client), so it is accepted for the enrolled machine.
	scan := testdata(t, "scan-linux-weak.json")
	code, body = post(t, ts.URL+"/api/v1/reports", key, scan, map[string]string{"Content-Type": "application/json"})
	if code != http.StatusCreated || body["kind"] != "scan" || body["duplicate"] != false {
		t.Fatalf("upload: %d %v", code, body)
	}
	assetID := body["assetId"]

	// Same report again, gzip-compressed: accepted as a duplicate.
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	_, _ = w.Write(scan)
	_ = w.Close()
	code, body = post(t, ts.URL+"/api/v1/reports", key, gz.Bytes(), map[string]string{"Content-Encoding": "gzip"})
	if code != http.StatusOK || body["duplicate"] != true || body["assetId"] != assetID {
		t.Fatalf("gzip duplicate upload: %d %v", code, body)
	}

	// SBOM with the same key lands on the same asset.
	code, body = post(t, ts.URL+"/api/v1/reports", key, testdata(t, "sbom-rocky.cdx.json"), nil)
	if code != http.StatusCreated || body["kind"] != "cyclonedx" || body["assetId"] != assetID {
		t.Fatalf("SBOM upload: %d %v", code, body)
	}

	// A report claiming another machine id is refused.
	var m map[string]any
	_ = json.Unmarshal(scan, &m)
	m["Host"].(map[string]any)["MachineId"] = "someone-else"
	m["Scan"].(map[string]any)["Id"] = "other-scan"
	other, _ := json.Marshal(m)
	if code, body = post(t, ts.URL+"/api/v1/reports", key, other, nil); code != http.StatusForbidden {
		t.Fatalf("foreign machine id: %d %v", code, body)
	}

	if code, _ = post(t, ts.URL+"/api/v1/reports", key, []byte(`{"not":"a report"}`), nil); code != http.StatusBadRequest {
		t.Fatalf("garbage: %d", code)
	}
	if code, _ = post(t, ts.URL+"/api/v1/reports", "cccp_nope", scan, nil); code != http.StatusUnauthorized {
		t.Fatalf("unknown key: %d", code)
	}
	if code, _ = post(t, ts.URL+"/api/v1/reports", key, bytes.Repeat([]byte(" "), 9<<20), nil); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("too large: %d", code)
	}
}

// browser is a client with cookies that does not follow redirects, like a person clicking around.
func browser(t *testing.T) *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func TestWebSignInAndPages(t *testing.T) {
	s, ts := newServer(t)
	if _, err := s.Store.Ingest(context.Background(), testdata(t, "scan-linux-weak.json"), "import", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Store.Ingest(context.Background(), testdata(t, "sbom-rocky.cdx.json"), "import", nil); err != nil {
		t.Fatal(err)
	}
	c := browser(t)

	resp, err := c.Get(ts.URL + "/assets")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(resp.Header.Get("Location"), "/login") {
		t.Fatalf("not signed in: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}

	form := url.Values{"username": {"admin"}, "password": {"wrong password!"}, "next": {"/assets"}}
	resp, _ = c.PostForm(ts.URL+"/login/local", form)
	if !strings.Contains(resp.Header.Get("Location"), "error=bad_credentials") {
		t.Fatalf("wrong password: %s", resp.Header.Get("Location"))
	}

	// A form posted from another site is refused.
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/login/local", strings.NewReader("username=admin"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	if resp, _ = c.Do(req); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-site post: %d", resp.StatusCode)
	}

	form.Set("password", "correct horse battery")
	resp, _ = c.PostForm(ts.URL+"/login/local", form)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/assets" {
		t.Fatalf("sign in: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}

	page := func(path string) string {
		t.Helper()
		resp, err := c.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d %s", path, resp.StatusCode, b)
		}
		return string(b)
	}
	list := page("/assets")
	if !strings.Contains(list, "srv-weak") || !strings.Contains(list, "rocky-sbom") {
		t.Fatalf("asset list misses assets")
	}
	if !strings.Contains(page("/assets?q=rocky"), "rocky-sbom") || strings.Contains(page("/assets?q=rocky"), "srv-weak") {
		t.Fatal("filter does not work")
	}
	idx := strings.Index(list, `href="/assets/`)
	id := strings.SplitN(list[idx+len(`href="/assets/`):], `"`, 2)[0]
	for _, tab := range []string{"", "?tab=results&status=", "?tab=apps", "?tab=sbom", "?tab=history", "?tab=keys"} {
		page("/assets/" + id + tab)
	}
	if !strings.Contains(page("/assets/"+id), "Critical") {
		t.Fatal("asset page shows no failed checks")
	}
	page("/audit")

	// History and dashboards: a second scan where one check is fixed, then the aggregation job.
	var m map[string]any
	_ = json.Unmarshal(testdata(t, "scan-linux-weak.json"), &m)
	m["Scan"].(map[string]any)["Id"] = "second-scan"
	m["Scan"].(map[string]any)["StartedAt"] = time.Now().UTC().Format(time.RFC3339)
	for _, r := range m["Results"].([]any) {
		if res := r.(map[string]any); res["Id"] == "WC-LNX-ACC-001" {
			res["Status"] = "Pass"
		}
	}
	second, _ := json.Marshal(m)
	if _, err := s.Store.Ingest(context.Background(), second, "import", nil); err != nil {
		t.Fatal(err)
	}
	if err := (&jobs.History{Pool: s.Pool, Log: s.Log}).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	dash := page("/")
	for _, want := range []string{"Average weighted score", "Most failed checks", "<svg class=\"chart\"", "Fail → Pass"} {
		if !strings.Contains(dash, want) {
			t.Fatalf("dashboard misses %q", want)
		}
	}
	page("/?range=1095")
	if !strings.Contains(page("/checks?q=ACC-001"), "WC-LNX-ACC-001") {
		t.Fatal("check list filter")
	}
	if c := page("/checks/WC-LNX-ACC-001?range=30"); !strings.Contains(c, "srv-weak") || !strings.Contains(c, "Fail → Pass") {
		t.Fatal("check page misses the machine or its change")
	}
	page("/checks/WC-LNX-ACC-001?status=")
	if !strings.Contains(page("/controls"), ">5.17<") {
		t.Fatal("controls page misses 5.17")
	}
	page("/controls/5.17")
	if !strings.Contains(page("/assets/"+id+"?tab=changes"), "Fail → Pass") {
		t.Fatal("asset changes tab")
	}
	// Vulnerabilities: one known exploited CVE found through the Windows build, one uncertain program match.
	_, err = s.Pool.Exec(context.Background(), `
		INSERT INTO vulnerabilities (id, severity, cvss, epss, kev, kev_due, kev_ransomware, description, url)
		VALUES ('CVE-2026-40001', 'High', 7.8, 0.31, true, '2026-12-03', true, 'Windows Kernel EoP', 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-40001'),
		       ('CVE-2024-9999', 'Critical', 9.8, NULL, false, NULL, false, 'Guessed program', 'javascript:alert(1)');
		INSERT INTO asset_vulns (asset_id, vuln_id, package, version, fixed_in, source, confidence, matched_by)
		VALUES (`+id+`, 'CVE-2026-40001', 'Microsoft Windows 11 Pro', '22631.6000', '22631.6060 (KB5070002)', 'msrc', 'exact', 'windows-build'),
		       (`+id+`, 'CVE-2024-9999', 'Contoso Notes', '1.0', '', 'grype', 'uncertain', 'guessed-cpe');`)
	if err != nil {
		t.Fatal(err)
	}
	if v := page("/vulnerabilities"); !strings.Contains(v, "CVE-2026-40001") || strings.Contains(v, "CVE-2024-9999") || !strings.Contains(v, ">KEV<") {
		t.Fatal("vulnerability list should show the exact KEV match only")
	}
	if !strings.Contains(page("/vulnerabilities?uncertain=1"), "CVE-2024-9999") {
		t.Fatal("uncertain matches are not shown on request")
	}
	if strings.Contains(page("/vulnerabilities?kev=1&uncertain=1"), "CVE-2024-9999") {
		t.Fatal("KEV filter")
	}
	if v := page("/vulnerabilities/CVE-2026-40001"); !strings.Contains(v, "22631.6060 (KB5070002)") || !strings.Contains(v, "Windows build") {
		t.Fatal("vulnerability page misses the fix")
	}
	if v := page("/vulnerabilities/CVE-2024-9999"); strings.Contains(v, "javascript:") {
		t.Fatal("a non-http source link was rendered")
	}
	if v := page("/assets/" + id + "?tab=vulns"); !strings.Contains(v, "Vulnerabilities (2, 1 KEV)") || !strings.Contains(v, "uncertain") {
		t.Fatal("asset vulnerability tab")
	}
	if strings.Contains(page("/assets/"+id+"?tab=vulns&exact=1"), "CVE-2024-9999") {
		t.Fatal("asset tab exact filter")
	}
	if !strings.Contains(page("/"), "Machines with known exploited CVEs") {
		t.Fatal("dashboard misses the KEV tile")
	}
	for _, missing := range []string{"/checks/NOPE", "/controls/99.99", "/vulnerabilities/CVE-1999-0001"} {
		if resp, _ := c.Get(ts.URL + missing); resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s: %d, want 404", missing, resp.StatusCode)
		}
	}

	resp, _ = c.PostForm(ts.URL+"/logout", nil)
	if resp, _ = c.Get(ts.URL + "/assets"); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("still signed in after logout: %d", resp.StatusCode)
	}
}

func TestFileImport(t *testing.T) {
	s, _ := newServer(t)
	dir := t.TempDir()
	write := func(name string, b []byte) {
		p := filepath.Join(dir, name)
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
		old := time.Now().Add(-time.Hour)
		_ = os.Chtimes(p, old, old)
	}
	write("SRV-WEAK.json", testdata(t, "scan-linux-weak.json"))
	write("hosts/rocky.cdx.json", testdata(t, "sbom-rocky.cdx.json"))
	write("SRV-WEAK.status.json", []byte(`{"Status":"Failed"}`))
	write("fleet-summary.json", []byte(`{}`))
	write("broken.json", []byte(`{not json`))

	im := &fileimport.Importer{Dir: dir, Pool: s.Pool, Store: s.Store, Log: s.Log, MaxSize: 8 << 20}
	st, err := im.RunStats(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.Imported != 2 || st.Failed != 1 {
		t.Fatalf("first run: %+v", st)
	}
	// Nothing new: nothing happens, and the broken file is not retried until it changes.
	if st, _ = im.RunStats(context.Background()); st != (fileimport.Stats{}) {
		t.Fatalf("second run: %+v", st)
	}
}

func TestRetentionKeepsLatestScan(t *testing.T) {
	s, _ := newServer(t)
	ctx := context.Background()
	scan := testdata(t, "scan-linux-weak.json")
	for i, at := range []string{"2024-01-01T00:00:00Z", "2024-02-01T00:00:00Z", time.Now().UTC().Format(time.RFC3339)} {
		var m map[string]any
		_ = json.Unmarshal(scan, &m)
		m["Scan"].(map[string]any)["Id"] = "r" + string(rune('0'+i))
		m["Scan"].(map[string]any)["StartedAt"] = at
		b, _ := json.Marshal(m)
		if _, err := s.Store.Ingest(ctx, b, "import", nil); err != nil {
			t.Fatal(err)
		}
	}
	r := &jobs.Retention{Pool: s.Pool, Log: s.Log, ScanRetention: 395 * 24 * time.Hour, RawRetention: 30 * 24 * time.Hour}
	if err := r.Run(ctx); err != nil {
		t.Fatal(err)
	}
	var scans, raw int
	_ = s.Pool.QueryRow(ctx, "SELECT count(*), count(raw_gz) FROM scans").Scan(&scans, &raw)
	if scans != 1 || raw != 1 {
		t.Fatalf("after retention: %d scans, %d with raw report; want 1 and 1", scans, raw)
	}
}
