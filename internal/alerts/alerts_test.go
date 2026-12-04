package alerts_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/clbi/CCCP-Server/internal/alerts"
	"github.com/clbi/CCCP-Server/internal/db"
	"github.com/clbi/CCCP-Server/internal/testutil"
)

type hook struct {
	mu       sync.Mutex
	messages []string
	fail     bool
}

func (h *hook) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var m struct{ Text string }
	_ = json.NewDecoder(r.Body).Decode(&m)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.fail {
		http.Error(w, "invalid_token", http.StatusForbidden)
		return
	}
	h.messages = append(h.messages, m.Text)
}

func (h *hook) take() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	m := h.messages
	h.messages = nil
	return m
}

func TestNotifier(t *testing.T) {
	pool := testutil.DB(t)
	ctx := context.Background()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	exec(`INSERT INTO assets (id, fqdn, display_name, last_scan_at) VALUES
		(1, 'web1.corp.example', 'WEB1', now()), (2, 'old.corp.example', 'OLD<1>', now() - interval '10 days')`)
	exec(`INSERT INTO vulnerabilities (id, severity, kev, kev_ransomware) VALUES ('CVE-2025-0282', 'Critical', true, true), ('CVE-2025-0001', 'High', true, false)`)
	exec(`INSERT INTO asset_vulns (asset_id, vuln_id, package, source, confidence) VALUES (1, 'CVE-2025-0282', 'ivanti', 'grype', 'exact')`)

	h := &hook{}
	srv := httptest.NewServer(h)
	defer srv.Close()
	q := db.New(pool)
	secretURL := srv.URL + "/services/T000/B000/SECRET"
	id, err := q.CreateWebhook(ctx, db.CreateWebhookParams{Name: "sec", Url: secretURL, Kind: "slack", OnKev: true, OnSilent: true, SilentDays: 7, CreatedBy: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	n := &alerts.Notifier{Pool: pool, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), BaseURL: "https://cccp.example.com", Client: srv.Client()}

	// Connecting says how things stand and does not repeat it later.
	if err := n.Connect(ctx, id); err != nil {
		t.Fatal(err)
	}
	if m := h.take(); len(m) != 1 || !strings.Contains(m[0], "Right now 1 machine(s) have known exploited") || !strings.Contains(m[0], "1 machine(s) have not reported") {
		t.Fatalf("first message: %q", m)
	}
	if err := n.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if m := h.take(); len(m) != 0 {
		t.Fatalf("repeated what the first message said: %q", m)
	}

	// A new KEV finding and a machine going silent are sent once.
	exec(`INSERT INTO asset_vulns (asset_id, vuln_id, package, source, confidence) VALUES (2, 'CVE-2025-0001', 'openssl', 'grype', 'exact')`)
	exec(`UPDATE assets SET last_scan_at = now() - interval '8 days' WHERE id = 1`)
	if err := n.Run(ctx); err != nil {
		t.Fatal(err)
	}
	m := h.take()
	if len(m) != 1 {
		t.Fatalf("messages: %q", m)
	}
	for _, want := range []string{"<https://cccp.example.com/assets/2?tab=vulns|OLD&lt;1&gt;>", "<https://cccp.example.com/vulnerabilities/CVE-2025-0001|CVE-2025-0001> in openssl", "Machines that stopped reporting", "WEB1"} {
		if !strings.Contains(m[0], want) {
			t.Errorf("message misses %q:\n%s", want, m[0])
		}
	}
	if strings.Contains(m[0], "CVE-2025-0282") {
		t.Errorf("an old finding was sent again:\n%s", m[0])
	}
	if err := n.Run(ctx); err != nil || len(h.take()) != 0 {
		t.Fatal("events were sent twice")
	}

	// An accepted risk is not announced.
	exec(`INSERT INTO assets (id, fqdn, display_name, last_scan_at) VALUES (3, 'db1.corp.example', 'DB1', now())`)
	exec(`INSERT INTO asset_vulns (asset_id, vuln_id, package, source, confidence) VALUES (3, 'CVE-2025-0001', 'openssl', 'grype', 'exact')`)
	exec(`INSERT INTO risk_acceptances (kind, ref, asset_id, reason, expires_on, created_by) VALUES ('vuln', 'CVE-2025-0001', 3, 'isolated test machine', $1, 'admin')`, time.Now().AddDate(0, 1, 0))
	if err := n.Run(ctx); err != nil || len(h.take()) != 0 {
		t.Fatal("an accepted risk was announced")
	}

	// A failing webhook records its error, without the secret URL, and tries again next time.
	h.fail = true
	exec(`UPDATE assets SET last_scan_at = now() - interval '30 days' WHERE id = 3`)
	if err := n.Run(ctx); err == nil {
		t.Fatal("want an error")
	}
	wh, _ := q.GetWebhook(ctx, id)
	if !strings.Contains(wh.LastError, "403") || strings.Contains(wh.LastError, "SECRET") {
		t.Errorf("last error: %q", wh.LastError)
	}
	h.fail = false
	if err := n.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if m := h.take(); len(m) != 1 || !strings.Contains(m[0], "DB1") {
		t.Fatalf("retry: %q", m)
	}
	if err := n.Test(ctx, id); err != nil || len(h.take()) != 1 {
		t.Fatalf("test message: %v", err)
	}
}

func TestMattermostFormat(t *testing.T) {
	if alerts.KindFor("https://hooks.slack.com/services/x") != "slack" || alerts.KindFor("https://chat.example.com/hooks/abc") != "mattermost" {
		t.Error("KindFor")
	}
}
