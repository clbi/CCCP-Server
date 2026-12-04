// Package alerts posts to Slack and Mattermost incoming webhooks when a machine gets a known exploited
// vulnerability or stops reporting. Each event is sent once per webhook.
package alerts

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/clbi/CCCP-Server/internal/db"
)

// maxLines is how many events one message lists; the rest are counted.
const maxLines = 25

// Notifier is the alert job.
type Notifier struct {
	Pool    *pgxpool.Pool
	Log     *slog.Logger
	BaseURL string // links in messages point here
	Client  *http.Client
	Now     func() time.Time
}

func (n *Notifier) now() time.Time {
	if n.Now != nil {
		return n.Now()
	}
	return time.Now()
}

type event struct {
	key  string
	line string
}

// Message is a webhook message in the format of the webhook's kind.
type Message struct {
	kind  string
	lines []string
}

func (m *Message) link(text, href string) string {
	if m.kind == "mattermost" {
		r := strings.NewReplacer("[", "\\[", "]", "\\]")
		return "[" + r.Replace(text) + "](" + href + ")"
	}
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "|", "¦")
	return "<" + href + "|" + r.Replace(text) + ">"
}

func (m *Message) text(s string) string {
	if m.kind == "mattermost" {
		return s
	}
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

func (m *Message) payload() ([]byte, error) {
	return json.Marshal(map[string]string{"text": strings.Join(m.lines, "\n"), "username": "CCCP Server"})
}

func (n *Notifier) url(path string) string { return strings.TrimRight(n.BaseURL, "/") + path }

// events lists what a webhook should be told about now, oldest kinds first.
func (n *Notifier) events(ctx context.Context, q *db.Queries, h db.Webhook, m *Message) (kev, silent []event, err error) {
	if h.OnKev {
		rows, err := q.KEVFindings(ctx)
		if err != nil {
			return nil, nil, err
		}
		for _, r := range rows {
			line := fmt.Sprintf("• %s: %s in %s", m.link(r.DisplayName, n.url(fmt.Sprintf("/assets/%d?tab=vulns", r.AssetID))),
				m.link(r.VulnID, n.url("/vulnerabilities/"+url.PathEscape(r.VulnID))), m.text(r.Package))
			if r.KevRansomware {
				line += " (used by ransomware)"
			}
			kev = append(kev, event{fmt.Sprintf("kev:%d:%s", r.AssetID, r.VulnID), line})
		}
	}
	if h.OnSilent {
		rows, err := q.SilentAssets(ctx, n.now().Add(-time.Duration(h.SilentDays)*24*time.Hour))
		if err != nil {
			return nil, nil, err
		}
		for _, r := range rows {
			if r.LastScanAt == nil {
				continue
			}
			line := fmt.Sprintf("• %s: last report %s", m.link(r.DisplayName, n.url(fmt.Sprintf("/assets/%d", r.ID))), r.LastScanAt.Format("2006-01-02"))
			silent = append(silent, event{fmt.Sprintf("silent:%d:%d", r.ID, r.LastScanAt.Unix()), line})
		}
	}
	return kev, silent, nil
}

func unsent(evs []event, sent map[string]bool) []event {
	var out []event
	for _, e := range evs {
		if !sent[e.key] {
			out = append(out, e)
		}
	}
	return out
}

func (m *Message) section(title string, evs []event) {
	if len(evs) == 0 {
		return
	}
	if len(m.lines) > 0 {
		m.lines = append(m.lines, "")
	}
	m.lines = append(m.lines, title)
	for i, e := range evs {
		if i == maxLines {
			m.lines = append(m.lines, fmt.Sprintf("…and %d more", len(evs)-maxLines))
			break
		}
		m.lines = append(m.lines, e.line)
	}
}

// Run is the job function: it sends each webhook what is new for it.
func (n *Notifier) Run(ctx context.Context) error {
	q := db.New(n.Pool)
	hooks, err := q.ListWebhooks(ctx)
	if err != nil {
		return err
	}
	var errs []string
	for _, h := range hooks {
		if err := n.runHook(ctx, q, h); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", h.Name, err))
		}
	}
	if err := q.DeleteOldWebhookSent(ctx, n.now().Add(-400*24*time.Hour)); err != nil {
		return err
	}
	if len(errs) > 0 {
		return fmt.Errorf("webhooks failed: %s", strings.Join(errs, "; "))
	}
	return nil
}

func (n *Notifier) runHook(ctx context.Context, q *db.Queries, h db.Webhook) error {
	m := &Message{kind: h.Kind}
	kev, silent, err := n.events(ctx, q, h, m)
	if err != nil {
		return err
	}
	keys, err := q.WebhookSentKeys(ctx, h.ID)
	if err != nil {
		return err
	}
	sent := make(map[string]bool, len(keys))
	for _, k := range keys {
		sent[k] = true
	}
	kev, silent = unsent(kev, sent), unsent(silent, sent)
	if len(kev) == 0 && len(silent) == 0 {
		return nil
	}
	m.section(fmt.Sprintf("*New known exploited vulnerabilities (CISA KEV)* on %d machine(s):", countMachines(kev)), kev)
	m.section(fmt.Sprintf("*Machines that stopped reporting* (no report for %d days):", h.SilentDays), silent)
	err = n.post(ctx, h.Url, m)
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	if rerr := q.SetWebhookResult(ctx, db.SetWebhookResultParams{ID: h.ID, Error: msg}); rerr != nil {
		return rerr
	}
	if err != nil {
		return err
	}
	var newKeys []string
	for _, e := range append(kev, silent...) {
		newKeys = append(newKeys, e.key)
	}
	return q.AddWebhookSent(ctx, db.AddWebhookSentParams{WebhookID: h.ID, Keys: newKeys})
}

func countMachines(evs []event) int {
	m := map[string]bool{}
	for _, e := range evs {
		parts := strings.SplitN(e.key, ":", 3)
		if len(parts) == 3 {
			m[parts[1]] = true
		}
	}
	return len(m)
}

// Connect marks everything that is true now as sent, so a new webhook only hears about new events, and posts a
// first message saying what it will get and how things stand.
func (n *Notifier) Connect(ctx context.Context, id int64) error {
	q := db.New(n.Pool)
	h, err := q.GetWebhook(ctx, id)
	if err != nil {
		return err
	}
	m := &Message{kind: h.Kind}
	kev, silent, err := n.events(ctx, q, h, m)
	if err != nil {
		return err
	}
	var what []string
	if h.OnKev {
		what = append(what, "new known exploited vulnerabilities")
	}
	if h.OnSilent {
		what = append(what, fmt.Sprintf("machines silent for %d days", h.SilentDays))
	}
	m.lines = append(m.lines, fmt.Sprintf("CCCP Server is connected (%s). This channel will hear about %s.",
		m.link("open", n.url("/")), strings.Join(what, " and ")))
	if h.OnKev {
		m.lines = append(m.lines, fmt.Sprintf("Right now %d machine(s) have known exploited vulnerabilities: %s.",
			countMachines(kev), m.link("see them", n.url("/vulnerabilities?kev=1"))))
	}
	if h.OnSilent {
		m.lines = append(m.lines, fmt.Sprintf("Right now %d machine(s) have not reported for %d days.", len(silent), h.SilentDays))
	}
	err = n.post(ctx, h.Url, m)
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	if rerr := q.SetWebhookResult(ctx, db.SetWebhookResultParams{ID: h.ID, Error: msg}); rerr != nil {
		return rerr
	}
	var keys []string
	for _, e := range append(kev, silent...) {
		keys = append(keys, e.key)
	}
	if len(keys) > 0 {
		if err := q.AddWebhookSent(ctx, db.AddWebhookSentParams{WebhookID: h.ID, Keys: keys}); err != nil {
			return err
		}
	}
	return err
}

func (n *Notifier) post(ctx context.Context, hookURL string, m *Message) error {
	body, err := m.payload()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, hookURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	c := n.Client
	if c == nil {
		c = http.DefaultClient
	}
	resp, err := c.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // the URL holds the webhook's secret: keep it out of logs and pages
		}
		return fmt.Errorf("post to webhook: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		return fmt.Errorf("webhook answered %s: %s", resp.Status, strings.TrimSpace(string(b)))
	}
	return nil
}

// KindFor guesses the webhook kind from its URL.
func KindFor(u string) string {
	if strings.Contains(u, "hooks.slack.com") {
		return "slack"
	}
	return "mattermost"
}

// Test posts a test message to a webhook and records the result.
func (n *Notifier) Test(ctx context.Context, id int64) error {
	q := db.New(n.Pool)
	h, err := q.GetWebhook(ctx, id)
	if err != nil {
		return err
	}
	m := &Message{kind: h.Kind}
	m.lines = []string{fmt.Sprintf("Test message from CCCP Server (%s).", m.link("open", n.url("/")))}
	err = n.post(ctx, h.Url, m)
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	if rerr := q.SetWebhookResult(ctx, db.SetWebhookResultParams{ID: h.ID, Error: msg}); rerr != nil {
		return rerr
	}
	return err
}
