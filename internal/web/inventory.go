package web

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/clbi/CCCP-Server/internal/alerts"
	"github.com/clbi/CCCP-Server/internal/auth"
	"github.com/clbi/CCCP-Server/internal/db"
	"github.com/clbi/CCCP-Server/internal/directory"
)

var inventoryViews = []string{"never", "silent", "disabled", "unlisted", "gone"}

type inventoryView struct {
	Enabled     bool
	LDAP        bool
	View        string
	SilentDays  int
	Counts      db.InventoryCountsRow
	Rows        []db.InventoryListRow
	Imported    string
	ImportError string
}

func viewTitle(v string, days int) string {
	switch v {
	case "never":
		return "Never scanned"
	case "silent":
		return fmt.Sprintf("Silent for %d days", days)
	case "disabled":
		return "Disabled in the directory"
	case "unlisted":
		return "Not in the directory"
	case "gone":
		return "Removed from the directory"
	}
	return v
}

func (h *Web) inventoryPage(w http.ResponseWriter, r *http.Request) {
	h.renderInventory(w, r, "")
}

func (h *Web) renderInventory(w http.ResponseWriter, r *http.Request, importErr string) {
	ctx := r.Context()
	v := inventoryView{Enabled: h.Inventory, LDAP: h.LDAPEnabled, SilentDays: h.SilentDays, View: r.URL.Query().Get("view"),
		Imported: r.URL.Query().Get("imported"), ImportError: importErr}
	if !slices.Contains(inventoryViews, v.View) {
		v.View = "never"
	}
	if v.Enabled {
		q := db.New(h.Pool)
		gone, err := q.LatestDirectorySeen(ctx)
		if err != nil {
			h.fail(w, err)
			return
		}
		p := db.InventoryCountsParams{SilentBefore: time.Now().Add(-time.Duration(h.SilentDays) * 24 * time.Hour), GoneBefore: gone.Add(-time.Minute)}
		if v.Counts, err = q.InventoryCounts(ctx, p); err != nil {
			h.fail(w, err)
			return
		}
		if v.Rows, err = q.InventoryList(ctx, db.InventoryListParams{View: v.View, SilentBefore: p.SilentBefore, GoneBefore: p.GoneBefore}); err != nil {
			h.fail(w, err)
			return
		}
	}
	if importErr != "" {
		w.WriteHeader(http.StatusBadRequest)
	}
	h.render(w, r, inventoryPageT(auth.UserFrom(ctx), v))
}

func (v inventoryView) count(view string) int32 {
	switch view {
	case "never":
		return v.Counts.NeverScanned
	case "silent":
		return v.Counts.Silent
	case "disabled":
		return v.Counts.Disabled
	case "unlisted":
		return v.Counts.NotInDirectory
	case "gone":
		return v.Counts.Gone
	}
	return 0
}

// maxCSV is the largest directory export accepted (a few hundred bytes per computer).
const maxCSV = 32 << 20

func (h *Web) importInventory(w http.ResponseWriter, r *http.Request) {
	if !h.Inventory {
		http.Error(w, "Inventory mode is off (CCCP_INVENTORY).", http.StatusNotFound)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxCSV)
	f, _, err := r.FormFile("file")
	if err != nil {
		h.renderInventory(w, r, "Choose a CSV file (at most 32 MB).")
		return
	}
	defer f.Close()
	computers, err := directory.ParseCSV(f)
	if err == nil && len(computers) == 0 {
		err = errors.New("the CSV lists no computers")
	}
	if err != nil {
		h.renderInventory(w, r, err.Error())
		return
	}
	ctx := r.Context()
	created, err := directory.Store(ctx, h.Pool, "csv", computers, time.Now())
	if err != nil {
		h.fail(w, err)
		return
	}
	user := auth.UserFrom(ctx)
	_ = db.New(h.Pool).AddAudit(ctx, db.AddAuditParams{Actor: user.Subject, Action: "inventory.imported", Target: "directory CSV",
		Detail: fmt.Sprintf("%d computers, %d new", len(computers), created)})
	h.rescore(r)
	http.Redirect(w, r, "/inventory?imported="+url.QueryEscape(fmt.Sprintf("%d computers read, %d new machines", len(computers), created)), http.StatusSeeOther)
}

// Settings and webhooks.

type webhooksView struct {
	Hooks []db.Webhook
	Err   string
	Note  string
}

func (h *Web) settings(w http.ResponseWriter, r *http.Request) {
	h.renderWebhooks(w, r, http.StatusOK, "", r.URL.Query().Get("note"))
}

func (h *Web) renderWebhooks(w http.ResponseWriter, r *http.Request, status int, errMsg, note string) {
	hooks, err := db.New(h.Pool).ListWebhooks(r.Context())
	if err != nil {
		h.fail(w, err)
		return
	}
	w.WriteHeader(status)
	h.render(w, r, settingsPage(auth.UserFrom(r.Context()), webhooksView{Hooks: hooks, Err: errMsg, Note: note}))
}

func (h *Web) addWebhook(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	name, hookURL := strings.TrimSpace(r.FormValue("name")), strings.TrimSpace(r.FormValue("url"))
	u, err := url.Parse(hookURL)
	if name == "" || err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		h.renderWebhooks(w, r, http.StatusBadRequest, "Give the webhook a name and its incoming webhook URL (https://…).", "")
		return
	}
	days, err := strconv.Atoi(r.FormValue("silent_days"))
	if err != nil || days < 1 || days > 365 {
		h.renderWebhooks(w, r, http.StatusBadRequest, "Silent days must be between 1 and 365.", "")
		return
	}
	kind := r.FormValue("kind")
	if kind != "slack" && kind != "mattermost" {
		kind = alerts.KindFor(hookURL)
	}
	onKEV, onSilent := r.FormValue("on_kev") != "", r.FormValue("on_silent") != ""
	if !onKEV && !onSilent {
		h.renderWebhooks(w, r, http.StatusBadRequest, "Choose at least one kind of alert.", "")
		return
	}
	user := auth.UserFrom(ctx)
	q := db.New(h.Pool)
	id, err := q.CreateWebhook(ctx, db.CreateWebhookParams{Name: name, Url: hookURL, Kind: kind, OnKev: onKEV, OnSilent: onSilent, SilentDays: int32(days), CreatedBy: user.Subject})
	if err != nil {
		h.fail(w, err)
		return
	}
	_ = q.AddAudit(ctx, db.AddAuditParams{Actor: user.Subject, Action: "webhook.added", Target: fmt.Sprintf("webhook:%d", id),
		Detail: fmt.Sprintf("%s (%s, %s)", name, kind, u.Host)})
	note := "Webhook added and a first message sent."
	if err := h.Alerts.Connect(ctx, id); err != nil {
		note = "Webhook added, but the first message failed: " + err.Error()
	}
	http.Redirect(w, r, "/settings?note="+url.QueryEscape(note), http.StatusSeeOther)
}

func (h *Web) webhookAction(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	q := db.New(h.Pool)
	hook, err := q.GetWebhook(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		http.NotFound(w, r)
		return
	} else if err != nil {
		h.fail(w, err)
		return
	}
	user := auth.UserFrom(ctx)
	note := ""
	switch r.PathValue("action") {
	case "delete":
		if err := q.DeleteWebhook(ctx, id); err != nil {
			h.fail(w, err)
			return
		}
		_ = q.AddAudit(ctx, db.AddAuditParams{Actor: user.Subject, Action: "webhook.deleted", Target: fmt.Sprintf("webhook:%d", id), Detail: hook.Name})
		note = "Webhook deleted."
	case "test":
		note = "Test message sent."
		if err := h.Alerts.Test(ctx, id); err != nil {
			note = "Test failed: " + err.Error()
		}
	default:
		http.NotFound(w, r)
		return
	}
	http.Redirect(w, r, "/settings?note="+url.QueryEscape(note), http.StatusSeeOther)
}

// webhookHost shows where a webhook posts without its secret path.
func webhookHost(u string) string {
	p, err := url.Parse(u)
	if err != nil {
		return "?"
	}
	return p.Scheme + "://" + p.Host + "/…"
}

// coverage splits the machines by whether they report. The three parts do not overlap.
func (v inventoryView) coverage() []part {
	c := v.Counts
	return []part{
		{Name: "Reporting", Class: "c-ok", N: c.Hosts - c.NeverScanned - c.Silent},
		{Name: fmt.Sprintf("Silent for %d days", v.SilentDays), Class: "c-high", N: c.Silent, Href: "/inventory?view=silent"},
		{Name: "Never scanned", Class: "c-crit", N: c.NeverScanned, Href: "/inventory?view=never"},
	}
}
