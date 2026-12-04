// Package web is the server-rendered web interface (templ + htmx), embedded in the binary.
package web

//go:generate templ generate

import (
	"embed"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/a-h/templ"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/clbi/CCCP-Server/internal/alerts"
	"github.com/clbi/CCCP-Server/internal/auth"
	"github.com/clbi/CCCP-Server/internal/db"
)

//go:embed static
var static embed.FS

// Web serves the pages.
type Web struct {
	Pool *pgxpool.Pool
	Auth *auth.Auth
	Log  *slog.Logger
	// AnsibleToken lets inventory scripts read /ansible/inventory.* without a session (empty: off).
	AnsibleToken string
	Inventory    bool // inventory mode (CCCP_INVENTORY)
	LDAPEnabled  bool
	SilentDays   int
	Alerts       *alerts.Notifier
}

// Register adds the page routes to mux.
func (h *Web) Register(mux *http.ServeMux) {
	mux.Handle("GET /static/", http.FileServerFS(static))
	mux.HandleFunc("GET /login", h.login)
	mux.Handle("GET /{$}", auth.RequireUser(http.HandlerFunc(h.dashboard)))
	mux.Handle("GET /assets", auth.RequireUser(http.HandlerFunc(h.assets)))
	mux.Handle("GET /assets/{id}", auth.RequireUser(http.HandlerFunc(h.asset)))
	mux.Handle("GET /checks", auth.RequireUser(http.HandlerFunc(h.checks)))
	mux.Handle("GET /checks/{id}", auth.RequireUser(http.HandlerFunc(h.check)))
	mux.Handle("GET /controls", auth.RequireUser(http.HandlerFunc(h.controls)))
	mux.Handle("GET /controls/{id}", auth.RequireUser(http.HandlerFunc(h.control)))
	mux.Handle("GET /vulnerabilities", auth.RequireUser(http.HandlerFunc(h.vulnerabilities)))
	mux.Handle("GET /vulnerabilities/{id}", auth.RequireUser(http.HandlerFunc(h.vulnerability)))
	mux.Handle("POST /assets/{id}/revoke-keys", auth.RequireAdmin(http.HandlerFunc(h.revokeKeys)))
	mux.Handle("GET /audit", auth.RequireAdmin(http.HandlerFunc(h.auditFiltered)))
	mux.Handle("GET /priority", auth.RequireUser(http.HandlerFunc(h.priority)))
	mux.Handle("POST /assets/{id}/properties", auth.RequireAdmin(http.HandlerFunc(h.saveProperties)))
	mux.Handle("GET /risk", auth.RequireUser(http.HandlerFunc(h.risks)))
	mux.Handle("POST /risk", auth.RequireAdmin(http.HandlerFunc(h.acceptRisk)))
	mux.Handle("POST /risk/{id}/revoke", auth.RequireAdmin(http.HandlerFunc(h.revokeRisk)))
	mux.Handle("GET /settings/priority", auth.RequireAdmin(http.HandlerFunc(h.weights)))
	mux.Handle("POST /settings/priority", auth.RequireAdmin(http.HandlerFunc(h.saveWeights)))
	mux.Handle("GET /ansible/{file}", http.HandlerFunc(h.inventory))
	mux.Handle("GET /inventory", auth.RequireUser(http.HandlerFunc(h.inventoryPage)))
	mux.Handle("POST /inventory/import", auth.RequireAdmin(http.HandlerFunc(h.importInventory)))
	mux.Handle("GET /settings", auth.RequireAdmin(http.HandlerFunc(h.settings)))
	mux.Handle("POST /settings/webhooks", auth.RequireAdmin(http.HandlerFunc(h.addWebhook)))
	mux.Handle("POST /settings/webhooks/{id}/{action}", auth.RequireAdmin(http.HandlerFunc(h.webhookAction)))
}

var loginErrors = map[string]string{
	"bad_credentials": "Wrong user name or password.",
	"too_many":        "Too many failed attempts. Try again in 15 minutes.",
	"no_role":         "You signed in, but your account is not in any group that gives access to CCCP Server. Ask an administrator.",
	"oidc_failed":     "Sign-in with your organisation failed. Try again, or ask an administrator to check the server log.",
	"oidc_disabled":   "Sign-in with your organisation is not set up on this server.",
	"local_disabled":  "The local administrator account is turned off.",
}

func (h *Web) login(w http.ResponseWriter, r *http.Request) {
	if auth.UserFrom(r.Context()) != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	next := r.URL.Query().Get("next")
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") {
		next = "/"
	}
	h.render(w, r, loginPage(h.Auth.OIDCEnabled(), h.Auth.LocalEnabled(), loginErrors[r.URL.Query().Get("error")], next))
}

func (h *Web) assets(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	kind := r.URL.Query().Get("kind")
	if kind != "host" && kind != "tenant" {
		kind = ""
	}
	rows, err := db.New(h.Pool).ListAssetsByKind(r.Context(), db.ListAssetsByKindParams{Kind: kind, Q: q})
	if err != nil {
		h.fail(w, err)
		return
	}
	h.render(w, r, assetsPage(auth.UserFrom(r.Context()), q, kind, rows))
}

func (h *Web) asset(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	q := db.New(h.Pool)
	a, err := q.GetAsset(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		http.NotFound(w, r)
		return
	} else if err != nil {
		h.fail(w, err)
		return
	}
	user := auth.UserFrom(ctx)
	v := assetView{Asset: a, Tab: r.URL.Query().Get("tab"), Range: parseRange(r.URL.Query().Get("range"))}
	if v.Trend, err = q.AssetTrend(ctx, db.AssetTrendParams{AssetID: id, Since: today().AddDate(0, 0, -v.Range)}); err != nil {
		h.fail(w, err)
		return
	}
	if v.VulnCounts, err = q.AssetVulnCounts(ctx, id); err != nil {
		h.fail(w, err)
		return
	}
	if a.LastScanID != nil {
		if s, err := q.GetScan(ctx, *a.LastScanID); err == nil {
			v.Scan = &s
		}
	}
	switch v.Tab {
	case "apps":
		v.Apps, err = q.ListAssetApps(ctx, id)
	case "sbom":
		var s db.LatestSBOMRow
		if s, err = q.LatestSBOM(ctx, id); err == nil {
			v.SBOM = &s
			v.Comps, err = q.ListSBOMComponents(ctx, id)
		} else if errors.Is(err, pgx.ErrNoRows) {
			err = nil
		}
	case "properties":
		v.Tags, err = q.ListAssetTags(ctx, id)
	case "vulns":
		v.ExactOnly = r.URL.Query().Get("exact") == "1"
		v.Vulns, err = q.AssetVulnerabilities(ctx, db.AssetVulnerabilitiesParams{AssetID: id, ExactOnly: v.ExactOnly})
	case "changes":
		v.Changes, err = q.AssetChanges(ctx, db.AssetChangesParams{AssetID: id, Lim: 500})
	case "history":
		v.Scans, err = q.ListScansForAsset(ctx, db.ListScansForAssetParams{AssetID: id, Limit: 400})
	case "keys":
		if !user.IsAdmin() {
			http.Error(w, "Only administrators can see upload keys.", http.StatusForbidden)
			return
		}
		v.Keys, err = q.ListHostKeys(ctx, id)
	default:
		v.Tab = "results"
		v.Status = "Fail"
		if s, ok := r.URL.Query()["status"]; ok {
			v.Status = s[0]
		}
		v.Results, err = q.ListAssetResults(ctx, db.ListAssetResultsParams{AssetID: id, Status: v.Status})
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	h.render(w, r, assetPage(user, v))
}

func (h *Web) revokeKeys(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	q := db.New(h.Pool)
	n, err := q.RevokeHostKeys(r.Context(), id)
	if err != nil {
		h.fail(w, err)
		return
	}
	user := auth.UserFrom(r.Context())
	_ = q.AddAudit(r.Context(), db.AddAuditParams{Actor: user.Subject, Action: "keys.revoked", Target: fmt.Sprintf("asset:%d", id), Detail: fmt.Sprintf("%d key(s)", n)})
	http.Redirect(w, r, fmt.Sprintf("/assets/%d?tab=keys", id), http.StatusSeeOther)
}

func (h *Web) render(w http.ResponseWriter, r *http.Request, c templ.Component) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := c.Render(r.Context(), w); err != nil {
		h.Log.Error("render", "err", err)
	}
}

func (h *Web) fail(w http.ResponseWriter, err error) {
	h.Log.Error("page failed", "err", err)
	http.Error(w, "Something went wrong. The server log has the details.", http.StatusInternalServerError)
}

// Template helpers.

func ago(t *time.Time) string {
	if t == nil {
		return "never"
	}
	d := time.Since(*t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h ago", int(d.Hours()))
	}
	return fmt.Sprintf("%d days ago", int(d.Hours()/24))
}

func score(s *float64) string {
	if s == nil {
		return "–"
	}
	return strconv.Itoa(int(math.Round(*s)))
}

func count(n *int32) string {
	if n == nil {
		return "–"
	}
	return strconv.Itoa(int(*n))
}

func sevClass[T int32 | *int32](sev string, n T) string {
	var v int32
	switch x := any(n).(type) {
	case int32:
		v = x
	case *int32:
		if x != nil {
			v = *x
		}
	}
	if v > 0 {
		return "has-" + strings.ToLower(sev)
	}
	return ""
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func join(s []string) string { return strings.Join(s, ", ") }
