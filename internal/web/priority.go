package web

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/a-h/templ"
	"github.com/jackc/pgx/v5"

	"github.com/clbi/CCCP-Server/internal/ansible"
	"github.com/clbi/CCCP-Server/internal/auth"
	"github.com/clbi/CCCP-Server/internal/db"
	"github.com/clbi/CCCP-Server/internal/priority"
)

// priorityFilter is the filter of the priority page, also used for Ansible exports.
type priorityFilter struct {
	Bucket, Tag, Family, Q string
}

func filterFrom(r *http.Request) priorityFilter {
	qs := r.URL.Query()
	f := priorityFilter{Bucket: qs.Get("bucket"), Tag: qs.Get("tag"), Family: qs.Get("family"), Q: strings.TrimSpace(qs.Get("q"))}
	if !slices.Contains(priority.Buckets, f.Bucket) {
		f.Bucket = ""
	}
	return f
}

func (f priorityFilter) values() url.Values {
	v := url.Values{}
	for k, s := range map[string]string{"bucket": f.Bucket, "tag": f.Tag, "family": f.Family, "q": f.Q} {
		if s != "" {
			v.Set(k, s)
		}
	}
	return v
}

// with returns the filter with one field changed, as a priority page URL.
func (f priorityFilter) with(field, value string) templ.SafeURL {
	switch field {
	case "bucket":
		f.Bucket = value
	case "tag":
		f.Tag = value
	case "family":
		f.Family = value
	}
	if v := f.values().Encode(); v != "" {
		return templ.SafeURL("/priority?" + v)
	}
	return "/priority"
}

func (f priorityFilter) export(ext string) templ.SafeURL {
	u := "/ansible/inventory." + ext
	if v := f.values().Encode(); v != "" {
		u += "?" + v
	}
	return templ.SafeURL(u)
}

func (f priorityFilter) params(hostsOnly bool) db.PriorityListParams {
	return db.PriorityListParams{Bucket: f.Bucket, Tag: f.Tag, Family: f.Family, Q: f.Q, HostsOnly: hostsOnly}
}

type priorityView struct {
	Filter  priorityFilter
	Rows    []db.PriorityListRow
	Buckets map[string]int32
	Tags    []db.TagCountsRow
}

func (h *Web) priority(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := db.New(h.Pool)
	v := priorityView{Filter: filterFrom(r), Buckets: map[string]int32{}}
	var err error
	if v.Rows, err = q.PriorityList(ctx, v.Filter.params(true)); err != nil {
		h.fail(w, err)
		return
	}
	counts, err := q.BucketCounts(ctx)
	if err != nil {
		h.fail(w, err)
		return
	}
	for _, c := range counts {
		v.Buckets[c.Bucket] = c.Assets
	}
	if v.Tags, err = q.TagCounts(ctx); err != nil {
		h.fail(w, err)
		return
	}
	h.render(w, r, priorityPage(auth.UserFrom(ctx), v))
}

var tagRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// parseTags reads tags separated by spaces or commas. Tags are lower-cased.
func parseTags(s string) ([]string, error) {
	var out []string
	for _, t := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' || r == '\r' }) {
		if !tagRe.MatchString(t) {
			return nil, fmt.Errorf("%q is not a valid tag: use letters a-z, digits, - and _, starting with a letter or digit", t)
		}
		if !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	return out, nil
}

func (h *Web) saveProperties(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	crit, exp := r.FormValue("criticality"), r.FormValue("exposure")
	if !slices.Contains(priority.Criticalities, crit) || !slices.Contains(priority.Exposures, exp) {
		http.Error(w, "Choose a criticality and an exposure from the lists.", http.StatusBadRequest)
		return
	}
	tags, err := parseTags(r.FormValue("tags"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	owner, notes := strings.TrimSpace(r.FormValue("owner")), strings.TrimSpace(r.FormValue("notes"))
	if len(owner) > 200 || len(notes) > 4000 {
		http.Error(w, "Owner or notes are too long.", http.StatusBadRequest)
		return
	}
	ctx := r.Context()
	user := auth.UserFrom(ctx)
	err = pgx.BeginFunc(ctx, h.Pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		a, err := q.GetAsset(ctx, id)
		if err != nil {
			return err
		}
		old, err := q.ListAssetTags(ctx, id)
		if err != nil {
			return err
		}
		if err := q.UpdateAssetProperties(ctx, db.UpdateAssetPropertiesParams{ID: id, Criticality: crit, Exposure: exp, Owner: owner, Notes: notes}); err != nil {
			return err
		}
		if err := q.DeleteAssetTags(ctx, id); err != nil {
			return err
		}
		if len(tags) > 0 {
			if err := q.AddAssetTags(ctx, db.AddAssetTagsParams{AssetID: id, Tags: tags}); err != nil {
				return err
			}
		}
		var changes []string
		if a.Criticality != crit {
			changes = append(changes, fmt.Sprintf("criticality %s → %s", a.Criticality, crit))
		}
		if a.Exposure != exp {
			changes = append(changes, fmt.Sprintf("exposure %s → %s", a.Exposure, exp))
		}
		if a.Owner != owner {
			changes = append(changes, fmt.Sprintf("owner %q → %q", a.Owner, owner))
		}
		if a.Notes != notes {
			changes = append(changes, "notes changed")
		}
		if strings.Join(old, " ") != strings.Join(tags, " ") {
			changes = append(changes, fmt.Sprintf("tags [%s] → [%s]", strings.Join(old, " "), strings.Join(tags, " ")))
		}
		if len(changes) == 0 {
			return nil
		}
		return q.AddAudit(ctx, db.AddAuditParams{Actor: user.Subject, Action: "asset.updated", Target: fmt.Sprintf("asset:%d", id), Detail: strings.Join(changes, "; ")})
	})
	if errors.Is(err, pgx.ErrNoRows) {
		http.NotFound(w, r)
		return
	} else if err != nil {
		h.fail(w, err)
		return
	}
	h.rescore(r)
	http.Redirect(w, r, fmt.Sprintf("/assets/%d?tab=properties", id), http.StatusSeeOther)
}

// rescore updates every machine's priority after a change, so the change shows at once. A failure is logged;
// the priority job tries again within minutes.
func (h *Web) rescore(r *http.Request) {
	if _, err := priority.Compute(r.Context(), h.Pool); err != nil {
		h.Log.Error("priority", "err", err)
	}
}

// maxAcceptance is the longest a risk can be accepted before it has to be looked at again.
const maxAcceptance = 2 * 365 * 24 * time.Hour

func (h *Web) acceptRisk(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	kind, ref := r.FormValue("kind"), strings.TrimSpace(r.FormValue("ref"))
	reason := strings.TrimSpace(r.FormValue("reason"))
	back := r.FormValue("back")
	if !strings.HasPrefix(back, "/") || strings.HasPrefix(back, "//") {
		back = "/risk"
	}
	if (kind != "vuln" && kind != "check") || ref == "" {
		http.Error(w, "Missing what to accept.", http.StatusBadRequest)
		return
	}
	if len(reason) < 10 || len(reason) > 4000 {
		http.Error(w, "Give a reason of at least 10 characters: why the risk is acceptable, and what limits it.", http.StatusBadRequest)
		return
	}
	expires, err := time.Parse("2006-01-02", r.FormValue("expires"))
	if err != nil || !expires.After(today()) || expires.Sub(today()) > maxAcceptance {
		http.Error(w, "Choose an end date after today and at most two years ahead.", http.StatusBadRequest)
		return
	}
	var assetID *int64
	target := "all machines"
	if s := r.FormValue("asset"); s != "" && s != "all" {
		id, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			http.Error(w, "Unknown machine.", http.StatusBadRequest)
			return
		}
		assetID = &id
		target = fmt.Sprintf("asset:%d", id)
	}
	user := auth.UserFrom(ctx)
	err = pgx.BeginFunc(ctx, h.Pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		if assetID != nil {
			if _, err := q.GetAsset(ctx, *assetID); err != nil {
				return err
			}
		}
		id, err := q.CreateRiskAcceptance(ctx, db.CreateRiskAcceptanceParams{Kind: kind, Ref: ref, AssetID: assetID, Reason: reason, ExpiresOn: expires, CreatedBy: user.Subject})
		if err != nil {
			return err
		}
		return q.AddAudit(ctx, db.AddAuditParams{Actor: user.Subject, Action: "risk.accepted", Target: target,
			Detail: fmt.Sprintf("#%d %s %s until %s: %s", id, kind, ref, expires.Format("2006-01-02"), reason)})
	})
	if errors.Is(err, pgx.ErrNoRows) {
		http.Error(w, "Unknown machine.", http.StatusBadRequest)
		return
	} else if err != nil {
		h.fail(w, err)
		return
	}
	h.rescore(r)
	http.Redirect(w, r, back, http.StatusSeeOther)
}

func (h *Web) revokeRisk(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	user := auth.UserFrom(ctx)
	err = pgx.BeginFunc(ctx, h.Pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		ra, err := q.RevokeRiskAcceptance(ctx, db.RevokeRiskAcceptanceParams{ID: id, RevokedBy: &user.Subject})
		if err != nil {
			return err
		}
		return q.AddAudit(ctx, db.AddAuditParams{Actor: user.Subject, Action: "risk.revoked", Target: fmt.Sprintf("risk:%d", id), Detail: ra.Kind + " " + ra.Ref})
	})
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		h.fail(w, err)
		return
	}
	h.rescore(r)
	http.Redirect(w, r, "/risk", http.StatusSeeOther)
}

func (h *Web) risks(w http.ResponseWriter, r *http.Request) {
	rows, err := db.New(h.Pool).ListRiskAcceptances(r.Context(), db.ListRiskAcceptancesParams{Lim: 1000})
	if err != nil {
		h.fail(w, err)
		return
	}
	h.render(w, r, risksPage(auth.UserFrom(r.Context()), rows))
}

func (h *Web) acceptancesFor(r *http.Request, kind, ref string) ([]db.ListRiskAcceptancesRow, error) {
	return db.New(h.Pool).ListRiskAcceptances(r.Context(), db.ListRiskAcceptancesParams{Kind: kind, Ref: ref, Lim: 100})
}

// Priority weights.

type weightsView struct {
	W        priority.Weights
	Defaults priority.Weights
	Err      string
	Saved    bool
}

func (h *Web) weights(w http.ResponseWriter, r *http.Request) {
	wt, err := priority.LoadWeights(r.Context(), db.New(h.Pool))
	if err != nil {
		h.Log.Warn("priority weights", "err", err)
	}
	h.render(w, r, weightsPage(auth.UserFrom(r.Context()), weightsView{W: wt, Defaults: priority.DefaultWeights(), Saved: r.URL.Query().Get("saved") == "1"}))
}

func (h *Web) saveWeights(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	user := auth.UserFrom(ctx)
	wt := priority.DefaultWeights()
	if r.FormValue("reset") == "" {
		var bad []string
		num := func(name string, dst *float64) {
			f, err := strconv.ParseFloat(strings.TrimSpace(strings.ReplaceAll(r.FormValue(name), ",", ".")), 64)
			if err != nil {
				bad = append(bad, name)
				return
			}
			*dst = f
		}
		num("cvss", &wt.CVSS)
		num("epss", &wt.EPSS)
		num("kev", &wt.KEV)
		num("checkCritical", &wt.CheckCritical)
		num("checkHigh", &wt.CheckHigh)
		num("checkMedium", &wt.CheckMedium)
		num("checkLow", &wt.CheckLow)
		num("breadth", &wt.Breadth)
		num("breadthMax", &wt.BreadthMax)
		num("patchNowAt", &wt.PatchNowAt)
		num("highAt", &wt.HighAt)
		num("mediumAt", &wt.MediumAt)
		for _, c := range priority.Criticalities {
			v := wt.Criticality[c]
			num("crit-"+c, &v)
			wt.Criticality[c] = v
		}
		for _, e := range priority.Exposures {
			v := wt.Exposure[e]
			num("exp-"+e, &v)
			wt.Exposure[e] = v
		}
		if len(bad) > 0 {
			h.render(w, r, weightsPage(user, weightsView{W: wt, Defaults: priority.DefaultWeights(), Err: "Not a number: " + strings.Join(bad, ", ")}))
			return
		}
	}
	q := db.New(h.Pool)
	if err := priority.SaveWeights(ctx, q, wt, user.Subject); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		h.render(w, r, weightsPage(user, weightsView{W: wt, Defaults: priority.DefaultWeights(), Err: err.Error()}))
		return
	}
	_ = q.AddAudit(ctx, db.AddAuditParams{Actor: user.Subject, Action: "settings.priority", Target: "priority weights", Detail: fmt.Sprintf("%+v", wt)})
	h.rescore(r)
	http.Redirect(w, r, "/settings/priority?saved=1", http.StatusSeeOther)
}

// Ansible inventories.

func (h *Web) inventory(w http.ResponseWriter, r *http.Request) {
	if auth.UserFrom(r.Context()) == nil && !h.ansibleTokenOK(r) {
		if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			http.Error(w, "wrong token", http.StatusUnauthorized)
			return
		}
		http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
		return
	}
	file := r.PathValue("file")
	ext := strings.TrimPrefix(file, "inventory.")
	if !strings.HasPrefix(file, "inventory.") || !slices.Contains([]string{"json", "ini", "yml", "csv"}, ext) {
		http.NotFound(w, r)
		return
	}
	rows, err := db.New(h.Pool).PriorityList(r.Context(), filterFrom(r).params(true))
	if err != nil {
		h.fail(w, err)
		return
	}
	hosts := make([]ansible.Host, 0, len(rows))
	for _, a := range rows {
		name := a.Fqdn
		if name == "" {
			name = a.DisplayName
		}
		hosts = append(hosts, ansible.Host{Name: name, ID: a.ID, OS: a.Os, Family: a.Family, Bucket: a.Bucket, Score: a.RiskScore,
			Criticality: a.Criticality, Exposure: a.Exposure, Owner: a.Owner, Tags: a.Tags})
	}
	var body []byte
	ctype := "text/plain; charset=utf-8"
	switch ext {
	case "json":
		body, err = ansible.JSON(hosts)
		ctype = "application/json"
	case "ini":
		body = ansible.INI(hosts)
	case "yml":
		body = ansible.YAML(hosts)
		ctype = "application/yaml"
	case "csv":
		body, err = ansible.CSV(hosts)
		ctype = "text/csv; charset=utf-8"
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Query().Get("download") == "1" {
		w.Header().Set("Content-Disposition", `attachment; filename="cccp-`+file+`"`)
	}
	_, _ = w.Write(body)
}

func (h *Web) ansibleTokenOK(r *http.Request) bool {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return ok && h.AnsibleToken != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(h.AnsibleToken)) == 1
}

// Audit log.

const auditPageSize = 200

func (h *Web) auditFiltered(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	before, _ := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
	rows, err := db.New(h.Pool).ListAuditFiltered(r.Context(), db.ListAuditFilteredParams{Q: q, Before: before, Lim: auditPageSize})
	if err != nil {
		h.fail(w, err)
		return
	}
	var older templ.SafeURL
	if len(rows) == auditPageSize {
		v := url.Values{"before": {strconv.FormatInt(rows[len(rows)-1].ID, 10)}}
		if q != "" {
			v.Set("q", q)
		}
		older = templ.SafeURL("/audit?" + v.Encode())
	}
	h.render(w, r, auditPage(auth.UserFrom(r.Context()), q, rows, older))
}

// Template helpers.

func bucketLabel(b string) string { return priority.BucketLabel(b) }

func scoreText(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) }

func defaultDate() string { return today().AddDate(0, 6, 0).Format("2006-01-02") }

func f64(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) }

// bucketLinks are the buckets as chart parts that keep the other filters of the page.
func (v priorityView) bucketLinks() []part {
	ps := bucketParts(v.Buckets)
	for i, b := range priority.Buckets {
		ps[i].Href = string(v.Filter.with("bucket", b))
	}
	return ps
}

func bucketClass(b string) string {
	switch b {
	case "patch-now":
		return "c-crit"
	case "high":
		return "c-high"
	case "medium":
		return "c-med"
	}
	return "c-low"
}
