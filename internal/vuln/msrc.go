package vuln

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Microsoft publishes its monthly security updates as CVRF documents. For every CVE that a Windows cumulative
// update fixes, the document names the first fixed build (10.0.<build>.<revision>) per product. A Windows
// computer reports its build and revision (UBR), so a CVE applies when its revision is lower than the fix.

// MSRCBaseURL is the CVRF API. Tests point it at a local server.
var MSRCBaseURL = "https://api.msrc.microsoft.com/cvrf/v3.0"

// WindowsFix is one row of msrc_fixes.
type WindowsFix struct {
	CVE           string  `json:"cve"`
	Build         int     `json:"build"`
	FixedRevision int     `json:"fixedRevision"`
	KB            string  `json:"kb"`
	Severity      string  `json:"severity"`
	CVSS          float64 `json:"cvss"` // -1 when unknown
	Title         string  `json:"title"`
	Month         string  `json:"month"`
}

type cvrfValue struct {
	Value string `json:"Value"`
}

type cvrfDoc struct {
	DocumentTracking struct {
		Identification struct {
			ID cvrfValue `json:"ID"`
		} `json:"Identification"`
	} `json:"DocumentTracking"`
	ProductTree struct {
		FullProductName []struct {
			ProductID string `json:"ProductID"`
			Value     string `json:"Value"`
		} `json:"FullProductName"`
	} `json:"ProductTree"`
	Vulnerability []struct {
		CVE     string    `json:"CVE"`
		Title   cvrfValue `json:"Title"`
		Threats []struct {
			Type        int       `json:"Type"`
			Description cvrfValue `json:"Description"`
			ProductID   []string  `json:"ProductID"`
		} `json:"Threats"`
		CVSSScoreSets []struct {
			BaseScore float64  `json:"BaseScore"`
			ProductID []string `json:"ProductID"`
		} `json:"CVSSScoreSets"`
		Remediations []struct {
			Type        int       `json:"Type"`
			Description cvrfValue `json:"Description"`
			FixedBuild  string    `json:"FixedBuild"`
			ProductID   []string  `json:"ProductID"`
		} `json:"Remediations"`
	} `json:"Vulnerability"`
}

const (
	cvrfThreatSeverity = 3
	cvrfVendorFix      = 2
)

var severityRank = map[string]int{"Critical": 4, "Important": 3, "Moderate": 2, "Low": 1}

// ParseCVRF extracts the Windows build fixes from one monthly CVRF document (JSON).
func ParseCVRF(r io.Reader) ([]WindowsFix, error) {
	var d cvrfDoc
	if err := json.NewDecoder(r).Decode(&d); err != nil {
		return nil, fmt.Errorf("read CVRF document: %w", err)
	}
	month := d.DocumentTracking.Identification.ID.Value
	windows := map[string]bool{}
	for _, p := range d.ProductTree.FullProductName {
		// Hotpatch builds have their own revision numbering and are not what the machine reports as UBR.
		if strings.Contains(p.Value, "Windows") && !strings.Contains(strings.ToLower(p.Value), "hotpatch") {
			windows[p.ProductID] = true
		}
	}
	type key struct {
		cve   string
		build int
	}
	fixes := map[key]*WindowsFix{}
	for _, v := range d.Vulnerability {
		if !strings.HasPrefix(v.CVE, "CVE-") {
			continue
		}
		for _, rem := range v.Remediations {
			if rem.Type != cvrfVendorFix {
				continue
			}
			build, rev, ok := parseWindowsBuild(rem.FixedBuild)
			if !ok {
				continue
			}
			var products []string
			for _, id := range rem.ProductID {
				if windows[id] {
					products = append(products, id)
				}
			}
			if len(products) == 0 {
				continue
			}
			k := key{v.CVE, build}
			f := fixes[k]
			if f == nil {
				f = &WindowsFix{CVE: v.CVE, Build: build, Title: v.Title.Value, Month: month, CVSS: -1}
				fixes[k] = f
			}
			// A re-released fix moves the revision up: the latest one is what a machine needs.
			if rev > f.FixedRevision {
				f.FixedRevision = rev
				f.KB = strings.TrimPrefix(strings.TrimSpace(rem.Description.Value), "KB")
			}
			in := func(ids []string) bool {
				for _, a := range ids {
					for _, b := range products {
						if a == b {
							return true
						}
					}
				}
				return false
			}
			for _, t := range v.Threats {
				if t.Type == cvrfThreatSeverity && in(t.ProductID) && severityRank[t.Description.Value] > severityRank[f.Severity] {
					f.Severity = t.Description.Value
				}
			}
			for _, c := range v.CVSSScoreSets {
				if in(c.ProductID) && c.BaseScore > f.CVSS {
					f.CVSS = c.BaseScore
				}
			}
		}
	}
	out := make([]WindowsFix, 0, len(fixes))
	for _, f := range fixes {
		out = append(out, *f)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CVE != out[j].CVE {
			return out[i].CVE < out[j].CVE
		}
		return out[i].Build < out[j].Build
	})
	return out, nil
}

// parseWindowsBuild reads "10.0.22631.4317" (or "22631.4317") as build 22631, revision 4317.
func parseWindowsBuild(s string) (build, rev int, ok bool) {
	parts := strings.Split(strings.TrimSpace(s), ".")
	if len(parts) == 4 && parts[0] == "10" && parts[1] == "0" {
		parts = parts[2:]
	}
	if len(parts) != 2 {
		return 0, 0, false
	}
	b, err1 := strconv.Atoi(parts[0])
	r, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || b < 10000 || r < 0 {
		return 0, 0, false
	}
	return b, r, true
}

// ParseWindowsBuild reads an asset's build as the client reports it (Host.Build = "<build>.<UBR>").
func ParseWindowsBuild(s string) (build, rev int, ok bool) { return parseWindowsBuild(s) }

// FetchMSRC downloads the monthly documents of the last months (newest first) and returns their fixes.
// When the same CVE and build appear in several months, the highest revision wins.
func FetchMSRC(ctx context.Context, client *http.Client, months int) ([]WindowsFix, string, error) {
	var list struct {
		Value []struct {
			ID      string `json:"ID"`
			CvrfURL string `json:"CvrfUrl"`
		} `json:"value"`
	}
	if err := getJSON(ctx, client, MSRCBaseURL+"/updates", &list); err != nil {
		return nil, "", fmt.Errorf("list Microsoft security updates: %w", err)
	}
	type doc struct {
		id, url string
		at      time.Time
	}
	var docs []doc
	for _, v := range list.Value {
		at, err := time.Parse("2006-Jan", v.ID)
		if err != nil || v.CvrfURL == "" {
			continue // out-of-band documents have other ids; their fixes also appear in the monthly ones
		}
		docs = append(docs, doc{v.ID, v.CvrfURL, at})
	}
	sort.Slice(docs, func(i, j int) bool { return docs[i].at.After(docs[j].at) })
	if len(docs) > months {
		docs = docs[:months]
	}
	if len(docs) == 0 {
		return nil, "", fmt.Errorf("Microsoft lists no monthly security updates")
	}
	merged := map[[2]string]WindowsFix{}
	for _, d := range docs {
		var fixes []WindowsFix
		err := withBody(ctx, client, d.url, func(r io.Reader) error {
			var err error
			fixes, err = ParseCVRF(r)
			return err
		})
		if err != nil {
			return nil, "", fmt.Errorf("Microsoft security updates %s: %w", d.id, err)
		}
		for _, f := range fixes {
			k := [2]string{f.CVE, strconv.Itoa(f.Build)}
			if old, ok := merged[k]; !ok || f.FixedRevision > old.FixedRevision {
				merged[k] = f
			}
		}
	}
	out := make([]WindowsFix, 0, len(merged))
	for _, f := range merged {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CVE+strconv.Itoa(out[i].Build) < out[j].CVE+strconv.Itoa(out[j].Build)
	})
	return out, docs[0].id, nil
}

func getJSON(ctx context.Context, client *http.Client, url string, v any) error {
	return withBody(ctx, client, url, func(r io.Reader) error { return json.NewDecoder(r).Decode(v) })
}

func withBody(ctx context.Context, client *http.Client, url string, fn func(io.Reader) error) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "cccp-server")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", url, resp.Status)
	}
	return fn(io.LimitReader(resp.Body, 256<<20))
}

// WindowsSeverity maps Microsoft's rating to the severity names used for other vulnerabilities.
func WindowsSeverity(s string) string {
	switch s {
	case "Critical":
		return "Critical"
	case "Important":
		return "High"
	case "Moderate":
		return "Medium"
	case "Low":
		return "Low"
	}
	return "Unknown"
}
