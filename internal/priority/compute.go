package priority

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/clbi/CCCP-Server/internal/db"
)

// SettingKey is where the weights are stored in the settings table.
const SettingKey = "priority_weights"

// LoadWeights reads the stored weights, or the defaults when none are stored. Missing fields keep their default.
func LoadWeights(ctx context.Context, q *db.Queries) (Weights, error) {
	w := DefaultWeights()
	raw, err := q.GetSetting(ctx, SettingKey)
	if errors.Is(err, pgx.ErrNoRows) {
		return w, nil
	} else if err != nil {
		return w, err
	}
	if err := json.Unmarshal(raw, &w); err != nil {
		return DefaultWeights(), fmt.Errorf("stored priority weights: %w", err)
	}
	return w, nil
}

// SaveWeights validates and stores the weights.
func SaveWeights(ctx context.Context, q *db.Queries, w Weights, by string) error {
	if err := w.Validate(); err != nil {
		return err
	}
	b, err := json.Marshal(w)
	if err != nil {
		return err
	}
	return q.SetSetting(ctx, db.SetSettingParams{Key: SettingKey, Value: b, UpdatedBy: by})
}

// Compute scores every machine and stores the result. It returns how many machines there are.
func Compute(ctx context.Context, pool *pgxpool.Pool) (int, error) {
	q := db.New(pool)
	w, err := LoadWeights(ctx, q)
	if err != nil {
		return 0, err
	}
	assets, err := q.PriorityAssets(ctx)
	if err != nil {
		return 0, err
	}
	byID := make(map[int64]*Asset, len(assets))
	for _, a := range assets {
		byID[a.ID] = &Asset{Criticality: a.Criticality, Exposure: a.Exposure, Tags: a.Tags}
	}
	vulns, err := q.PriorityVulns(ctx)
	if err != nil {
		return 0, err
	}
	for _, v := range vulns {
		if a := byID[v.AssetID]; a != nil {
			pv := Vuln{ID: v.ID, CVSS: -1, Severity: v.Severity, KEV: v.Kev}
			if v.Cvss != nil {
				pv.CVSS = *v.Cvss
			}
			if v.Epss != nil {
				pv.EPSS = *v.Epss
			}
			a.Vulns = append(a.Vulns, pv)
		}
	}
	checks, err := q.PriorityChecks(ctx)
	if err != nil {
		return 0, err
	}
	for _, c := range checks {
		if a := byID[c.AssetID]; a != nil {
			a.Checks = append(a.Checks, Check{ID: c.CheckID, Severity: c.Severity})
		}
	}
	var p db.UpdateAssetPrioritiesParams
	for _, a := range assets {
		r := w.Score(*byID[a.ID])
		p.Ids = append(p.Ids, a.ID)
		p.Scores = append(p.Scores, r.Score)
		p.Buckets = append(p.Buckets, r.Bucket)
		p.Reasons = append(p.Reasons, r.Reason)
	}
	if len(p.Ids) == 0 {
		return 0, nil
	}
	return len(p.Ids), q.UpdateAssetPriorities(ctx, p)
}
