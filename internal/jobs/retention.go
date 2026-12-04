package jobs

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Retention deletes data older than the configured retention. The latest scan and SBOM of every asset are
// always kept, however old, so an asset that stopped reporting still shows its last known state.
type Retention struct {
	Pool          *pgxpool.Pool
	Log           *slog.Logger
	ScanRetention time.Duration
	RawRetention  time.Duration
}

// Run is the job function.
func (r *Retention) Run(ctx context.Context) error {
	now := time.Now()
	steps := []struct {
		what string
		sql  string
		arg  time.Time
	}{
		{"raw reports", `UPDATE scans SET raw_gz = NULL WHERE raw_gz IS NOT NULL AND received_at < $1
			AND id NOT IN (SELECT last_scan_id FROM assets WHERE last_scan_id IS NOT NULL)`, now.Add(-r.RawRetention)},
		{"raw SBOMs", `UPDATE sboms s SET raw_gz = NULL WHERE raw_gz IS NOT NULL AND received_at < $1
			AND id <> (SELECT max(id) FROM sboms l WHERE l.asset_id = s.asset_id)`, now.Add(-r.RawRetention)},
		{"status changes", `DELETE FROM result_changes WHERE at < $1`, now.Add(-r.ScanRetention)},
		{"scans", `DELETE FROM scans WHERE started_at < $1
			AND id NOT IN (SELECT last_scan_id FROM assets WHERE last_scan_id IS NOT NULL)
			AND id NOT IN (SELECT scan_id FROM asset_results)`, now.Add(-r.ScanRetention)},
		{"SBOMs", `DELETE FROM sboms s WHERE received_at < $1
			AND id <> (SELECT max(id) FROM sboms l WHERE l.asset_id = s.asset_id)`, now.Add(-r.ScanRetention)},
		{"sessions", `DELETE FROM sessions WHERE expires_at < $1`, now},
	}
	for _, s := range steps {
		tag, err := r.Pool.Exec(ctx, s.sql, s.arg)
		if err != nil {
			return fmt.Errorf("retention, %s: %w", s.what, err)
		}
		if n := tag.RowsAffected(); n > 0 {
			r.Log.Info("retention", "removed", s.what, "rows", n)
		}
	}
	return nil
}
