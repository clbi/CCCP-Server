package jobs

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/clbi/CCCP-Server/internal/db"
)

// History keeps the daily aggregates behind the trend charts. Each run rewrites today's row of the estate,
// every check and every ISO control from the current state, so the last run of a day leaves that day's
// end-of-day state. Per-asset rows come from the scans themselves, so they also cover scans imported late.
type History struct {
	Pool      *pgxpool.Pool
	Log       *slog.Logger
	Retention time.Duration // aggregates older than this are deleted
	Now       func() time.Time

	lastRun time.Time // scans received since the previous run (minus a margin) are aggregated per asset
}

func (h *History) now() time.Time {
	if h.Now != nil {
		return h.Now()
	}
	return time.Now()
}

// Run is the job function.
func (h *History) Run(ctx context.Context) error {
	now := h.now().UTC()
	day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	// The first run after start-up goes through every stored scan, so per-asset history is complete
	// from the oldest scan still kept, also on a server upgraded from a version without aggregates.
	since := time.Time{}
	if !h.lastRun.IsZero() {
		since = h.lastRun.Add(-time.Hour)
	}
	err := pgx.BeginFunc(ctx, h.Pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		n, err := q.RefreshAssetDaily(ctx, since)
		if err != nil {
			return fmt.Errorf("asset history: %w", err)
		}
		if n > 0 {
			h.Log.Debug("history", "asset days", n)
		}
		if err := q.UpsertFleetDaily(ctx, day); err != nil {
			return fmt.Errorf("estate history: %w", err)
		}
		if err := q.DeleteCheckDaily(ctx, day); err != nil {
			return err
		}
		if err := q.InsertCheckDaily(ctx, day); err != nil {
			return fmt.Errorf("check history: %w", err)
		}
		if err := q.DeleteControlDaily(ctx, day); err != nil {
			return err
		}
		if err := q.InsertControlDaily(ctx, day); err != nil {
			return fmt.Errorf("control history: %w", err)
		}
		if h.Retention > 0 {
			removed, err := q.DeleteOldAggregates(ctx, day.Add(-h.Retention))
			if err != nil {
				return fmt.Errorf("aggregate retention: %w", err)
			}
			if removed > 0 {
				h.Log.Info("retention", "removed", "daily aggregates", "rows", removed)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	h.lastRun = now
	return nil
}
