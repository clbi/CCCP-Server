package jobs

import (
	"context"
	"log/slog"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/clbi/CCCP-Server/internal/priority"
)

// Priority scores every machine again, so new findings, scans, expired risk acceptances and changed weights
// show up in the buckets. Pages that change what the score depends on also score at once.
type Priority struct {
	Pool *pgxpool.Pool
	Log  *slog.Logger
}

// Run is the job function.
func (p *Priority) Run(ctx context.Context) error {
	n, err := priority.Compute(ctx, p.Pool)
	if err != nil {
		return err
	}
	p.Log.Debug("priority", "assets", n)
	return nil
}
