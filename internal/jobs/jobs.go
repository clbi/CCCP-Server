// Package jobs runs background work inside the server process. Each job holds a Postgres advisory lock
// while it runs, so with several server instances only one runs a given job at a time.
package jobs

import (
	"context"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Job is one piece of recurring background work.
type Job struct {
	Name     string
	LockID   int64 // unique per job
	Interval time.Duration
	Run      func(ctx context.Context) error
}

// Runner starts jobs and keeps them running until the context ends.
type Runner struct {
	Pool *pgxpool.Pool
	Log  *slog.Logger
}

// Start runs each job once shortly after start-up and then at its interval, in its own goroutine.
func (r *Runner) Start(ctx context.Context, jobs ...Job) {
	for _, j := range jobs {
		go r.loop(ctx, j)
	}
}

func (r *Runner) loop(ctx context.Context, j Job) {
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		r.RunOnce(ctx, j)
		timer.Reset(j.Interval)
	}
}

// RunOnce runs the job if no other instance is running it right now.
func (r *Runner) RunOnce(ctx context.Context, j Job) {
	conn, err := r.Pool.Acquire(ctx)
	if err != nil {
		r.Log.Error("job: no database connection", "job", j.Name, "err", err)
		return
	}
	defer conn.Release()
	var got bool
	if err := conn.QueryRow(ctx, "SELECT pg_try_advisory_lock($1)", j.LockID).Scan(&got); err != nil {
		r.Log.Error("job: lock failed", "job", j.Name, "err", err)
		return
	}
	if !got {
		return // another instance is running it
	}
	defer func() {
		_, _ = conn.Exec(context.WithoutCancel(ctx), "SELECT pg_advisory_unlock($1)", j.LockID)
	}()
	start := time.Now()
	if err := j.Run(ctx); err != nil {
		r.Log.Error("job failed", "job", j.Name, "err", err, "took", time.Since(start))
		return
	}
	r.Log.Debug("job done", "job", j.Name, "took", time.Since(start))
}
