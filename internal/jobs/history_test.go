package jobs_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/clbi/CCCP-Server/internal/ingest"
	"github.com/clbi/CCCP-Server/internal/jobs"
	"github.com/clbi/CCCP-Server/internal/testutil"
)

// scanAt returns the test scan report with a new id and start time, and the given check set to status.
func scanAt(t *testing.T, id, started, check, status string) []byte {
	t.Helper()
	raw, err := os.ReadFile("../../testdata/scan-linux-weak.json")
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	s := m["Scan"].(map[string]any)
	s["Id"], s["StartedAt"], s["FinishedAt"] = id, started, started
	sum := m["Summary"].(map[string]any)
	sum["WeightedScore"] = map[string]float64{"Fail": 20, "Pass": 80}[status]
	for _, r := range m["Results"].([]any) {
		if res := r.(map[string]any); res["Id"] == check {
			res["Status"] = status
		}
	}
	b, _ := json.Marshal(m)
	return b
}

func count(t *testing.T, pool *pgxpool.Pool, sql string, args ...any) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return n
}

func TestHistoryAggregates(t *testing.T) {
	pool := testutil.DB(t)
	ctx := context.Background()
	store := &ingest.Store{Pool: pool}
	const check = "WC-LNX-ACC-001" // maps to ISO 27002 5.17
	day1, day2 := "2026-11-01", "2026-11-02"
	for _, d := range []struct{ id, at, status string }{
		{"a1", day1 + "T08:00:00Z", "Fail"},
		{"a2", day1 + "T20:00:00Z", "Fail"}, // the last scan of the day counts
		{"a3", day2 + "T08:00:00Z", "Pass"},
	} {
		if _, err := store.Ingest(ctx, scanAt(t, d.id, d.at, check, d.status), ingest.SourceUpload, nil); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Date(2026, 11, 2, 23, 0, 0, 0, time.UTC)
	h := &jobs.History{Pool: pool, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Retention: 1095 * 24 * time.Hour, Now: func() time.Time { return now }}
	if err := h.Run(ctx); err != nil {
		t.Fatal(err)
	}

	if n := count(t, pool, "SELECT count(*) FROM asset_daily"); n != 2 {
		t.Fatalf("asset_daily rows: %d, want 2 (one per day scanned)", n)
	}
	if n := count(t, pool, "SELECT extract(hour FROM scan_started)::int FROM asset_daily WHERE day = $1", day1); n != 20 {
		t.Fatalf("day 1 should hold the 20:00 scan, got hour %d", n)
	}
	if n := count(t, pool, "SELECT weighted_score::int FROM asset_daily WHERE day = $1", day2); n != 80 {
		t.Fatalf("day 2 weighted score %d, want 80", n)
	}
	if n := count(t, pool, "SELECT assets FROM fleet_daily WHERE day = $1", day2); n != 1 {
		t.Fatalf("fleet_daily for today: %d assets", n)
	}
	if n := count(t, pool, "SELECT pass FROM check_daily WHERE day = $1 AND check_id = $2", day2, check); n != 1 {
		t.Fatalf("check_daily pass = %d, want 1", n)
	}
	if n := count(t, pool, "SELECT count(*) FROM control_daily WHERE day = $1", day2); n == 0 {
		t.Fatal("no control_daily rows")
	}
	if n := count(t, pool, "SELECT count(*) FROM controls WHERE title <> ''"); n != 93 {
		t.Fatalf("controls with titles: %d, want 93", n)
	}

	// A late import of an older scan of day 2 does not replace the newer one.
	if _, err := store.Ingest(ctx, scanAt(t, "a0", day2+"T01:00:00Z", check, "Fail"), ingest.SourceImport, nil); err != nil {
		t.Fatal(err)
	}
	if err := h.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if n := count(t, pool, "SELECT weighted_score::int FROM asset_daily WHERE day = $1", day2); n != 80 {
		t.Fatalf("late import replaced the day's last scan: score %d", n)
	}

	// Aggregates older than the retention are removed; a second run of the same day replaces its rows.
	now = now.AddDate(0, 0, 1)
	h.Retention = 24 * time.Hour
	if err := h.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if n := count(t, pool, "SELECT count(*) FROM asset_daily WHERE day < $1", day2); n != 0 {
		t.Fatalf("%d asset_daily rows older than the retention", n)
	}
	if n := count(t, pool, "SELECT count(*) FROM fleet_daily"); n != 2 {
		t.Fatalf("fleet_daily rows: %d, want 2 (yesterday and today)", n)
	}
}
