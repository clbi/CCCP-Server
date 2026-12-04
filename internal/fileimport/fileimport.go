// Package fileimport reads scan reports and SBOMs from a folder, typically the file share that scheduled
// self-scans (GPO, Intune, launchd, systemd, cron) already deliver to. The folder is only read, never written:
// which files were imported is remembered in the database by path, size and modification time.
package fileimport

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/clbi/CCCP-Server/internal/db"
	"github.com/clbi/CCCP-Server/internal/ingest"
)

// Importer imports new files from Dir.
type Importer struct {
	Dir     string
	Pool    *pgxpool.Pool
	Store   *ingest.Store
	Log     *slog.Logger
	MaxSize int64
	// MinAge skips files modified more recently than this, so files still being written are left for the
	// next run.
	MinAge time.Duration
}

// Stats counts what one run did.
type Stats struct {
	Imported, Duplicates, Skipped, Failed int
}

// Run walks the folder once. It is the job function.
func (im *Importer) Run(ctx context.Context) error {
	st, err := im.RunStats(ctx)
	if err != nil {
		return err
	}
	if st.Imported+st.Failed > 0 {
		im.Log.Info("file import", "dir", im.Dir, "imported", st.Imported, "duplicates", st.Duplicates, "failed", st.Failed)
	}
	return nil
}

// RunStats walks the folder once and returns what it did.
func (im *Importer) RunStats(ctx context.Context) (Stats, error) {
	var st Stats
	q := db.New(im.Pool)
	cutoff := time.Now().Add(-im.MinAge)
	err := filepath.WalkDir(im.Dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			im.Log.Warn("file import: cannot read", "path", path, "err", err)
			return nil // keep going; a share may have folders we cannot read
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if d.IsDir() {
			if path != im.Dir && strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if !wanted(d.Name()) {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		if info.ModTime().After(cutoff) {
			st.Skipped++
			return nil
		}
		rel, _ := filepath.Rel(im.Dir, path)
		mod := info.ModTime().UTC().Truncate(time.Microsecond) // Postgres keeps microseconds
		seen, err := q.ImportedFileSeen(ctx, db.ImportedFileSeenParams{Path: rel, Size: info.Size(), ModTime: mod})
		if err != nil {
			return err
		}
		if seen {
			return nil
		}
		errText := ""
		out, err := im.importFile(ctx, path, info.Size())
		switch {
		case err != nil:
			st.Failed++
			errText = err.Error()
			im.Log.Warn("file import: not imported", "path", rel, "err", err)
		case out.Duplicate:
			st.Duplicates++
		default:
			st.Imported++
		}
		if errors.Is(err, context.Canceled) {
			return err
		}
		return q.MarkImportedFile(ctx, db.MarkImportedFileParams{Path: rel, Size: info.Size(), ModTime: mod, Error: errText})
	})
	return st, err
}

func (im *Importer) importFile(ctx context.Context, path string, size int64) (ingest.Outcome, error) {
	if im.MaxSize > 0 && size > im.MaxSize {
		return ingest.Outcome{}, fmt.Errorf("file is %d MB, larger than CCCP_MAX_UPLOAD_MB", size>>20)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return ingest.Outcome{}, err
	}
	return im.Store.Ingest(ctx, raw, ingest.SourceImport, nil)
}

// wanted picks the JSON reports and SBOMs among the files the client writes. The fleet report
// (fleet-*.json) is a merge of host reports and is skipped, as are <host>.status.json run logs; the host
// reports themselves are imported.
func wanted(name string) bool {
	n := strings.ToLower(name)
	if !strings.HasSuffix(n, ".json") || strings.HasPrefix(n, "fleet") {
		return false
	}
	for _, skip := range []string{".status.json", ".sarif.json", "-summary.json"} {
		if strings.HasSuffix(n, skip) {
			return false
		}
	}
	return true
}
