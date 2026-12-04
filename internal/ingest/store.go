package ingest

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/clbi/CCCP-Server/internal/db"
)

// Source says how a document reached the server.
type Source string

const (
	SourceUpload Source = "upload"
	SourceImport Source = "import"
)

// InvalidError wraps problems with the document itself (the sender's fault), as opposed to server errors.
type InvalidError struct{ Err error }

func (e *InvalidError) Error() string { return e.Err.Error() }
func (e *InvalidError) Unwrap() error { return e.Err }

func invalid(err error) error {
	if err == nil {
		return nil
	}
	return &InvalidError{Err: err}
}

// ErrMachineMismatch is returned when a machine's upload key is used to send another machine's report.
var ErrMachineMismatch = errors.New("the report is from another machine than the one this upload key belongs to")

// Outcome describes what Ingest did with a document.
type Outcome struct {
	Kind      Kind
	AssetID   int64
	ScanID    int64 // for scans
	SBOMID    int64 // for SBOMs
	Duplicate bool  // the same scan or SBOM was already stored; nothing changed
	Historic  bool  // an older scan than the asset's latest: kept in history, current state untouched
}

// Store writes documents to the database.
type Store struct {
	Pool *pgxpool.Pool
	Now  func() time.Time
}

// Ingest detects, parses and stores one document. When asset is non-nil the document belongs to that asset
// (an upload with a machine key); otherwise the asset is found, or created, from the document itself.
func (s *Store) Ingest(ctx context.Context, raw []byte, src Source, asset *int64) (Outcome, error) {
	kind, err := Detect(raw)
	if err != nil {
		return Outcome{}, invalid(err)
	}
	switch kind {
	case KindScan:
		scan, err := ParseScan(raw)
		if err != nil {
			return Outcome{Kind: kind}, invalid(err)
		}
		return s.storeScan(ctx, scan, raw, src, asset)
	case KindCycloneDX, KindSPDX:
		var sb *SBOM
		if kind == KindCycloneDX {
			sb, err = ParseCycloneDX(raw)
		} else {
			sb, err = ParseSPDX(raw)
		}
		if err != nil {
			return Outcome{Kind: kind}, invalid(err)
		}
		return s.storeSBOM(ctx, sb, raw, src, asset)
	}
	return Outcome{}, ErrUnknownDocument
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Store) inTx(ctx context.Context, fn func(q *db.Queries) error) error {
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error { return fn(db.New(tx)) })
}

// resolveAsset finds the asset a document describes: by bound key first, then machine id, then FQDN.
// A machine seen first without a machine id (old client, file import) gets the id when it first sends one.
func resolveAsset(ctx context.Context, q *db.Queries, bound *int64, machineID, fqdn, name, kind string) (db.Asset, error) {
	if bound != nil {
		a, err := q.GetAsset(ctx, *bound)
		if err != nil {
			return a, err
		}
		if machineID != "" {
			if a.MachineID != nil && !strings.EqualFold(*a.MachineID, machineID) {
				return a, ErrMachineMismatch
			}
			if a.MachineID == nil {
				if err := claimMachineID(ctx, q, a.ID, machineID); err != nil {
					return a, err
				}
			}
		}
		return a, nil
	}
	if machineID != "" {
		a, err := q.GetAssetByMachineID(ctx, &machineID)
		if err == nil {
			return a, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return a, err
		}
		a, err = q.GetAssetByFQDNWithoutMachineID(ctx, fqdn)
		if err == nil {
			return a, q.SetAssetMachineID(ctx, db.SetAssetMachineIDParams{ID: a.ID, MachineID: &machineID})
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return a, err
		}
		return q.CreateAsset(ctx, db.CreateAssetParams{Kind: kind, MachineID: &machineID, Fqdn: fqdn, DisplayName: name})
	}
	a, err := q.GetAssetByFQDN(ctx, fqdn)
	if err == nil {
		return a, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return a, err
	}
	return q.CreateAsset(ctx, db.CreateAssetParams{Kind: kind, Fqdn: fqdn, DisplayName: name})
}

func claimMachineID(ctx context.Context, q *db.Queries, assetID int64, machineID string) error {
	if other, err := q.GetAssetByMachineID(ctx, &machineID); err == nil && other.ID != assetID {
		return fmt.Errorf("machine id %s already belongs to asset %d", machineID, other.ID)
	}
	return q.SetAssetMachineID(ctx, db.SetAssetMachineIDParams{ID: assetID, MachineID: &machineID})
}

func (s *Store) storeScan(ctx context.Context, sc *Scan, raw []byte, src Source, bound *int64) (Outcome, error) {
	out := Outcome{Kind: KindScan}
	started, _ := sc.Started()
	gz, err := gzipBytes(raw)
	if err != nil {
		return out, err
	}
	kind := "host"
	if sc.IsTenant() {
		kind = "tenant"
	}
	err = s.inTx(ctx, func(q *db.Queries) error {
		dup, err := q.ScanExists(ctx, string(sc.Scan.ID))
		if err != nil {
			return err
		}
		a, err := resolveAsset(ctx, q, bound, strings.TrimSpace(string(sc.Host.MachineID)), sc.FQDN(), string(sc.Host.ComputerName), kind)
		if err != nil {
			return err
		}
		out.AssetID = a.ID
		if dup {
			out.Duplicate = true
			return nil
		}
		sum := sc.Summary
		out.ScanID, err = q.CreateScan(ctx, db.CreateScanParams{
			AssetID: a.ID, ScanUuid: string(sc.Scan.ID), ToolVersion: string(sc.Tool.Version), Profile: string(sc.Scan.Profile),
			Provider: string(sc.Scan.Provider), Elevated: sc.Scan.Elevated, StartedAt: started, FinishedAt: sc.Finished(),
			Source: string(src), Total: int32(sum.Total), Pass: int32(sum.ByStatus.Pass), Fail: int32(sum.ByStatus.Fail),
			Error: int32(sum.ByStatus.Error), Skipped: int32(sum.ByStatus.Skipped), NotApplicable: int32(sum.ByStatus.NotApplicable),
			Manual: int32(sum.ByStatus.Manual), FailCritical: int32(sum.FailedBySeverity.Critical), FailHigh: int32(sum.FailedBySeverity.High),
			FailMedium: int32(sum.FailedBySeverity.Medium), FailLow: int32(sum.FailedBySeverity.Low), Score: sum.Score,
			WeightedScore: sum.WeightedScore, ControlsCompliant: int32(sum.Controls.ByStatus.Compliant),
			ControlsPartial: int32(sum.Controls.ByStatus.PartiallyCompliant), ControlsNoncompliant: int32(sum.Controls.ByStatus.NonCompliant),
			RawGz: gz,
		})
		if err != nil {
			return err
		}
		if err := upsertControls(ctx, q, sc); err != nil {
			return err
		}
		if a.LastScanAt != nil && started.Before(*a.LastScanAt) {
			out.Historic = true // a late, older report: history only
			return nil
		}
		if err := q.UpdateAssetHost(ctx, db.UpdateAssetHostParams{
			ID: a.ID, Kind: kind, DisplayName: string(sc.Host.ComputerName), Fqdn: sc.FQDN(), Os: string(sc.Host.OS),
			OsVersion: string(sc.Host.Version), OsBuild: string(sc.Host.Build), Family: string(sc.Host.Family),
			Platform: string(sc.Host.Platform), Architecture: string(sc.Host.Architecture), Domain: string(sc.Host.Domain),
		}); err != nil {
			return err
		}
		if err := q.SetAssetLastScan(ctx, db.SetAssetLastScanParams{ID: a.ID, LastScanID: &out.ScanID, LastScanAt: &started}); err != nil {
			return err
		}
		if err := s.replaceResults(ctx, q, a.ID, out.ScanID, started, sc.Results); err != nil {
			return err
		}
		return s.replaceApps(ctx, q, a.ID, sc)
	})
	return out, err
}

var statusRank = map[string]int{"Fail": 6, "Error": 5, "Pass": 4, "Manual": 3, "Skipped": 2, "NotApplicable": 1}

// replaceResults makes the scan's results the asset's current state and records every status change.
func (s *Store) replaceResults(ctx context.Context, q *db.Queries, assetID, scanID int64, at time.Time, results []Result) error {
	// One row per check; if a report lists a check twice, the worst status wins.
	byID := make(map[string]Result, len(results))
	order := make([]string, 0, len(results))
	for _, r := range results {
		id := string(r.ID)
		if id == "" {
			continue
		}
		if prev, ok := byID[id]; ok {
			if statusRank[string(r.Status)] > statusRank[string(prev.Status)] {
				byID[id] = r
			}
			continue
		}
		byID[id] = r
		order = append(order, id)
	}

	var up db.UpsertChecksParams
	for _, id := range order {
		r := byID[id]
		up.Ids = append(up.Ids, id)
		up.Titles = append(up.Titles, string(r.Title))
		up.Categories = append(up.Categories, string(r.Category))
		up.Apps = append(up.Apps, string(r.App))
		up.Levels = append(up.Levels, string(r.Level))
		up.Descriptions = append(up.Descriptions, string(r.Description))
		up.Rationales = append(up.Rationales, string(r.Rationale))
		up.Remediations = append(up.Remediations, string(r.Remediation))
		up.Sources = append(up.Sources, string(r.Source))
		up.Isos = append(up.Isos, joinRefs(r.Iso27002))
		up.Ciss = append(up.Ciss, joinRefs(r.CisControls))
		up.Nists = append(up.Nists, joinRefs(r.Nist))
	}
	if len(up.Ids) > 0 {
		if err := q.UpsertChecks(ctx, up); err != nil {
			return fmt.Errorf("store checks: %w", err)
		}
	}

	prevRows, err := q.GetAssetResultStatuses(ctx, assetID)
	if err != nil {
		return err
	}
	type prevState struct {
		status string
		since  time.Time
	}
	prev := make(map[string]prevState, len(prevRows))
	for _, p := range prevRows {
		prev[p.CheckID] = prevState{p.Status, p.Since}
	}

	rows := make([]db.InsertAssetResultsParams, 0, len(order))
	var changes []db.InsertResultChangesParams
	for _, id := range order {
		r := byID[id]
		status := string(r.Status)
		since := at
		if p, ok := prev[id]; ok && p.status == status {
			since = p.since
		} else {
			changes = append(changes, db.InsertResultChangesParams{
				AssetID: assetID, CheckID: id, ScanID: scanID, At: at, OldStatus: p.status, NewStatus: status,
			})
		}
		rows = append(rows, db.InsertAssetResultsParams{
			AssetID: assetID, CheckID: id, ScanID: scanID, Status: status, Severity: string(r.Severity),
			Message: string(r.Message), Actual: string(r.Actual), Expected: string(r.Expected), Since: since,
		})
	}
	if err := q.DeleteAssetResults(ctx, assetID); err != nil {
		return err
	}
	if _, err := q.InsertAssetResults(ctx, rows); err != nil {
		return fmt.Errorf("store results: %w", err)
	}
	if len(changes) > 0 {
		if _, err := q.InsertResultChanges(ctx, changes); err != nil {
			return fmt.Errorf("store result changes: %w", err)
		}
	}
	return nil
}

// upsertControls keeps the ISO 27002 control names from the report, so control pages can show titles.
func upsertControls(ctx context.Context, q *db.Queries, sc *Scan) error {
	var p db.UpsertControlsParams
	seen := map[string]bool{}
	for _, c := range sc.Controls {
		id := strings.TrimSpace(string(c.ID))
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		p.Ids = append(p.Ids, id)
		p.Themes = append(p.Themes, string(c.Theme))
		p.Titles = append(p.Titles, string(c.Title))
		p.Assessments = append(p.Assessments, string(c.Assessment))
	}
	if len(p.Ids) == 0 {
		return nil
	}
	if err := q.UpsertControls(ctx, p); err != nil {
		return fmt.Errorf("store controls: %w", err)
	}
	return nil
}

func joinRefs(l StringList) string {
	out := make([]string, 0, len(l))
	for _, v := range l {
		if v = strings.TrimSpace(strings.ReplaceAll(v, ",", " ")); v != "" {
			out = append(out, v)
		}
	}
	return strings.Join(out, ",")
}

func (s *Store) replaceApps(ctx context.Context, q *db.Queries, assetID int64, sc *Scan) error {
	if err := q.DeleteAssetApps(ctx, assetID); err != nil {
		return err
	}
	seen := map[string]bool{}
	var rows []db.InsertAssetAppsParams
	for _, a := range sc.Apps {
		if !a.Detected || a.Name == "" || seen[string(a.Name)] {
			continue
		}
		seen[string(a.Name)] = true
		rows = append(rows, db.InsertAssetAppsParams{
			AssetID: assetID, Name: string(a.Name), DisplayName: string(a.DisplayName), Vendor: string(a.Vendor), Version: string(a.Version),
		})
	}
	if len(rows) == 0 {
		return nil
	}
	_, err := q.InsertAssetApps(ctx, rows)
	return err
}

func (s *Store) storeSBOM(ctx context.Context, sb *SBOM, raw []byte, src Source, bound *int64) (Outcome, error) {
	out := Outcome{Kind: sb.Format}
	if bound == nil && sb.HostName == "" && sb.MachineID == "" {
		return out, invalid(errors.New("the SBOM does not say which computer it describes (no device component); upload it with the machine's key instead"))
	}
	gz, err := gzipBytes(raw)
	if err != nil {
		return out, err
	}
	err = s.inTx(ctx, func(q *db.Queries) error {
		a, err := resolveAsset(ctx, q, bound, sb.MachineID, MakeFQDN(sb.HostName, sb.HostDomain), sb.HostName, "host")
		if err != nil {
			return err
		}
		out.AssetID = a.ID
		if dup, err := q.SBOMExists(ctx, db.SBOMExistsParams{AssetID: a.ID, Serial: sb.Serial}); err != nil {
			return err
		} else if dup {
			out.Duplicate = true
			return nil
		}
		out.SBOMID, err = q.CreateSBOM(ctx, db.CreateSBOMParams{
			AssetID: a.ID, Format: string(sb.Format), SpecVersion: sb.SpecVersion, Serial: sb.Serial, Tool: sb.Tool,
			Source: string(src), ComponentCount: int32(len(sb.Components)), RawGz: gz,
		})
		if err != nil {
			return err
		}
		if err := q.DeleteSBOMComponents(ctx, a.ID); err != nil {
			return err
		}
		rows := make([]db.InsertSBOMComponentsParams, 0, len(sb.Components))
		for _, c := range sb.Components {
			rows = append(rows, db.InsertSBOMComponentsParams{
				AssetID: a.ID, SbomID: out.SBOMID, Type: c.Type, Name: c.Name, Version: c.Version,
				Publisher: c.Publisher, Purl: c.PURL, Cpe: c.CPE,
			})
		}
		if len(rows) > 0 {
			if _, err := q.InsertSBOMComponents(ctx, rows); err != nil {
				return fmt.Errorf("store SBOM components: %w", err)
			}
		}
		return nil
	})
	return out, err
}

func gzipBytes(b []byte) ([]byte, error) {
	var buf bytes.Buffer
	w, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if _, err := w.Write(b); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
