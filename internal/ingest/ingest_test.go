package ingest_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/clbi/CCCP-Server/internal/db"
	"github.com/clbi/CCCP-Server/internal/ingest"
	"github.com/clbi/CCCP-Server/internal/testutil"
)

func readFile(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("../../testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// edit decodes a JSON document, lets fn change it and encodes it again.
func edit(t *testing.T, raw []byte, fn func(m map[string]any)) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	fn(m)
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func setScan(id, started string) func(map[string]any) {
	return func(m map[string]any) {
		s := m["Scan"].(map[string]any)
		s["Id"] = id
		s["StartedAt"] = started
		s["FinishedAt"] = started
	}
}

func TestDetect(t *testing.T) {
	for file, want := range map[string]ingest.Kind{
		"scan-linux-weak.json": ingest.KindScan,
		"sbom-rocky.cdx.json":  ingest.KindCycloneDX,
		"sbom-rocky.spdx.json": ingest.KindSPDX,
	} {
		got, err := ingest.Detect(readFile(t, file))
		if err != nil || got != want {
			t.Errorf("%s: got %q, %v; want %q", file, got, err, want)
		}
	}
	if _, err := ingest.Detect([]byte(`{"hello":"world"}`)); !errors.Is(err, ingest.ErrUnknownDocument) {
		t.Errorf("unknown document: got %v", err)
	}
	// Windows PowerShell 5.1 writes a byte order mark.
	if k, err := ingest.Detect(append([]byte("\xef\xbb\xbf"), readFile(t, "sbom-rocky.cdx.json")...)); err != nil || k != ingest.KindCycloneDX {
		t.Errorf("BOM: got %q, %v", k, err)
	}
}

func TestStringListAcceptsSingleValue(t *testing.T) {
	var r ingest.Result
	if err := json.Unmarshal([]byte(`{"Id":"X","Iso27002":"8.5","Nist":null,"CisControls":["4.1","4.2"],"Actual":42}`), &r); err != nil {
		t.Fatal(err)
	}
	if len(r.Iso27002) != 1 || r.Iso27002[0] != "8.5" || r.Nist != nil || len(r.CisControls) != 2 || r.Actual != "42" {
		t.Fatalf("got %+v", r)
	}
}

func TestMakeFQDN(t *testing.T) {
	cases := map[[2]string]string{
		{"SRV01", "corp.example.com"}:                  "srv01.corp.example.com",
		{"SRV01", "WORKGROUP"}:                         "srv01",
		{"srv01.corp.example.com", "corp.example.com"}: "srv01.corp.example.com",
		{"web", ""}: "web",
	}
	for in, want := range cases {
		if got := ingest.MakeFQDN(in[0], in[1]); got != want {
			t.Errorf("MakeFQDN(%q, %q) = %q, want %q", in[0], in[1], got, want)
		}
	}
}

func TestIngestScanLifecycle(t *testing.T) {
	ctx := context.Background()
	pool := testutil.DB(t)
	st := &ingest.Store{Pool: pool}
	q := db.New(pool)
	raw := readFile(t, "scan-linux-weak.json")
	first := edit(t, raw, setScan("scan-1", "2026-12-01T02:00:00Z"))

	out, err := st.Ingest(ctx, first, ingest.SourceImport, nil)
	if err != nil {
		t.Fatal(err)
	}
	if out.Kind != ingest.KindScan || out.Duplicate || out.Historic || out.ScanID == 0 {
		t.Fatalf("first ingest: %+v", out)
	}
	a, err := q.GetAsset(ctx, out.AssetID)
	if err != nil {
		t.Fatal(err)
	}
	if a.DisplayName != "srv-weak" || a.Fqdn != "srv-weak" || a.Family != "Linux" || a.Kind != "host" || a.LastScanID == nil {
		t.Fatalf("asset: %+v", a)
	}
	results, err := q.ListAssetResults(ctx, db.ListAssetResultsParams{AssetID: a.ID, Status: "Fail"})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 267 {
		t.Fatalf("want 267 failed results, got %d", len(results))
	}
	if results[0].Severity != "Critical" {
		t.Errorf("results should be sorted most severe first, got %s", results[0].Severity)
	}
	failedID := results[0].CheckID

	// The same report again changes nothing.
	again, err := st.Ingest(ctx, first, ingest.SourceUpload, nil)
	if err != nil || !again.Duplicate || again.AssetID != a.ID {
		t.Fatalf("duplicate ingest: %+v, %v", again, err)
	}

	// A newer scan where the first failed check now passes: one status change is recorded.
	second := edit(t, raw, func(m map[string]any) {
		setScan("scan-2", "2026-12-02T02:00:00Z")(m)
		for _, r := range m["Results"].([]any) {
			if r := r.(map[string]any); r["Id"] == failedID {
				r["Status"] = "Pass"
			}
		}
	})
	out2, err := st.Ingest(ctx, second, ingest.SourceImport, nil)
	if err != nil || out2.AssetID != a.ID || out2.Historic {
		t.Fatalf("second ingest: %+v, %v", out2, err)
	}
	var changes int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM result_changes WHERE scan_id = $1", out2.ScanID).Scan(&changes); err != nil {
		t.Fatal(err)
	}
	if changes != 1 {
		t.Fatalf("want 1 status change in the second scan, got %d", changes)
	}
	var status string
	var since time.Time
	if err := pool.QueryRow(ctx, "SELECT status, since FROM asset_results WHERE asset_id = $1 AND check_id = $2", a.ID, failedID).Scan(&status, &since); err != nil {
		t.Fatal(err)
	}
	if status != "Pass" || !since.Equal(time.Date(2026, 12, 2, 2, 0, 0, 0, time.UTC)) {
		t.Fatalf("changed check: %s since %s", status, since)
	}

	// An older report imported late is kept as history but does not replace the current state.
	old := edit(t, raw, setScan("scan-0", "2026-11-30T02:00:00Z"))
	out0, err := st.Ingest(ctx, old, ingest.SourceImport, nil)
	if err != nil || !out0.Historic {
		t.Fatalf("old ingest: %+v, %v", out0, err)
	}
	if err := pool.QueryRow(ctx, "SELECT status FROM asset_results WHERE asset_id = $1 AND check_id = $2", a.ID, failedID).Scan(&status); err != nil || status != "Pass" {
		t.Fatalf("old report replaced current state: %s, %v", status, err)
	}
	scans, err := q.ListScansForAsset(ctx, db.ListScansForAssetParams{AssetID: a.ID, Limit: 10})
	if err != nil || len(scans) != 3 {
		t.Fatalf("want 3 scans in history, got %d, %v", len(scans), err)
	}
}

func TestMachineIDIsClaimedAndEnforced(t *testing.T) {
	ctx := context.Background()
	pool := testutil.DB(t)
	st := &ingest.Store{Pool: pool}
	raw := readFile(t, "scan-linux-weak.json")

	// An old client without a machine id, then a new client with one: still the same asset.
	out1, err := st.Ingest(ctx, edit(t, raw, setScan("a", "2026-12-01T00:00:00Z")), ingest.SourceImport, nil)
	if err != nil {
		t.Fatal(err)
	}
	withID := func(id, mid, at string) []byte {
		return edit(t, raw, func(m map[string]any) {
			setScan(id, at)(m)
			m["Host"].(map[string]any)["MachineId"] = mid
		})
	}
	out2, err := st.Ingest(ctx, withID("b", "uuid-1", "2026-12-02T00:00:00Z"), ingest.SourceImport, nil)
	if err != nil || out2.AssetID != out1.AssetID {
		t.Fatalf("machine id was not claimed by the existing asset: %+v, %v", out2, err)
	}

	// A reinstalled computer with the same name but a new machine id is a new asset.
	out3, err := st.Ingest(ctx, withID("c", "uuid-2", "2026-12-03T00:00:00Z"), ingest.SourceImport, nil)
	if err != nil || out3.AssetID == out1.AssetID {
		t.Fatalf("new machine id should give a new asset: %+v, %v", out3, err)
	}

	// A machine key may only send its own machine's reports.
	bound := out1.AssetID
	if _, err := st.Ingest(ctx, withID("d", "uuid-2", "2026-12-04T00:00:00Z"), ingest.SourceUpload, &bound); !errors.Is(err, ingest.ErrMachineMismatch) {
		t.Fatalf("want ErrMachineMismatch, got %v", err)
	}
}

func TestTenantScan(t *testing.T) {
	ctx := context.Background()
	pool := testutil.DB(t)
	st := &ingest.Store{Pool: pool}
	tenant := edit(t, readFile(t, "scan-linux-weak.json"), func(m map[string]any) {
		h := m["Host"].(map[string]any)
		h["Family"] = "Tenant"
		h["ComputerName"] = "contoso.onmicrosoft.com"
	})
	out, err := st.Ingest(ctx, tenant, ingest.SourceUpload, nil)
	if err != nil {
		t.Fatal(err)
	}
	a, err := db.New(pool).GetAsset(ctx, out.AssetID)
	if err != nil || a.Kind != "tenant" || a.Fqdn != "contoso.onmicrosoft.com" {
		t.Fatalf("tenant asset: %+v, %v", a, err)
	}
}

func TestIngestSBOMs(t *testing.T) {
	ctx := context.Background()
	pool := testutil.DB(t)
	st := &ingest.Store{Pool: pool}
	q := db.New(pool)

	cdx, err := st.Ingest(ctx, readFile(t, "sbom-rocky.cdx.json"), ingest.SourceImport, nil)
	if err != nil {
		t.Fatal(err)
	}
	comps, err := q.ListSBOMComponents(ctx, cdx.AssetID)
	if err != nil {
		t.Fatal(err)
	}
	var withPURL int
	for _, c := range comps {
		if c.Purl != "" {
			withPURL++
		}
	}
	if len(comps) < 3 || withPURL == 0 {
		t.Fatalf("CycloneDX components: %d, %d with purl", len(comps), withPURL)
	}
	if dup, err := st.Ingest(ctx, readFile(t, "sbom-rocky.cdx.json"), ingest.SourceImport, nil); err != nil || !dup.Duplicate {
		t.Fatalf("duplicate SBOM: %+v, %v", dup, err)
	}

	// The SPDX file describes the same computer, so it lands on the same asset and replaces the components.
	spdx, err := st.Ingest(ctx, readFile(t, "sbom-rocky.spdx.json"), ingest.SourceImport, nil)
	if err != nil || spdx.AssetID != cdx.AssetID {
		t.Fatalf("SPDX ingest: %+v, %v", spdx, err)
	}
	latest, err := q.LatestSBOM(ctx, cdx.AssetID)
	if err != nil || latest.Format != "spdx" || latest.Tool == "" {
		t.Fatalf("latest SBOM: %+v, %v", latest, err)
	}

	// An SBOM that does not name its computer needs a machine key.
	anon := edit(t, readFile(t, "sbom-rocky.cdx.json"), func(m map[string]any) {
		delete(m["metadata"].(map[string]any), "component")
		m["serialNumber"] = "urn:uuid:other"
	})
	if _, err := st.Ingest(ctx, anon, ingest.SourceImport, nil); err == nil {
		t.Fatal("an SBOM without a device component should be refused without a machine key")
	}
	bound := cdx.AssetID
	if out, err := st.Ingest(ctx, anon, ingest.SourceUpload, &bound); err != nil || out.AssetID != bound {
		t.Fatalf("SBOM with machine key: %+v, %v", out, err)
	}
}
