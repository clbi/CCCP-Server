package vuln

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestParseCVRF(t *testing.T) {
	f, err := os.Open("testdata/cvrf-2026-Nov.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	got, err := ParseCVRF(f)
	if err != nil {
		t.Fatal(err)
	}
	k := "Windows Kernel Elevation of Privilege Vulnerability"
	want := []WindowsFix{
		{CVE: "CVE-2026-40001", Build: 19045, FixedRevision: 6216, KB: "5070001", Severity: "Important", CVSS: 7.8, Title: k, Month: "2026-Nov"},
		{CVE: "CVE-2026-40001", Build: 22631, FixedRevision: 6060, KB: "5070002", Severity: "Important", CVSS: 7.8, Title: k, Month: "2026-Nov"},
		// The hotpatch build of Server 2025 is left out: its revision is not what the machine reports.
		{CVE: "CVE-2026-40001", Build: 26100, FixedRevision: 7171, KB: "5070003", Severity: "Critical", CVSS: 7.8, Title: k, Month: "2026-Nov"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got\n%+v\nwant\n%+v", got, want)
	}
}

func TestParseWindowsBuild(t *testing.T) {
	for in, want := range map[string][2]int{"19045.3803": {19045, 3803}, "10.0.22631.4317": {22631, 4317}, " 26100.1 ": {26100, 1}} {
		b, r, ok := ParseWindowsBuild(in)
		if !ok || b != want[0] || r != want[1] {
			t.Errorf("ParseWindowsBuild(%q) = %d, %d, %v", in, b, r, ok)
		}
	}
	for _, in := range []string{"", "19045", "10.0.19045", "6.1.7601.1", "abc.def", "22H2"} {
		if _, _, ok := ParseWindowsBuild(in); ok {
			t.Errorf("ParseWindowsBuild(%q) accepted", in)
		}
	}
}

func TestFetchMSRC(t *testing.T) {
	nov, err := os.ReadFile("testdata/cvrf-2026-Nov.json")
	if err != nil {
		t.Fatal(err)
	}
	// October fixed the same CVE at a lower revision; November's re-release wins.
	oct := strings.NewReplacer("2026-Nov", "2026-Oct", "10.0.19045.6216", "10.0.19045.6100", "5070001", "5066001").Replace(string(nov))
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/updates":
			_, _ = w.Write([]byte(`{"value":[
				{"ID":"2026-Oct","CvrfUrl":"` + srv.URL + `/cvrf/2026-Oct"},
				{"ID":"2026-Nov","CvrfUrl":"` + srv.URL + `/cvrf/2026-Nov"},
				{"ID":"2026-Sep","CvrfUrl":"` + srv.URL + `/cvrf/2026-Sep"},
				{"ID":"2026-Nov-OOB","CvrfUrl":"` + srv.URL + `/cvrf/oob"}]}`))
		case "/cvrf/2026-Nov":
			_, _ = w.Write(nov)
		case "/cvrf/2026-Oct":
			_, _ = w.Write([]byte(oct))
		default:
			http.NotFound(w, r) // September is outside the two months asked for
		}
	}))
	defer srv.Close()
	old := MSRCBaseURL
	MSRCBaseURL = srv.URL
	defer func() { MSRCBaseURL = old }()

	fixes, newest, err := FetchMSRC(context.Background(), srv.Client(), 2)
	if err != nil {
		t.Fatal(err)
	}
	if newest != "2026-Nov" || len(fixes) != 3 {
		t.Fatalf("newest %q, %d fixes", newest, len(fixes))
	}
	if f := fixes[0]; f.Build != 19045 || f.FixedRevision != 6216 || f.KB != "5070001" {
		t.Errorf("merged fix: %+v", f)
	}
}
