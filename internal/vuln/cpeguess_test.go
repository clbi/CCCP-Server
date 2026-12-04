package vuln

import (
	"reflect"
	"testing"
)

func TestGuessCPEs(t *testing.T) {
	cases := []struct {
		name, publisher, version string
		want                     []string
	}{
		{"7-Zip 19.00 (x64)", "Igor Pavlov", "19.00", []string{"cpe:2.3:a:7-zip:7-zip:19.00:*:*:*:*:*:*:*"}},
		{"Google Chrome", "Google LLC", "120.0.6099.109", []string{"cpe:2.3:a:google:chrome:120.0.6099.109:*:*:*:*:*:*:*"}},
		{"Mozilla Firefox (x64 sv-SE)", "Mozilla", "115.0", []string{"cpe:2.3:a:mozilla:firefox:115.0:*:*:*:*:*:*:*"}},
		{"Notepad++ (64-bit x64)", "Notepad++ Team", "8.6.2", []string{`cpe:2.3:a:notepad-plus-plus:notepad\+\+:8.6.2:*:*:*:*:*:*:*`}},
		{"Acme Widget Pro", "Acme Software Inc.", "2.1", []string{"cpe:2.3:a:acme:widget_pro:2.1:*:*:*:*:*:*:*", "cpe:2.3:a:acme:acme_widget_pro:2.1:*:*:*:*:*:*:*"}},
		{"Contoso Sync", "Fabrikam AB", "3.0", []string{"cpe:2.3:a:fabrikam:contoso_sync:3.0:*:*:*:*:*:*:*", "cpe:2.3:a:contoso_sync:contoso_sync:3.0:*:*:*:*:*:*:*"}},
		{"Microsoft Windows 11 Pro", "Microsoft Corporation", "10.0.22631", nil},
		{"Security Update for Microsoft Office (KB5002)", "Microsoft Corporation", "1", nil},
		{"No Version", "X", "", nil},
	}
	for _, c := range cases {
		if got := GuessCPEs(c.name, c.publisher, c.version); !reflect.DeepEqual(got, c.want) {
			t.Errorf("GuessCPEs(%q, %q, %q)\n got %q\nwant %q", c.name, c.publisher, c.version, got, c.want)
		}
	}
}
