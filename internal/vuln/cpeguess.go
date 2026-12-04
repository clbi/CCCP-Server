package vuln

import (
	"regexp"
	"strings"
)

// Windows and macOS programs come with a display name, a version and a publisher, but no package URL or CPE.
// GuessCPEs turns them into the CPE names NVD most likely uses, so Grype can match them. The guesses are
// marked uncertain everywhere they are shown.

// knownProducts maps a normalised program name prefix to its NVD vendor and product. Longest prefix wins.
var knownProducts = map[string][2]string{
	"7-zip":                        {"7-zip", "7-zip"},
	"adobe acrobat reader":         {"adobe", "acrobat_reader_dc"},
	"adobe acrobat":                {"adobe", "acrobat_dc"},
	"adobe reader":                 {"adobe", "acrobat_reader"},
	"anydesk":                      {"anydesk", "anydesk"},
	"filezilla client":             {"filezilla-project", "filezilla_client"},
	"filezilla server":             {"filezilla-project", "filezilla_server"},
	"foxit pdf reader":             {"foxit", "pdf_reader"},
	"foxit reader":                 {"foxit", "reader"},
	"gimp":                         {"gimp", "gimp"},
	"git":                          {"git-scm", "git"},
	"google chrome":                {"google", "chrome"},
	"greenshot":                    {"getgreenshot", "greenshot"},
	"irfanview":                    {"irfanview", "irfanview"},
	"isc bind":                     {"isc", "bind"},
	"java":                         {"oracle", "jre"},
	"keepass password safe":        {"keepass", "keepass"},
	"keepassxc":                    {"keepassxc", "keepassxc"},
	"libreoffice":                  {"libreoffice", "libreoffice"},
	"microsoft edge":               {"microsoft", "edge_chromium"},
	"microsoft teams":              {"microsoft", "teams"},
	"microsoft visual studio code": {"microsoft", "visual_studio_code"},
	"mozilla firefox":              {"mozilla", "firefox"},
	"mozilla thunderbird":          {"mozilla", "thunderbird"},
	"node.js":                      {"nodejs", "node.js"},
	"notepad++":                    {"notepad-plus-plus", "notepad\\+\\+"},
	"openssh":                      {"openbsd", "openssh"},
	"openssl":                      {"openssl", "openssl"},
	"openvpn":                      {"openvpn", "openvpn"},
	"oracle vm virtualbox":         {"oracle", "vm_virtualbox"},
	"paint.net":                    {"getpaint", "paint.net"},
	"putty":                        {"putty", "putty"},
	"python":                       {"python", "python"},
	"teamviewer":                   {"teamviewer", "teamviewer"},
	"tightvnc":                     {"tightvnc", "tightvnc"},
	"vlc media player":             {"videolan", "vlc_media_player"},
	"winrar":                       {"rarlab", "winrar"},
	"winscp":                       {"winscp", "winscp"},
	"wireshark":                    {"wireshark", "wireshark"},
	"zoom":                         {"zoom", "meetings"},
	"visual studio code":           {"microsoft", "visual_studio_code"},
	"firefox":                      {"mozilla", "firefox"},
	"thunderbird":                  {"mozilla", "thunderbird"},
	"chrome":                       {"google", "chrome"},
	"slack":                        {"slack", "slack"},
}

// skipPrefixes are entries that are not programs to match by CPE: the operating system itself (Windows is
// matched by its build against Microsoft's update data) and installed updates.
var skipPrefixes = []string{"microsoft windows", "windows ", "update for", "security update for", "hotfix for", "macos", "mac os x"}

var (
	reParens    = regexp.MustCompile(`\s*\([^)]*\)`)
	reVersion   = regexp.MustCompile(`\s+v?\d+(\.\d+)+.*$`)
	reArch      = regexp.MustCompile(`(?i)\s+(x64|x86|64-bit|32-bit|amd64|arm64)\b`)
	reLocale    = regexp.MustCompile(`(?i)\s+(en-us|sv-se|mui)\b`)
	reCompany   = regexp.MustCompile(`(?i)[,\s]+(inc|incorporated|llc|ltd|limited|gmbh|ab|corp|corporation|co|company|foundation|s\.?a|b\.?v|sarl|software|technologies|project|team)\.?$`)
	reNonWord   = regexp.MustCompile(`[^a-z0-9.+\-]+`)
	reMultiUnds = regexp.MustCompile(`_+`)
)

// normalName lower-cases a display name and removes versions, architectures and parenthesised notes:
// "7-Zip 19.00 (x64)" -> "7-zip", "Mozilla Firefox (x64 sv-SE)" -> "mozilla firefox".
func normalName(name string) string {
	n := reParens.ReplaceAllString(name, "")
	n = reArch.ReplaceAllString(n, "")
	n = reLocale.ReplaceAllString(n, "")
	n = reVersion.ReplaceAllString(n, "")
	return strings.ToLower(strings.TrimSpace(n))
}

// normalVendor turns a publisher into an NVD-style vendor: "Google LLC" -> "google".
func normalVendor(pub string) string {
	v := strings.ToLower(strings.TrimSpace(pub))
	for {
		w := reCompany.ReplaceAllString(v, "")
		if w == v {
			break
		}
		v = strings.TrimSpace(w)
	}
	return cpeWord(v)
}

func cpeWord(s string) string {
	s = reNonWord.ReplaceAllString(strings.ToLower(strings.TrimSpace(s)), "_")
	s = reMultiUnds.ReplaceAllString(s, "_")
	return strings.Trim(s, "_")
}

// cpeVersion escapes a version for a CPE 2.3 formatted string.
func cpeVersion(v string) string {
	v = strings.TrimSpace(v)
	r := strings.NewReplacer(`\`, `\\`, `:`, `\:`, `*`, `\*`, `?`, `\?`, ` `, `_`)
	return r.Replace(v)
}

// GuessCPEs returns up to three candidate CPE 2.3 names for a program, best first. None for the operating
// system, updates, or names that normalise to nothing.
func GuessCPEs(name, publisher, version string) []string {
	n := normalName(name)
	if n == "" || version == "" {
		return nil
	}
	for _, p := range skipPrefixes {
		if strings.HasPrefix(n, p) {
			return nil
		}
	}
	ver := cpeVersion(version)
	mk := func(vendor, product string) string {
		return "cpe:2.3:a:" + vendor + ":" + product + ":" + ver + ":*:*:*:*:*:*:*"
	}
	best := ""
	for prefix := range knownProducts {
		if (n == prefix || strings.HasPrefix(n, prefix+" ")) && len(prefix) > len(best) {
			best = prefix
		}
	}
	if best != "" {
		vp := knownProducts[best]
		return []string{mk(vp[0], vp[1])}
	}
	vendor := normalVendor(publisher)
	product := cpeWord(n)
	if vendor != "" {
		// "Igor Pavlov" + "7-zip" stays as is; "google" + "google chrome" becomes "chrome".
		if trimmed := strings.TrimPrefix(product, vendor+"_"); trimmed != product && trimmed != "" {
			return []string{mk(vendor, trimmed), mk(vendor, product)}
		}
	}
	var out []string
	if vendor != "" {
		out = append(out, mk(vendor, product))
	}
	if vendor != product {
		out = append(out, mk(product, product))
	}
	return out
}
