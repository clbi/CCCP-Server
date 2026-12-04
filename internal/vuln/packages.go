package vuln

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/anchore/grype/grype/distro"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/packageurl-go"
	"github.com/anchore/syft/syft/cpe"
	"github.com/anchore/syft/syft/format"
)

// Packages decodes a CycloneDX or SPDX SBOM into the packages Grype matches. guessed holds the ids of
// packages whose CPEs were guessed from their name and publisher (Windows and macOS programs, which have
// neither a package URL nor a CPE): matches through those are "uncertain". publisher gives a program's
// publisher by name and version.
func Packages(raw []byte, publisher func(name, version string) string) (pkgs []pkg.Package, guessed map[pkg.ID]bool, err error) {
	s, _, _, err := format.Decode(bytes.NewReader(raw))
	if err != nil {
		return nil, nil, fmt.Errorf("read SBOM: %w", err)
	}
	if s == nil {
		return nil, nil, fmt.Errorf("read SBOM: unknown format")
	}
	// Syft's own CPE generation is tuned for language ecosystems; for installed programs our guesses are better.
	all := pkg.FromCollection(s.Artifacts.Packages, s.Relationships, pkg.SynthesisConfig{})
	guessed = map[pkg.ID]bool{}
	out := make([]pkg.Package, 0, len(all))
	for _, pp := range all {
		if pp == nil {
			continue
		}
		p := *pp
		if p.Name == "" || p.Version == "" {
			continue
		}
		if p.Distro == nil {
			p.Distro = distroFromPURL(p.PURL)
		}
		if len(p.CPEs) == 0 && p.PURL == "" {
			for _, c := range GuessCPEs(p.Name, publisher(p.Name, p.Version), p.Version) {
				if parsed, err := cpe.New(c, cpe.GeneratedSource); err == nil {
					p.CPEs = append(p.CPEs, parsed)
				}
			}
			if len(p.CPEs) > 0 {
				guessed[p.ID] = true
			}
		}
		out = append(out, p)
	}
	return out, guessed, nil
}

// distroFromPURL reads the distro qualifier WinCompliance and Syft put on OS packages
// (pkg:deb/ubuntu/openssl@3.0.13-0ubuntu3?distro=ubuntu-24.04).
func distroFromPURL(p string) *distro.Distro {
	if p == "" {
		return nil
	}
	u, err := packageurl.FromString(p)
	if err != nil {
		return nil
	}
	for _, q := range u.Qualifiers {
		if q.Key != "distro" || q.Value == "" {
			continue
		}
		name, version := distro.ParseDistroString(q.Value)
		if name == "" {
			name, version = q.Value, ""
			if i := strings.LastIndex(q.Value, "-"); i > 0 {
				name, version = q.Value[:i], q.Value[i+1:]
			}
		}
		return distro.NewFromNameVersion(name, version)
	}
	return nil
}
