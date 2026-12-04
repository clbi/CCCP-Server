package ingest

import (
	"encoding/json"
	"fmt"
	"strings"
)

// SBOM is the format-neutral part of a CycloneDX or SPDX document the server stores.
type SBOM struct {
	Format      Kind
	SpecVersion string
	Serial      string
	Tool        string
	// Host identifies the computer the SBOM describes, when the document says so.
	HostName   string
	HostDomain string
	MachineID  string
	Components []Component
}

// Component is one package or program in an SBOM.
type Component struct {
	Type      string
	Name      string
	Version   string
	Publisher string
	PURL      string
	CPE       string
}

type cdxProperty struct {
	Name  string `json:"name"`
	Value Text   `json:"value"`
}

type cdxComponent struct {
	Type       string               `json:"type"`
	Name       Text                 `json:"name"`
	Version    Text                 `json:"version"`
	Publisher  Text                 `json:"publisher"`
	Supplier   *struct{ Name Text } `json:"supplier"`
	PURL       Text                 `json:"purl"`
	CPE        Text                 `json:"cpe"`
	Properties []cdxProperty        `json:"properties"`
	Components []cdxComponent       `json:"components"`
}

// ParseCycloneDX reads a CycloneDX JSON SBOM (1.4 and later).
func ParseCycloneDX(raw []byte) (*SBOM, error) {
	var d struct {
		SpecVersion  string `json:"specVersion"`
		SerialNumber string `json:"serialNumber"`
		Metadata     struct {
			Tools     json.RawMessage `json:"tools"`
			Component *cdxComponent   `json:"component"`
		} `json:"metadata"`
		Components []cdxComponent `json:"components"`
	}
	if err := json.Unmarshal(trimBOM(raw), &d); err != nil {
		return nil, fmt.Errorf("invalid CycloneDX: %w", err)
	}
	s := &SBOM{Format: KindCycloneDX, SpecVersion: d.SpecVersion, Serial: d.SerialNumber, Tool: cdxToolName(d.Metadata.Tools)}
	if c := d.Metadata.Component; c != nil && (c.Type == "device" || c.Type == "") {
		s.HostName = string(c.Name)
		for _, p := range c.Properties {
			switch p.Name {
			case "wincompliance:domain":
				s.HostDomain = string(p.Value)
			case "wincompliance:machineId", "wincompliance:machine-id":
				s.MachineID = string(p.Value)
			}
		}
	}
	var walk func([]cdxComponent)
	walk = func(cs []cdxComponent) {
		for _, c := range cs {
			if c.Name != "" {
				pub := string(c.Publisher)
				if pub == "" && c.Supplier != nil {
					pub = string(c.Supplier.Name)
				}
				s.Components = append(s.Components, Component{
					Type: c.Type, Name: string(c.Name), Version: string(c.Version), Publisher: pub,
					PURL: string(c.PURL), CPE: string(c.CPE),
				})
			}
			walk(c.Components)
		}
	}
	walk(d.Components)
	return s, nil
}

// cdxToolName reads metadata.tools in both the 1.4 (array) and 1.5+ ({components: [...]}) layouts.
func cdxToolName(raw json.RawMessage) string {
	type tool struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	var list []tool
	if json.Unmarshal(raw, &list) != nil || len(list) == 0 {
		var obj struct {
			Components []tool `json:"components"`
		}
		if json.Unmarshal(raw, &obj) == nil {
			list = obj.Components
		}
	}
	if len(list) == 0 {
		return ""
	}
	return strings.TrimSpace(list[0].Name + " " + list[0].Version)
}

// ParseSPDX reads an SPDX 2.x JSON SBOM.
func ParseSPDX(raw []byte) (*SBOM, error) {
	var d struct {
		SpdxVersion       string `json:"spdxVersion"`
		DocumentNamespace string `json:"documentNamespace"`
		CreationInfo      struct {
			Creators []string `json:"creators"`
		} `json:"creationInfo"`
		DocumentDescribes []string `json:"documentDescribes"`
		Packages          []struct {
			SPDXID         string `json:"SPDXID"`
			Name           Text   `json:"name"`
			VersionInfo    Text   `json:"versionInfo"`
			Supplier       Text   `json:"supplier"`
			PrimaryPurpose string `json:"primaryPackagePurpose"`
			Comment        Text   `json:"comment"`
			ExternalRefs   []struct {
				Type    string `json:"referenceType"`
				Locator string `json:"referenceLocator"`
			} `json:"externalRefs"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(trimBOM(raw), &d); err != nil {
		return nil, fmt.Errorf("invalid SPDX: %w", err)
	}
	s := &SBOM{Format: KindSPDX, SpecVersion: strings.TrimPrefix(d.SpdxVersion, "SPDX-"), Serial: d.DocumentNamespace}
	for _, c := range d.CreationInfo.Creators {
		if t, ok := strings.CutPrefix(c, "Tool:"); ok {
			s.Tool = strings.TrimSpace(t)
			break
		}
	}
	for _, p := range d.Packages {
		if p.SPDXID == "SPDXRef-Host" || strings.EqualFold(p.PrimaryPurpose, "DEVICE") {
			s.HostName = string(p.Name)
			continue
		}
		c := Component{Type: strings.ToLower(p.PrimaryPurpose), Name: string(p.Name), Version: string(p.VersionInfo)}
		c.Publisher = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(string(p.Supplier), "Organization:"), "Person:"))
		if c.Publisher == "NOASSERTION" {
			c.Publisher = ""
		}
		for _, r := range p.ExternalRefs {
			switch r.Type {
			case "purl":
				c.PURL = r.Locator
			case "cpe23Type", "cpe22Type":
				c.CPE = r.Locator
			}
		}
		if c.Name != "" {
			s.Components = append(s.Components, c)
		}
	}
	return s, nil
}
