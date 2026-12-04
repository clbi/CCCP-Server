// Package ingest parses WinCompliance scan reports and SBOMs and stores them.
package ingest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Kind is the type of an incoming document.
type Kind string

const (
	KindScan      Kind = "scan"
	KindCycloneDX Kind = "cyclonedx"
	KindSPDX      Kind = "spdx"
)

// ErrUnknownDocument is returned for JSON that is neither a WinCompliance scan nor an SBOM.
var ErrUnknownDocument = errors.New("not a WinCompliance scan report, CycloneDX SBOM or SPDX SBOM")

// Detect tells which kind of document raw is, by looking at its top-level keys.
func Detect(raw []byte) (Kind, error) {
	var probe struct {
		BomFormat   string          `json:"bomFormat"`
		SpdxVersion string          `json:"spdxVersion"`
		Tool        json.RawMessage `json:"Tool"`
		Results     json.RawMessage `json:"Results"`
		Scan        json.RawMessage `json:"Scan"`
	}
	if err := json.Unmarshal(trimBOM(raw), &probe); err != nil {
		return "", fmt.Errorf("invalid JSON: %w", err)
	}
	switch {
	case strings.EqualFold(probe.BomFormat, "CycloneDX"):
		return KindCycloneDX, nil
	case strings.HasPrefix(probe.SpdxVersion, "SPDX-"):
		return KindSPDX, nil
	case len(probe.Scan) > 0 && len(probe.Results) > 0:
		return KindScan, nil
	}
	return "", ErrUnknownDocument
}

// trimBOM drops the UTF-8 byte order mark Windows PowerShell 5.1 writes in front of files.
func trimBOM(b []byte) []byte { return bytes.TrimPrefix(b, []byte("\xef\xbb\xbf")) }

// StringList accepts a JSON array of strings, a single string or null. PowerShell's ConvertTo-Json writes a
// one-element array as a plain value in some versions, so the server must accept both.
type StringList []string

func (l *StringList) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if bytes.Equal(b, []byte("null")) {
		*l = nil
		return nil
	}
	if len(b) > 0 && b[0] == '[' {
		var raw []json.RawMessage
		if err := json.Unmarshal(b, &raw); err != nil {
			return err
		}
		out := make([]string, 0, len(raw))
		for _, r := range raw {
			var s Text
			if err := s.UnmarshalJSON(r); err != nil {
				return err
			}
			if s != "" {
				out = append(out, string(s))
			}
		}
		*l = out
		return nil
	}
	var s Text
	if err := s.UnmarshalJSON(b); err != nil {
		return err
	}
	if s == "" {
		*l = nil
	} else {
		*l = []string{string(s)}
	}
	return nil
}

// Text accepts a JSON string, number, boolean or null and keeps it as a string ("" for null). Actual and
// Expected values in scan results can be any of these.
type Text string

func (t *Text) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	switch {
	case bytes.Equal(b, []byte("null")):
		*t = ""
	case len(b) > 0 && b[0] == '"':
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*t = Text(s)
	default:
		*t = Text(b) // numbers, booleans, objects and arrays as their JSON text
	}
	return nil
}

// Scan is the part of a WinCompliance scan report (Export-WCReport_json / unix json) the server uses.
type Scan struct {
	Tool struct {
		Name    Text `json:"Name"`
		Version Text `json:"Version"`
	} `json:"Tool"`
	Scan struct {
		ID         Text `json:"Id"`
		StartedAt  Text `json:"StartedAt"`
		FinishedAt Text `json:"FinishedAt"`
		Profile    Text `json:"Profile"`
		Provider   Text `json:"Provider"`
		Elevated   bool `json:"Elevated"`
	} `json:"Scan"`
	Host struct {
		ComputerName Text `json:"ComputerName"`
		MachineID    Text `json:"MachineId"`
		OS           Text `json:"OS"`
		Version      Text `json:"Version"`
		Build        Text `json:"Build"`
		Platform     Text `json:"Platform"`
		Domain       Text `json:"Domain"`
		PartOfDomain bool `json:"PartOfDomain"`
		Family       Text `json:"Family"`
		Architecture Text `json:"Architecture"`
	} `json:"Host"`
	Apps []struct {
		Name        Text `json:"Name"`
		DisplayName Text `json:"DisplayName"`
		Vendor      Text `json:"Vendor"`
		Detected    bool `json:"Detected"`
		Version     Text `json:"Version"`
	} `json:"Apps"`
	Summary struct {
		Total    int `json:"Total"`
		ByStatus struct {
			Pass          int `json:"Pass"`
			Fail          int `json:"Fail"`
			Error         int `json:"Error"`
			Skipped       int `json:"Skipped"`
			NotApplicable int `json:"NotApplicable"`
			Manual        int `json:"Manual"`
		} `json:"ByStatus"`
		FailedBySeverity struct {
			Critical int `json:"Critical"`
			High     int `json:"High"`
			Medium   int `json:"Medium"`
			Low      int `json:"Low"`
		} `json:"FailedBySeverity"`
		Score         *float64 `json:"Score"`
		WeightedScore *float64 `json:"WeightedScore"`
		Controls      struct {
			ByStatus struct {
				Compliant          int `json:"Compliant"`
				PartiallyCompliant int `json:"PartiallyCompliant"`
				NonCompliant       int `json:"NonCompliant"`
			} `json:"ByStatus"`
		} `json:"Controls"`
	} `json:"Summary"`
	Controls []struct {
		ID         Text `json:"Id"`
		Theme      Text `json:"Theme"`
		Title      Text `json:"Title"`
		Assessment Text `json:"Assessment"`
	} `json:"Controls"`
	Results []Result `json:"Results"`
}

// Result is one check result in a scan report.
type Result struct {
	ID          Text       `json:"Id"`
	Title       Text       `json:"Title"`
	Status      Text       `json:"Status"`
	Severity    Text       `json:"Severity"`
	Category    Text       `json:"Category"`
	App         Text       `json:"App"`
	Level       Text       `json:"Level"`
	Description Text       `json:"Description"`
	Rationale   Text       `json:"Rationale"`
	Remediation Text       `json:"Remediation"`
	Message     Text       `json:"Message"`
	Actual      Text       `json:"Actual"`
	Expected    Text       `json:"Expected"`
	Iso27002    StringList `json:"Iso27002"`
	CisControls StringList `json:"CisControls"`
	Nist        StringList `json:"Nist"`
	Source      Text       `json:"Source"`
}

// ParseScan decodes and validates a scan report.
func ParseScan(raw []byte) (*Scan, error) {
	var s Scan
	if err := json.Unmarshal(trimBOM(raw), &s); err != nil {
		return nil, fmt.Errorf("invalid scan report: %w", err)
	}
	if s.Scan.ID == "" {
		return nil, errors.New("scan report has no Scan.Id")
	}
	if s.Host.ComputerName == "" {
		return nil, errors.New("scan report has no Host.ComputerName")
	}
	if _, err := s.Started(); err != nil {
		return nil, err
	}
	return &s, nil
}

// Started returns Scan.StartedAt as a time.
func (s *Scan) Started() (time.Time, error) {
	return parseTime(string(s.Scan.StartedAt), "Scan.StartedAt")
}

// Finished returns Scan.FinishedAt, or the start time when it is missing.
func (s *Scan) Finished() time.Time {
	if t, err := parseTime(string(s.Scan.FinishedAt), "Scan.FinishedAt"); err == nil {
		return t
	}
	t, _ := s.Started()
	return t
}

func parseTime(v, field string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.9999999", "2006-01-02T15:04:05"} {
		if t, err := time.Parse(layout, v); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("%s: %q is not an ISO 8601 time", field, v)
}

// IsTenant reports whether the scan is of a Microsoft 365 / Entra ID / Azure tenant rather than a computer.
func (s *Scan) IsTenant() bool { return strings.EqualFold(string(s.Host.Family), "Tenant") }

// FQDN is the fallback identity of the scanned asset: lower-case computer name plus domain.
func (s *Scan) FQDN() string {
	return MakeFQDN(string(s.Host.ComputerName), string(s.Host.Domain))
}

// MakeFQDN joins a computer name and domain into a lower-case FQDN. Workgroup names are not domains.
func MakeFQDN(name, domain string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	domain = strings.ToLower(strings.TrimSpace(domain))
	if strings.Contains(name, ".") || domain == "" || domain == "workgroup" || strings.HasPrefix(name+".", domain+".") {
		return name
	}
	return name + "." + domain
}
