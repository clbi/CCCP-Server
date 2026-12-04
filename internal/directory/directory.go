// Package directory imports the computers of an Active Directory, over LDAP or from a CSV export, for the
// inventory: which machines exist, which never reported, and which are disabled or gone from the directory.
package directory

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/clbi/CCCP-Server/internal/db"
)

// Computer is one computer account.
type Computer struct {
	Name      string
	FQDN      string
	DN        string
	OS        string
	Enabled   bool
	LastLogon *time.Time
}

// domainFromDN reads the DNS domain from a distinguished name: "CN=PC1,OU=x,DC=corp,DC=example" -> "corp.example".
func domainFromDN(dn string) string {
	var parts []string
	for _, rdn := range strings.Split(dn, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(rdn), "=")
		if ok && strings.EqualFold(k, "DC") {
			parts = append(parts, strings.ToLower(v))
		}
	}
	return strings.Join(parts, ".")
}

// normalise fills in the FQDN from the name and DN when the directory has no DNS host name.
func (c *Computer) normalise() bool {
	c.Name = strings.TrimSpace(strings.TrimSuffix(c.Name, "$"))
	c.FQDN = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(c.FQDN), "."))
	if c.FQDN == "" && c.Name != "" {
		c.FQDN = strings.ToLower(c.Name)
		if d := domainFromDN(c.DN); d != "" {
			c.FQDN += "." + d
		}
	}
	if c.Name == "" {
		c.Name, _, _ = strings.Cut(c.FQDN, ".")
		c.Name = strings.ToUpper(c.Name)
	}
	return c.FQDN != ""
}

func (c Computer) domain() string {
	if _, d, ok := strings.Cut(c.FQDN, "."); ok {
		return d
	}
	return domainFromDN(c.DN)
}

// Store records the computers. Machines that are not known yet are created; they show as never scanned until
// they report. It returns how many machines were created.
func Store(ctx context.Context, pool *pgxpool.Pool, source string, computers []Computer, seen time.Time) (created int, err error) {
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		created = 0
		done := map[string]bool{}
		for _, c := range computers {
			if !c.normalise() || done[c.FQDN] {
				continue
			}
			done[c.FQDN] = true
			r, err := q.UpsertDirectoryAsset(ctx, db.UpsertDirectoryAssetParams{
				Source: source, Dn: c.DN, Os: c.OS, Enabled: c.Enabled, LastLogon: c.LastLogon, SeenAt: &seen,
				Domain: c.domain(), Fqdn: c.FQDN, Name: c.Name,
			})
			if err != nil {
				return fmt.Errorf("%s: %w", c.FQDN, err)
			}
			if r.Created {
				created++
			}
		}
		return nil
	})
	return created, err
}

// Layouts tried for LastLogonDate in a CSV export, whose format follows the exporting computer's locale.
var csvTimeLayouts = []string{
	time.RFC3339, "2006-01-02T15:04:05", "2006-01-02 15:04:05", "2006-01-02 15:04", "2006-01-02",
	"1/2/2006 3:04:05 PM", "1/2/2006 15:04:05", "02.01.2006 15:04:05", "02/01/2006 15:04:05", "2.1.2006 15:04:05",
}

func parseCSVTime(s string) *time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	for _, l := range csvTimeLayouts {
		if t, err := time.ParseInLocation(l, s, time.Local); err == nil {
			return &t
		}
	}
	return nil
}

// ParseCSV reads a CSV export of computer accounts, for example from
//
//	Get-ADComputer -Filter * -Properties DNSHostName,OperatingSystem,LastLogonDate |
//	    Select Name,DNSHostName,OperatingSystem,Enabled,LastLogonDate,DistinguishedName | Export-Csv computers.csv
//
// Columns are found by name (case-insensitive); only Name or DNSHostName is required.
func ParseCSV(r io.Reader) ([]Computer, error) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.Comment = 0
	var header map[string]int
	var out []Computer
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read CSV: %w", err)
		}
		if header == nil {
			if len(rec) > 0 && strings.HasPrefix(strings.TrimPrefix(rec[0], "\ufeff"), "#") {
				continue // "#TYPE Selected.Microsoft.ActiveDirectory.Management.ADComputer"
			}
			header = map[string]int{}
			for i, h := range rec {
				header[strings.ToLower(strings.TrimSpace(strings.TrimPrefix(h, "\ufeff")))] = i
			}
			_, hasName := header["name"]
			_, hasDNS := header["dnshostname"]
			if !hasName && !hasDNS {
				return nil, errors.New("the CSV needs a Name or DNSHostName column")
			}
			continue
		}
		col := func(names ...string) string {
			for _, n := range names {
				if i, ok := header[n]; ok && i < len(rec) {
					return strings.TrimSpace(rec[i])
				}
			}
			return ""
		}
		c := Computer{
			Name: col("name", "cn"), FQDN: col("dnshostname", "fqdn"), DN: col("distinguishedname", "dn"),
			OS: col("operatingsystem", "os"), Enabled: !strings.EqualFold(col("enabled"), "false"),
			LastLogon: parseCSVTime(col("lastlogondate", "lastlogon", "lastlogontimestamp")),
		}
		if c.normalise() {
			out = append(out, c)
		}
	}
	if header == nil {
		return nil, errors.New("the CSV is empty")
	}
	return out, nil
}

// LDAPConfig is how to reach the directory.
type LDAPConfig struct {
	URL      string // ldaps://dc1.corp.example:636 or ldap://dc1.corp.example (with StartTLS)
	BindDN   string
	Password string
	BaseDN   string
	Filter   string // default (objectCategory=computer)
	StartTLS bool   // for ldap:// URLs
	CAFile   string // PEM bundle that signs the domain controllers' certificates (optional)
}

var ldapAttributes = []string{"cn", "dNSHostName", "operatingSystem", "userAccountControl", "lastLogonTimestamp", "distinguishedName"}

const uacDisabled = 0x2

// fromEntry turns an LDAP entry into a computer.
func fromEntry(get func(attr string) string) Computer {
	c := Computer{Name: get("cn"), FQDN: get("dNSHostName"), DN: get("distinguishedName"), OS: get("operatingSystem"), Enabled: true}
	if uac, err := strconv.ParseInt(get("userAccountControl"), 10, 64); err == nil && uac&uacDisabled != 0 {
		c.Enabled = false
	}
	// lastLogonTimestamp counts 100 ns intervals since 1601-01-01 UTC (replicated, up to ~14 days behind).
	if ft, err := strconv.ParseInt(get("lastLogonTimestamp"), 10, 64); err == nil && ft > 0 {
		t := time.Unix(ft/10_000_000-11644473600, 0).UTC()
		c.LastLogon = &t
	}
	return c
}

// FetchLDAP reads every computer account under the base DN.
func FetchLDAP(cfg LDAPConfig) ([]Computer, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read CCCP_LDAP_CA_FILE: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("CCCP_LDAP_CA_FILE holds no PEM certificates")
		}
		tlsCfg.RootCAs = pool
	}
	conn, err := ldap.DialURL(cfg.URL, ldap.DialWithTLSConfig(tlsCfg))
	if err != nil {
		return nil, fmt.Errorf("connect to %s: %w", cfg.URL, err)
	}
	defer conn.Close()
	conn.SetTimeout(2 * time.Minute)
	if strings.HasPrefix(strings.ToLower(cfg.URL), "ldap://") && cfg.StartTLS {
		if err := conn.StartTLS(tlsCfg); err != nil {
			return nil, fmt.Errorf("StartTLS: %w", err)
		}
	}
	if err := conn.Bind(cfg.BindDN, cfg.Password); err != nil {
		return nil, fmt.Errorf("sign in to the directory: %w", err)
	}
	filter := cfg.Filter
	if filter == "" {
		filter = "(objectCategory=computer)"
	}
	req := ldap.NewSearchRequest(cfg.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, filter, ldapAttributes, nil)
	res, err := conn.SearchWithPaging(req, 500)
	if err != nil {
		return nil, fmt.Errorf("search the directory: %w", err)
	}
	out := make([]Computer, 0, len(res.Entries))
	for _, e := range res.Entries {
		out = append(out, fromEntry(e.GetAttributeValue))
	}
	return out, nil
}
