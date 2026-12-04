// Package config reads the server configuration from environment variables.
package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config is the whole server configuration. Every field comes from a CCCP_* environment variable.
type Config struct {
	DatabaseURL string // CCCP_DATABASE_URL (required)
	Listen      string // CCCP_LISTEN, default ":8080"
	BaseURL     string // CCCP_BASE_URL, public URL used for OIDC redirects, e.g. https://cccp.example.com

	// EnrollmentToken lets a machine register and receive its own upload key. CCCP_ENROLLMENT_TOKEN.
	EnrollmentToken string
	MaxUploadBytes  int64 // CCCP_MAX_UPLOAD_MB, default 64

	// Local admin account, the fallback when OIDC is not set up or unavailable.
	AdminUser     string // CCCP_ADMIN_USER, default "admin"
	AdminPassword string // CCCP_ADMIN_PASSWORD; empty disables the local account

	OIDC OIDCConfig

	SessionTTL time.Duration // CCCP_SESSION_HOURS, default 12

	ImportDir      string        // CCCP_IMPORT_DIR; empty disables the file share import
	ImportInterval time.Duration // CCCP_IMPORT_INTERVAL, default 5m

	// Retention. Raw reports are large (~60 KB compressed each) and kept shorter than the normalised history.
	ScanRetention time.Duration // CCCP_RETENTION_DAYS, default 395 (13 months)
	RawRetention  time.Duration // CCCP_RAW_RETENTION_DAYS, default 30
	// Daily aggregates for trend charts are tiny and kept longest.
	AggregateRetention time.Duration // CCCP_AGGREGATE_RETENTION_DAYS, default 1095 (3 years)

	// InventoryMode turns on the asset inventory features (directory import, "never scanned"). CCCP_INVENTORY.
	InventoryMode bool
	// SilentDays: a machine that has not reported for this long is "silent". CCCP_SILENT_DAYS, default 7.
	SilentDays int
	// LDAP reads computer accounts from Active Directory in inventory mode (off when CCCP_LDAP_URL is empty).
	LDAP LDAPConfig

	// Vulnerability data. The Grype database (about 1 GB) is kept in DataDir.
	DataDir            string        // CCCP_DATA_DIR, default /var/lib/cccp
	VulnOffline        bool          // CCCP_VULN_OFFLINE: never download, data comes from offline bundles
	VulnUpdateInterval time.Duration // CCCP_VULN_UPDATE_INTERVAL, default 24h
	MSRCMonths         int           // CCCP_MSRC_MONTHS, default 24: months of Windows updates to read
	VulnMatchInterval  time.Duration // CCCP_VULN_MATCH_INTERVAL, default 10m

	// AnsibleToken lets a dynamic inventory script read /ansible/inventory.json without signing in.
	// CCCP_ANSIBLE_TOKEN; empty: only signed-in users can download inventories.
	AnsibleToken string

	SecureCookies bool // true when BaseURL is https
}

// OIDCConfig is a generic OpenID Connect client that works with Entra ID and Keycloak.
type OIDCConfig struct {
	Issuer       string   // CCCP_OIDC_ISSUER; empty disables OIDC
	ClientID     string   // CCCP_OIDC_CLIENT_ID
	ClientSecret string   // CCCP_OIDC_CLIENT_SECRET
	RoleClaim    string   // CCCP_OIDC_ROLE_CLAIM, default "groups"; dotted path for nested claims (realm_access.roles)
	AdminValues  []string // CCCP_OIDC_ADMIN_VALUES, comma separated
	ReaderValues []string // CCCP_OIDC_READER_VALUES, comma separated
	Scopes       []string // CCCP_OIDC_SCOPES, default "openid,profile,email"
}

// LDAPConfig is the directory to import computers from.
type LDAPConfig struct {
	URL      string        // CCCP_LDAP_URL: ldaps://dc.corp.example or ldap://dc.corp.example (StartTLS)
	BindDN   string        // CCCP_LDAP_BIND_DN: a read-only account, e.g. CN=cccp,OU=Service,DC=corp,DC=example
	Password string        // CCCP_LDAP_PASSWORD
	BaseDN   string        // CCCP_LDAP_BASE_DN: DC=corp,DC=example
	Filter   string        // CCCP_LDAP_FILTER, default (objectCategory=computer)
	StartTLS bool          // CCCP_LDAP_STARTTLS, default true (for ldap:// URLs)
	CAFile   string        // CCCP_LDAP_CA_FILE: PEM file of the CA that signs the domain controllers
	Interval time.Duration // CCCP_LDAP_INTERVAL, default 6h
}

// Enabled reports whether OIDC sign-in is configured.
func (o OIDCConfig) Enabled() bool { return o.Issuer != "" }

// FromEnv reads the configuration with os.Getenv.
func FromEnv() (Config, error) { return Load(os.Getenv) }

// Load reads the configuration through getenv, so tests can pass their own values.
func Load(getenv func(string) string) (Config, error) {
	var errs []error
	get := func(k, def string) string {
		if v := strings.TrimSpace(getenv(k)); v != "" {
			return v
		}
		return def
	}
	num := func(k string, def int) int {
		v := get(k, "")
		if v == "" {
			return def
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			errs = append(errs, fmt.Errorf("%s: %q is not a whole number", k, v))
			return def
		}
		return n
	}
	list := func(k, def string) []string {
		var out []string
		for _, p := range strings.Split(get(k, def), ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		return out
	}

	c := Config{
		DatabaseURL:     get("CCCP_DATABASE_URL", ""),
		Listen:          get("CCCP_LISTEN", ":8080"),
		BaseURL:         strings.TrimRight(get("CCCP_BASE_URL", "http://localhost:8080"), "/"),
		EnrollmentToken: get("CCCP_ENROLLMENT_TOKEN", ""),
		MaxUploadBytes:  int64(num("CCCP_MAX_UPLOAD_MB", 64)) << 20,
		AdminUser:       get("CCCP_ADMIN_USER", "admin"),
		AdminPassword:   getenv("CCCP_ADMIN_PASSWORD"),
		OIDC: OIDCConfig{
			Issuer:       get("CCCP_OIDC_ISSUER", ""),
			ClientID:     get("CCCP_OIDC_CLIENT_ID", ""),
			ClientSecret: get("CCCP_OIDC_CLIENT_SECRET", ""),
			RoleClaim:    get("CCCP_OIDC_ROLE_CLAIM", "groups"),
			AdminValues:  list("CCCP_OIDC_ADMIN_VALUES", ""),
			ReaderValues: list("CCCP_OIDC_READER_VALUES", ""),
			Scopes:       list("CCCP_OIDC_SCOPES", "openid,profile,email"),
		},
		SessionTTL:    time.Duration(num("CCCP_SESSION_HOURS", 12)) * time.Hour,
		ImportDir:     get("CCCP_IMPORT_DIR", ""),
		ScanRetention: time.Duration(num("CCCP_RETENTION_DAYS", 395)) * 24 * time.Hour,
		RawRetention:  time.Duration(num("CCCP_RAW_RETENTION_DAYS", 30)) * 24 * time.Hour,

		AggregateRetention: time.Duration(num("CCCP_AGGREGATE_RETENTION_DAYS", 1095)) * 24 * time.Hour,

		DataDir:    get("CCCP_DATA_DIR", "/var/lib/cccp"),
		MSRCMonths: num("CCCP_MSRC_MONTHS", 24),

		AnsibleToken: get("CCCP_ANSIBLE_TOKEN", ""),
		SilentDays:   num("CCCP_SILENT_DAYS", 7),
		LDAP: LDAPConfig{
			URL: get("CCCP_LDAP_URL", ""), BindDN: get("CCCP_LDAP_BIND_DN", ""), Password: getenv("CCCP_LDAP_PASSWORD"),
			BaseDN: get("CCCP_LDAP_BASE_DN", ""), Filter: get("CCCP_LDAP_FILTER", ""), CAFile: get("CCCP_LDAP_CA_FILE", ""),
		},
	}
	dur := func(k, def string, min time.Duration) time.Duration {
		d, err := time.ParseDuration(get(k, def))
		if err != nil || d < min {
			errs = append(errs, fmt.Errorf("%s: must be a duration of at least %s, like %s", k, min, def))
			d, _ = time.ParseDuration(def)
		}
		return d
	}
	c.VulnUpdateInterval = dur("CCCP_VULN_UPDATE_INTERVAL", "24h", time.Hour)
	c.VulnMatchInterval = dur("CCCP_VULN_MATCH_INTERVAL", "10m", time.Minute)
	if b, err := strconv.ParseBool(get("CCCP_VULN_OFFLINE", "false")); err != nil {
		errs = append(errs, fmt.Errorf("CCCP_VULN_OFFLINE: %q is not true or false", get("CCCP_VULN_OFFLINE", "")))
	} else {
		c.VulnOffline = b
	}
	c.LDAP.Interval = dur("CCCP_LDAP_INTERVAL", "6h", 5*time.Minute)
	if b, err := strconv.ParseBool(get("CCCP_LDAP_STARTTLS", "true")); err != nil {
		errs = append(errs, fmt.Errorf("CCCP_LDAP_STARTTLS: %q is not true or false", get("CCCP_LDAP_STARTTLS", "")))
	} else {
		c.LDAP.StartTLS = b
	}
	if c.LDAP.URL != "" {
		u := strings.ToLower(c.LDAP.URL)
		if !strings.HasPrefix(u, "ldap://") && !strings.HasPrefix(u, "ldaps://") {
			errs = append(errs, errors.New("CCCP_LDAP_URL must start with ldaps:// or ldap://"))
		}
		if c.LDAP.BaseDN == "" {
			errs = append(errs, errors.New("CCCP_LDAP_BASE_DN is required when CCCP_LDAP_URL is set"))
		}
	}
	if c.SilentDays < 1 {
		c.SilentDays = 1
	}
	if c.MSRCMonths < 1 {
		c.MSRCMonths = 1
	}
	if d, err := time.ParseDuration(get("CCCP_IMPORT_INTERVAL", "5m")); err != nil || d < 10*time.Second {
		errs = append(errs, fmt.Errorf("CCCP_IMPORT_INTERVAL: must be a duration of at least 10s, like 5m"))
	} else {
		c.ImportInterval = d
	}
	if b, err := strconv.ParseBool(get("CCCP_INVENTORY", "false")); err != nil {
		errs = append(errs, fmt.Errorf("CCCP_INVENTORY: %q is not true or false", get("CCCP_INVENTORY", "")))
	} else {
		c.InventoryMode = b
	}
	c.SecureCookies = strings.HasPrefix(c.BaseURL, "https://")

	if c.DatabaseURL == "" {
		errs = append(errs, errors.New("CCCP_DATABASE_URL is required"))
	}
	if c.EnrollmentToken != "" && len(c.EnrollmentToken) < 24 {
		errs = append(errs, errors.New("CCCP_ENROLLMENT_TOKEN must be at least 24 characters"))
	}
	if c.AnsibleToken != "" && len(c.AnsibleToken) < 24 {
		errs = append(errs, errors.New("CCCP_ANSIBLE_TOKEN must be at least 24 characters"))
	}
	if c.AdminPassword != "" && len(c.AdminPassword) < 12 {
		errs = append(errs, errors.New("CCCP_ADMIN_PASSWORD must be at least 12 characters"))
	}
	if c.OIDC.Enabled() {
		if c.OIDC.ClientID == "" {
			errs = append(errs, errors.New("CCCP_OIDC_CLIENT_ID is required when CCCP_OIDC_ISSUER is set"))
		}
		if len(c.OIDC.AdminValues) == 0 && len(c.OIDC.ReaderValues) == 0 {
			errs = append(errs, errors.New("set CCCP_OIDC_ADMIN_VALUES and/or CCCP_OIDC_READER_VALUES, otherwise nobody can sign in with OIDC"))
		}
	}
	if !c.OIDC.Enabled() && c.AdminPassword == "" {
		errs = append(errs, errors.New("no way to sign in: set CCCP_OIDC_ISSUER or CCCP_ADMIN_PASSWORD"))
	}
	if c.RawRetention > c.ScanRetention {
		c.RawRetention = c.ScanRetention
	}
	if c.AggregateRetention < c.ScanRetention {
		c.AggregateRetention = c.ScanRetention
	}
	return c, errors.Join(errs...)
}
