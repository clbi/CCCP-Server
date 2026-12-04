package config

import (
	"strings"
	"testing"
	"time"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestDefaults(t *testing.T) {
	c, err := Load(env(map[string]string{"CCCP_DATABASE_URL": "postgres://x", "CCCP_ADMIN_PASSWORD": "a long password"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != ":8080" || c.ScanRetention != 395*24*time.Hour || c.RawRetention != 30*24*time.Hour ||
		c.ImportInterval != 5*time.Minute || c.MaxUploadBytes != 64<<20 || c.OIDC.RoleClaim != "groups" || c.SecureCookies {
		t.Fatalf("defaults: %+v", c)
	}
	if c.DataDir != "/var/lib/cccp" || c.VulnOffline || c.VulnUpdateInterval != 24*time.Hour || c.VulnMatchInterval != 10*time.Minute || c.MSRCMonths != 24 {
		t.Fatalf("vulnerability defaults: %+v", c)
	}
}

func TestValidation(t *testing.T) {
	_, err := Load(env(map[string]string{
		"CCCP_ENROLLMENT_TOKEN":     "short",
		"CCCP_OIDC_ISSUER":          "https://login.example.com",
		"CCCP_RETENTION_DAYS":       "many",
		"CCCP_VULN_OFFLINE":         "sometimes",
		"CCCP_ANSIBLE_TOKEN":        "short",
		"CCCP_VULN_UPDATE_INTERVAL": "5m",
	}))
	if err == nil {
		t.Fatal("want errors")
	}
	for _, want := range []string{"CCCP_DATABASE_URL", "CCCP_ENROLLMENT_TOKEN", "CCCP_OIDC_CLIENT_ID", "CCCP_OIDC_ADMIN_VALUES", "CCCP_RETENTION_DAYS", "CCCP_VULN_OFFLINE", "CCCP_VULN_UPDATE_INTERVAL", "CCCP_ANSIBLE_TOKEN"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error should mention %s: %v", want, err)
		}
	}
}

func TestKeycloakStyleConfig(t *testing.T) {
	c, err := Load(env(map[string]string{
		"CCCP_DATABASE_URL":       "postgres://x",
		"CCCP_BASE_URL":           "https://cccp.example.com/",
		"CCCP_OIDC_ISSUER":        "https://kc.example.com/realms/corp",
		"CCCP_OIDC_CLIENT_ID":     "cccp",
		"CCCP_OIDC_ROLE_CLAIM":    "realm_access.roles",
		"CCCP_OIDC_ADMIN_VALUES":  "cccp-admin",
		"CCCP_OIDC_READER_VALUES": "cccp-reader, auditors",
		"CCCP_RAW_RETENTION_DAYS": "900",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.BaseURL != "https://cccp.example.com" || !c.SecureCookies || len(c.OIDC.ReaderValues) != 2 || c.OIDC.ReaderValues[1] != "auditors" {
		t.Fatalf("config: %+v", c)
	}
	if c.RawRetention != c.ScanRetention {
		t.Fatal("raw retention should be capped at scan retention")
	}
}
