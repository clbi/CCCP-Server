package jobs_test

import (
	"context"
	"io"
	"log/slog"
	"testing"

	"github.com/clbi/CCCP-Server/internal/directory"
	"github.com/clbi/CCCP-Server/internal/jobs"
	"github.com/clbi/CCCP-Server/internal/testutil"
)

func TestDirectorySync(t *testing.T) {
	pool := testutil.DB(t)
	ctx := context.Background()
	computers := []directory.Computer{
		{Name: "PC1", DN: "CN=PC1,OU=Clients,DC=corp,DC=example", OS: "Windows 11 Pro", Enabled: true},
		{Name: "PC1$", FQDN: "pc1.corp.example", Enabled: true}, // the same machine twice
		{Name: "SRV2", FQDN: "srv2.corp.example", Enabled: false},
	}
	d := &jobs.DirectorySync{Pool: pool, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Fetch: func(directory.LDAPConfig) ([]directory.Computer, error) { return computers, nil }}
	if err := d.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if n := count(t, pool, `SELECT count(*) FROM assets WHERE dir_source = 'ldap' AND last_scan_at IS NULL`); n != 2 {
		t.Fatalf("%d directory machines, want 2", n)
	}
	if n := count(t, pool, `SELECT count(*) FROM assets WHERE fqdn = 'pc1.corp.example' AND domain = 'corp.example' AND os = 'Windows 11 Pro'`); n != 1 {
		t.Fatal("PC1 is not stored with its FQDN, domain and OS")
	}
	if err := d.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if n := count(t, pool, `SELECT count(*) FROM assets`); n != 2 {
		t.Fatalf("a second import duplicated machines: %d", n)
	}
	d.Fetch = func(directory.LDAPConfig) ([]directory.Computer, error) { return nil, nil }
	if err := d.Run(ctx); err == nil {
		t.Fatal("an empty directory should be an error")
	}
}
