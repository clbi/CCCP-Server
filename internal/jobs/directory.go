package jobs

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/clbi/CCCP-Server/internal/directory"
)

// DirectorySync reads the computer accounts from Active Directory (inventory mode).
type DirectorySync struct {
	Pool  *pgxpool.Pool
	Log   *slog.Logger
	LDAP  directory.LDAPConfig
	Fetch func(directory.LDAPConfig) ([]directory.Computer, error) // defaults to directory.FetchLDAP
}

// Run is the job function.
func (d *DirectorySync) Run(ctx context.Context) error {
	fetch := d.Fetch
	if fetch == nil {
		fetch = directory.FetchLDAP
	}
	computers, err := fetch(d.LDAP)
	if err != nil {
		return err
	}
	if len(computers) == 0 {
		// Most likely a wrong base DN or filter; keep the machines as they are rather than mark them all gone.
		return errors.New("the directory returned no computers: check CCCP_LDAP_BASE_DN and CCCP_LDAP_FILTER")
	}
	created, err := directory.Store(ctx, d.Pool, "ldap", computers, time.Now())
	if err != nil {
		return err
	}
	d.Log.Info("directory import", "computers", len(computers), "new", created)
	return nil
}
