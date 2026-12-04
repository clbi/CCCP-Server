package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/clbi/CCCP-Server/internal/db"
	"github.com/clbi/CCCP-Server/internal/jobs"
	"github.com/clbi/CCCP-Server/internal/vuln"
)

const bundleUsage = `usage:
  cccp-server vuln-bundle create <file>   download the vulnerability data (needs internet access)
  cccp-server vuln-bundle import <file>   import a bundle (needs CCCP_DATABASE_URL and CCCP_DATA_DIR)`

func vulnBundle(args []string) error {
	if len(args) == 2 {
		switch args[0] {
		case "create":
			return createBundle(args[1])
		case "import":
			return importBundle(args[1])
		}
	}
	fmt.Fprintln(os.Stderr, bundleUsage)
	os.Exit(2)
	return nil
}

func createBundle(path string) error {
	months := 24
	if v := os.Getenv("CCCP_MSRC_MONTHS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return fmt.Errorf("CCCP_MSRC_MONTHS: %q is not a whole number", v)
		}
		months = n
	}
	tmp, err := os.MkdirTemp("", "cccp-bundle-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)

	fmt.Println("downloading the Grype vulnerability database (with CISA KEV and EPSS)...")
	g := &vuln.Grype{Dir: tmp}
	if _, err := g.Update(); err != nil {
		return err
	}
	fmt.Printf("downloading %d months of Microsoft security updates...\n", months)
	ctx := context.Background()
	fixes, month, err := vuln.FetchMSRC(ctx, &http.Client{Timeout: 10 * time.Minute}, months)
	if err != nil {
		return err
	}
	out, err := os.CreateTemp(filepath.Dir(path), ".cccp-bundle-*")
	if err != nil {
		return err
	}
	defer os.Remove(out.Name())
	m := vuln.BundleManifest{Created: time.Now().UTC(), GrypeBuilt: g.Built(), MSRCMonth: month}
	if err := vuln.WriteBundle(out, m, g.DBFile(), fixes); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	if err := os.Rename(out.Name(), path); err != nil {
		return err
	}
	fmt.Printf("wrote %s: database built %s, Windows updates up to %s (%d fixes)\n", path, g.Built().Format(time.RFC3339), month, len(fixes))
	return nil
}

func importBundle(path string) error {
	url := os.Getenv("CCCP_DATABASE_URL")
	if url == "" {
		return errors.New("CCCP_DATABASE_URL is required")
	}
	dataDir := os.Getenv("CCCP_DATA_DIR")
	if dataDir == "" {
		dataDir = "/var/lib/cccp"
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(dataDir, ".bundle-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	b, err := vuln.ReadBundle(f, tmp)
	if err != nil {
		return err
	}
	ctx := context.Background()
	pool, err := db.Open(ctx, url)
	if err != nil {
		return err
	}
	defer pool.Close()

	g := &vuln.Grype{Dir: dataDir}
	if err := g.Import(b.DBFile); err != nil {
		return err
	}
	if err := jobs.RecordGrypeFeed(ctx, pool, g.Built(), nil); err != nil {
		return err
	}
	if err := jobs.StoreMSRC(ctx, pool, b.Fixes, b.Manifest.MSRCMonth); err != nil {
		return err
	}
	fmt.Printf("imported: database built %s, Windows updates up to %s (%d fixes). The server matches assets again within minutes.\n",
		g.Built().Format(time.RFC3339), b.Manifest.MSRCMonth, len(b.Fixes))
	return nil
}
