// Command cccp-server is the central server for ComplianceCheckerCrossPlatform (WinCompliance).
//
//	cccp-server              start the server (configuration from CCCP_* environment variables)
//	cccp-server migrate      apply database migrations and exit
//	cccp-server healthcheck  exit 0 when the local server answers /healthz (for container health checks)
//	cccp-server version      print the version
//	cccp-server vuln-bundle create <file>   download the vulnerability data into an offline bundle
//	cccp-server vuln-bundle import <file>   import an offline bundle (isolated networks)
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/clbi/CCCP-Server/internal/config"
	"github.com/clbi/CCCP-Server/internal/db"
	"github.com/clbi/CCCP-Server/internal/server"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: logLevel()}))
	cmd := "serve"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	var err error
	switch cmd {
	case "serve":
		err = serve(log)
	case "migrate":
		err = migrate()
	case "healthcheck":
		err = healthcheck()
	case "version", "--version", "-v":
		fmt.Println(version)
	case "vuln-bundle":
		err = vulnBundle(os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q (serve, migrate, healthcheck, version, vuln-bundle)\n", cmd)
		os.Exit(2)
	}
	if err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func logLevel() slog.Level {
	var l slog.Level
	if err := l.UnmarshalText([]byte(os.Getenv("CCCP_LOG_LEVEL"))); err != nil {
		return slog.LevelInfo
	}
	return l
}

func serve(log *slog.Logger) error {
	cfg, err := config.FromEnv()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	srv, err := server.New(ctx, cfg, pool, log)
	if err != nil {
		return err
	}
	srv.StartJobs(ctx)

	hs := &http.Server{
		Addr: cfg.Listen, Handler: srv.Handler,
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 5 * time.Minute, WriteTimeout: 2 * time.Minute, IdleTimeout: 2 * time.Minute,
	}
	errc := make(chan error, 1)
	go func() { errc <- hs.ListenAndServe() }()
	log.Info("CCCP server started", "version", version, "listen", cfg.Listen, "base_url", cfg.BaseURL,
		"oidc", cfg.OIDC.Enabled(), "local_admin", cfg.AdminPassword != "", "enrollment", cfg.EnrollmentToken != "",
		"import_dir", cfg.ImportDir, "inventory", cfg.InventoryMode)
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	log.Info("shutting down")
	shutCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := hs.Shutdown(shutCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func migrate() error {
	url := os.Getenv("CCCP_DATABASE_URL")
	if url == "" {
		return errors.New("CCCP_DATABASE_URL is required")
	}
	pool, err := db.Open(context.Background(), url)
	if err != nil {
		return err
	}
	pool.Close()
	fmt.Println("database is up to date")
	return nil
}

func healthcheck() error {
	addr := os.Getenv("CCCP_LISTEN")
	if addr == "" {
		addr = ":8080"
	}
	if strings.HasPrefix(addr, ":") {
		addr = "127.0.0.1" + addr
	}
	c := &http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get("http://" + addr + "/healthz")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthz returned %s", resp.Status)
	}
	return nil
}
