// Package server wires the HTTP handlers, sign-in and background jobs together.
package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/clbi/CCCP-Server/internal/alerts"
	"github.com/clbi/CCCP-Server/internal/api"
	"github.com/clbi/CCCP-Server/internal/auth"
	"github.com/clbi/CCCP-Server/internal/config"
	"github.com/clbi/CCCP-Server/internal/directory"
	"github.com/clbi/CCCP-Server/internal/fileimport"
	"github.com/clbi/CCCP-Server/internal/ingest"
	"github.com/clbi/CCCP-Server/internal/jobs"
	"github.com/clbi/CCCP-Server/internal/vuln"
	"github.com/clbi/CCCP-Server/internal/web"
)

// Server is a configured CCCP server.
type Server struct {
	Cfg     config.Config
	Pool    *pgxpool.Pool
	Log     *slog.Logger
	Auth    *auth.Auth
	Store   *ingest.Store
	Grype   *vuln.Grype
	Alerts  *alerts.Notifier
	Handler http.Handler
}

// New builds the server. It does not start listening or start jobs.
func New(ctx context.Context, cfg config.Config, pool *pgxpool.Pool, log *slog.Logger) (*Server, error) {
	a, err := auth.New(ctx, pool, cfg, log)
	if err != nil {
		return nil, err
	}
	s := &Server{Cfg: cfg, Pool: pool, Log: log, Auth: a, Store: &ingest.Store{Pool: pool}, Grype: &vuln.Grype{Dir: cfg.DataDir}}
	if err := s.Grype.Load(); errors.Is(err, vuln.ErrNoDatabase) {
		if cfg.VulnOffline {
			log.Warn("no vulnerability database yet: import an offline bundle with \"cccp-server vuln-bundle import\"")
		}
	} else if err != nil {
		log.Error("vulnerability database could not be opened; it is downloaded again on the next update", "err", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := pool.Ping(ctx); err != nil {
			http.Error(w, "database unavailable", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	})
	(&api.API{Pool: pool, Store: s.Store, EnrollmentToken: cfg.EnrollmentToken, MaxUploadBytes: cfg.MaxUploadBytes, Log: log}).Register(mux)
	a.Register(mux)
	s.Alerts = &alerts.Notifier{Pool: pool, Log: log, BaseURL: cfg.BaseURL, Client: &http.Client{Timeout: 30 * time.Second}}
	(&web.Web{Pool: pool, Auth: a, Log: log, AnsibleToken: cfg.AnsibleToken, Inventory: cfg.InventoryMode,
		LDAPEnabled: cfg.LDAP.URL != "", SilentDays: cfg.SilentDays, Alerts: s.Alerts}).Register(mux)

	// Browser form posts from other sites are refused (Sec-Fetch-Site / Origin checks). Machine clients send
	// neither header and are not affected.
	cop := http.NewCrossOriginProtection()
	s.Handler = securityHeaders(cop.Handler(a.Middleware(mux)))
	return s, nil
}

// StartJobs starts the background jobs.
func (s *Server) StartJobs(ctx context.Context) {
	r := &jobs.Runner{Pool: s.Pool, Log: s.Log}
	list := []jobs.Job{{
		Name: "retention", LockID: 7301, Interval: 6 * time.Hour,
		Run: (&jobs.Retention{Pool: s.Pool, Log: s.Log, ScanRetention: s.Cfg.ScanRetention, RawRetention: s.Cfg.RawRetention}).Run,
	}, {
		Name: "history", LockID: 7303, Interval: 15 * time.Minute,
		Run: (&jobs.History{Pool: s.Pool, Log: s.Log, Retention: s.Cfg.AggregateRetention}).Run,
	}, {
		Name: "priority", LockID: 7306, Interval: s.Cfg.VulnMatchInterval,
		Run: (&jobs.Priority{Pool: s.Pool, Log: s.Log}).Run,
	}, {
		Name: "vuln-match", LockID: 7305, Interval: s.Cfg.VulnMatchInterval,
		Run: (&jobs.VulnMatch{Pool: s.Pool, Log: s.Log, Grype: s.Grype, Reload: s.Grype.ReloadIfChanged}).Run,
	}}
	list = append(list, jobs.Job{Name: "alerts", LockID: 7307, Interval: 10 * time.Minute, Run: s.Alerts.Run})
	if s.Cfg.InventoryMode && s.Cfg.LDAP.URL != "" {
		l := s.Cfg.LDAP
		d := &jobs.DirectorySync{Pool: s.Pool, Log: s.Log, LDAP: directory.LDAPConfig{
			URL: l.URL, BindDN: l.BindDN, Password: l.Password, BaseDN: l.BaseDN, Filter: l.Filter, StartTLS: l.StartTLS, CAFile: l.CAFile,
		}}
		list = append(list, jobs.Job{Name: "directory", LockID: 7308, Interval: l.Interval, Run: d.Run})
	}
	if !s.Cfg.VulnOffline {
		feeds := &jobs.VulnFeeds{
			Pool: s.Pool, Log: s.Log, Grype: s.Grype, HTTP: &http.Client{Timeout: 10 * time.Minute}, MSRCMonths: s.Cfg.MSRCMonths,
		}
		list = append(list, jobs.Job{Name: "vuln-feeds", LockID: 7304, Interval: s.Cfg.VulnUpdateInterval, Run: feeds.Run})
	}
	if s.Cfg.ImportDir != "" {
		im := &fileimport.Importer{Dir: s.Cfg.ImportDir, Pool: s.Pool, Store: s.Store, Log: s.Log, MaxSize: s.Cfg.MaxUploadBytes, MinAge: 30 * time.Second}
		list = append(list, jobs.Job{Name: "file-import", LockID: 7302, Interval: s.Cfg.ImportInterval, Run: im.Run})
	}
	r.Start(ctx, list...)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}
