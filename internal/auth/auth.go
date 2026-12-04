// Package auth signs people in to the web interface: OIDC (Entra ID, Keycloak, any OpenID provider) and a
// local admin account as the fallback. Sessions are stored in Postgres.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/clbi/CCCP-Server/internal/config"
	"github.com/clbi/CCCP-Server/internal/db"
)

// Roles. Admins can change things; readers can only look.
const (
	RoleAdmin  = "admin"
	RoleReader = "reader"
)

const sessionCookie = "cccp_session"

// User is the signed-in person.
type User struct {
	Subject string
	Name    string
	Role    string
}

// IsAdmin reports whether the user may change things.
func (u *User) IsAdmin() bool { return u != nil && u.Role == RoleAdmin }

type ctxKey struct{}

// UserFrom returns the signed-in user, or nil.
func UserFrom(ctx context.Context) *User {
	u, _ := ctx.Value(ctxKey{}).(*User)
	return u
}

// WithUser returns a context carrying u (for tests and handlers).
func WithUser(ctx context.Context, u *User) context.Context {
	return context.WithValue(ctx, ctxKey{}, u)
}

// Auth holds the sign-in configuration and handlers.
type Auth struct {
	Pool *pgxpool.Pool
	Cfg  config.Config
	Log  *slog.Logger

	oidc    *oidcClient
	limiter *failureLimiter
}

// New sets up sign-in. When OIDC is configured the provider's discovery document is fetched now, so a wrong
// issuer URL is reported at start-up.
func New(ctx context.Context, pool *pgxpool.Pool, cfg config.Config, log *slog.Logger) (*Auth, error) {
	a := &Auth{Pool: pool, Cfg: cfg, Log: log, limiter: newFailureLimiter(5, 15*time.Minute)}
	if cfg.OIDC.Enabled() {
		c, err := newOIDCClient(ctx, cfg)
		if err != nil {
			return nil, err
		}
		a.oidc = c
	}
	return a, nil
}

// OIDCEnabled and LocalEnabled tell the login page which options to show.
func (a *Auth) OIDCEnabled() bool  { return a.oidc != nil }
func (a *Auth) LocalEnabled() bool { return a.Cfg.AdminPassword != "" }

// Register adds the sign-in routes to mux.
func (a *Auth) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /login/local", a.loginLocal)
	mux.HandleFunc("GET /login/oidc", a.loginOIDC)
	mux.HandleFunc("GET /auth/callback", a.callback)
	mux.HandleFunc("POST /logout", a.logout)
}

// Middleware loads the session, if any, into the request context.
func (a *Auth) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie(sessionCookie); err == nil && c.Value != "" {
			s, err := db.New(a.Pool).GetSession(r.Context(), hashToken(c.Value))
			if err == nil {
				r = r.WithContext(WithUser(r.Context(), &User{Subject: s.Subject, Name: s.Name, Role: s.Role}))
			} else if !errors.Is(err, pgx.ErrNoRows) {
				a.Log.Error("session lookup failed", "err", err)
			}
		}
		next.ServeHTTP(w, r)
	})
}

// RequireUser sends people who are not signed in to the login page.
func RequireUser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if UserFrom(r.Context()) == nil {
			http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// RequireAdmin refuses everyone but admins.
func RequireAdmin(next http.Handler) http.Handler {
	return RequireUser(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !UserFrom(r.Context()).IsAdmin() {
			http.Error(w, "Only administrators can do this.", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	}))
}

func (a *Auth) loginLocal(w http.ResponseWriter, r *http.Request) {
	next := safeNext(r.FormValue("next"))
	if !a.LocalEnabled() {
		http.Redirect(w, r, "/login?error=local_disabled", http.StatusSeeOther)
		return
	}
	ip := clientIP(r)
	if a.limiter.blocked(ip) {
		http.Redirect(w, r, "/login?error=too_many&next="+url.QueryEscape(next), http.StatusSeeOther)
		return
	}
	userOK := subtle.ConstantTimeCompare([]byte(r.FormValue("username")), []byte(a.Cfg.AdminUser)) == 1
	passOK := subtle.ConstantTimeCompare(sha(r.FormValue("password")), sha(a.Cfg.AdminPassword)) == 1
	if !userOK || !passOK {
		a.limiter.fail(ip)
		a.Log.Warn("local sign-in failed", "ip", ip)
		http.Redirect(w, r, "/login?error=bad_credentials&next="+url.QueryEscape(next), http.StatusSeeOther)
		return
	}
	a.limiter.reset(ip)
	if err := a.startSession(w, r, &User{Subject: "local:" + a.Cfg.AdminUser, Name: a.Cfg.AdminUser, Role: RoleAdmin}); err != nil {
		a.Log.Error("create session", "err", err)
		http.Error(w, "Could not sign in.", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (a *Auth) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		_ = db.New(a.Pool).DeleteSession(r.Context(), hashToken(c.Value))
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: a.Cfg.SecureCookies, SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (a *Auth) startSession(w http.ResponseWriter, r *http.Request, u *User) error {
	tok := randomToken()
	q := db.New(a.Pool)
	if err := q.CreateSession(r.Context(), db.CreateSessionParams{
		TokenHash: hashToken(tok), Subject: u.Subject, Name: u.Name, Role: u.Role, ExpiresAt: time.Now().Add(a.Cfg.SessionTTL),
	}); err != nil {
		return err
	}
	_ = q.AddAudit(r.Context(), db.AddAuditParams{Actor: u.Subject, Action: "user.signed_in", Detail: u.Role + " from " + clientIP(r)})
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: tok, Path: "/", HttpOnly: true, Secure: a.Cfg.SecureCookies,
		SameSite: http.SameSiteLaxMode, MaxAge: int(a.Cfg.SessionTTL.Seconds()),
	})
	return nil
}

// safeNext only allows redirects to paths on this server.
func safeNext(next string) string {
	if next == "" || !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.HasPrefix(next, "/\\") {
		return "/"
	}
	return next
}

func randomToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func hashToken(t string) []byte { return sha(t) }

func sha(s string) []byte {
	h := sha256.Sum256([]byte(s))
	return h[:]
}

func clientIP(r *http.Request) string {
	if i := strings.LastIndexByte(r.RemoteAddr, ':'); i > 0 {
		return r.RemoteAddr[:i]
	}
	return r.RemoteAddr
}

// failureLimiter blocks an address after too many failed local sign-ins.
type failureLimiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	fails  map[string][]time.Time
}

func newFailureLimiter(max int, window time.Duration) *failureLimiter {
	return &failureLimiter{max: max, window: window, fails: map[string][]time.Time{}}
}

func (l *failureLimiter) recent(ip string) []time.Time {
	cut := time.Now().Add(-l.window)
	kept := l.fails[ip][:0]
	for _, t := range l.fails[ip] {
		if t.After(cut) {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		delete(l.fails, ip)
		return nil
	}
	l.fails[ip] = kept
	return kept
}

func (l *failureLimiter) blocked(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.recent(ip)) >= l.max
}

func (l *failureLimiter) fail(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.fails[ip] = append(l.recent(ip), time.Now())
}

func (l *failureLimiter) reset(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.fails, ip)
}
