package auth

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/clbi/CCCP-Server/internal/config"
)

const flowCookie = "cccp_oidc"

type oidcClient struct {
	cfg         config.OIDCConfig
	oauth       oauth2.Config
	verifier    *oidc.IDTokenVerifier
	accessCheck *oidc.IDTokenVerifier // for JWT access tokens (Keycloak puts realm roles there)
}

func newOIDCClient(ctx context.Context, cfg config.Config) (*oidcClient, error) {
	p, err := oidc.NewProvider(ctx, cfg.OIDC.Issuer)
	if err != nil {
		return nil, fmt.Errorf("OIDC provider %s: %w", cfg.OIDC.Issuer, err)
	}
	return &oidcClient{
		cfg: cfg.OIDC,
		oauth: oauth2.Config{
			ClientID: cfg.OIDC.ClientID, ClientSecret: cfg.OIDC.ClientSecret, Endpoint: p.Endpoint(),
			RedirectURL: cfg.BaseURL + "/auth/callback", Scopes: cfg.OIDC.Scopes,
		},
		verifier:    p.Verifier(&oidc.Config{ClientID: cfg.OIDC.ClientID}),
		accessCheck: p.Verifier(&oidc.Config{SkipClientIDCheck: true}),
	}, nil
}

// loginOIDC starts the authorization code flow with PKCE. State, nonce and verifier live in a short-lived
// HttpOnly cookie that the callback checks.
func (a *Auth) loginOIDC(w http.ResponseWriter, r *http.Request) {
	if a.oidc == nil {
		http.Redirect(w, r, "/login?error=oidc_disabled", http.StatusSeeOther)
		return
	}
	state, nonce, verifier := randomToken(), randomToken(), oauth2.GenerateVerifier()
	next := safeNext(r.URL.Query().Get("next"))
	http.SetCookie(w, &http.Cookie{
		Name: flowCookie, Value: url.Values{"s": {state}, "n": {nonce}, "v": {verifier}, "next": {next}}.Encode(),
		Path: "/auth/callback", MaxAge: 600, HttpOnly: true, Secure: a.Cfg.SecureCookies, SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, a.oidc.oauth.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)), http.StatusFound)
}

func (a *Auth) callback(w http.ResponseWriter, r *http.Request) {
	if a.oidc == nil {
		http.NotFound(w, r)
		return
	}
	fail := func(code, msg string, err error) {
		a.Log.Warn("OIDC sign-in failed", "reason", msg, "err", err)
		http.Redirect(w, r, "/login?error="+code, http.StatusSeeOther)
	}
	c, err := r.Cookie(flowCookie)
	if err != nil {
		fail("oidc_failed", "no flow cookie", err)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: flowCookie, Value: "", Path: "/auth/callback", MaxAge: -1, HttpOnly: true, Secure: a.Cfg.SecureCookies})
	flow, err := url.ParseQuery(c.Value)
	if err != nil || flow.Get("s") == "" || r.URL.Query().Get("state") != flow.Get("s") {
		fail("oidc_failed", "state mismatch", err)
		return
	}
	if e := r.URL.Query().Get("error"); e != "" {
		fail("oidc_failed", "provider error "+e+": "+r.URL.Query().Get("error_description"), nil)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	tok, err := a.oidc.oauth.Exchange(ctx, r.URL.Query().Get("code"), oauth2.VerifierOption(flow.Get("v")))
	if err != nil {
		fail("oidc_failed", "code exchange", err)
		return
	}
	rawID, _ := tok.Extra("id_token").(string)
	idt, err := a.oidc.verifier.Verify(ctx, rawID)
	if err != nil {
		fail("oidc_failed", "id token", err)
		return
	}
	if idt.Nonce != flow.Get("n") {
		fail("oidc_failed", "nonce mismatch", nil)
		return
	}
	var claims map[string]any
	if err := idt.Claims(&claims); err != nil {
		fail("oidc_failed", "claims", err)
		return
	}
	values, found := claimValues(claims, a.oidc.cfg.RoleClaim)
	if !found {
		// Keycloak puts realm and client roles in the access token by default, not the ID token.
		if at, err := a.oidc.accessCheck.Verify(ctx, tok.AccessToken); err == nil {
			var ac map[string]any
			if at.Claims(&ac) == nil {
				values, _ = claimValues(ac, a.oidc.cfg.RoleClaim)
			}
		}
	}
	role := MapRole(values, a.oidc.cfg.AdminValues, a.oidc.cfg.ReaderValues)
	name := firstString(claims, "name", "preferred_username", "email", "upn")
	if role == "" {
		a.Log.Warn("OIDC user has no CCCP role", "subject", idt.Subject, "name", name, "claim", a.oidc.cfg.RoleClaim, "values", values)
		http.Redirect(w, r, "/login?error=no_role", http.StatusSeeOther)
		return
	}
	if name == "" {
		name = idt.Subject
	}
	if err := a.startSession(w, r, &User{Subject: "oidc:" + idt.Subject, Name: name, Role: role}); err != nil {
		a.Log.Error("create session", "err", err)
		http.Error(w, "Could not sign in.", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, safeNext(flow.Get("next")), http.StatusSeeOther)
}

// MapRole picks the user's role from their group or role claim values. Admin wins over reader; no match
// means no access.
func MapRole(values, adminValues, readerValues []string) string {
	has := func(want []string) bool {
		return slices.ContainsFunc(values, func(v string) bool {
			return slices.ContainsFunc(want, func(w string) bool { return strings.EqualFold(v, w) })
		})
	}
	switch {
	case has(adminValues):
		return RoleAdmin
	case has(readerValues):
		return RoleReader
	}
	return ""
}

// claimValues reads a claim by dotted path (for example "realm_access.roles" in Keycloak) as a list of
// strings. found is false when the path does not exist.
func claimValues(claims map[string]any, path string) (values []string, found bool) {
	var cur any = claims
	for _, part := range strings.Split(path, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		if cur, ok = m[part]; !ok {
			return nil, false
		}
	}
	switch v := cur.(type) {
	case string:
		return []string{v}, true
	case []any:
		for _, x := range v {
			if s, ok := x.(string); ok {
				values = append(values, s)
			}
		}
		return values, true
	}
	return nil, true
}

func firstString(claims map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := claims[k].(string); ok && s != "" {
			return s
		}
	}
	return ""
}
