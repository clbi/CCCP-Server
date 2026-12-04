package auth

import (
	"encoding/json"
	"testing"
)

func TestMapRole(t *testing.T) {
	admins, readers := []string{"cccp-admins"}, []string{"cccp-readers", "it-staff"}
	cases := []struct {
		values []string
		want   string
	}{
		{[]string{"it-staff"}, RoleReader},
		{[]string{"IT-Staff", "CCCP-Admins"}, RoleAdmin},
		{[]string{"sales"}, ""},
		{nil, ""},
	}
	for _, c := range cases {
		if got := MapRole(c.values, admins, readers); got != c.want {
			t.Errorf("MapRole(%v) = %q, want %q", c.values, got, c.want)
		}
	}
}

func TestClaimValues(t *testing.T) {
	var claims map[string]any
	// Entra ID puts group object ids in "groups"; Keycloak puts realm roles in realm_access.roles.
	_ = json.Unmarshal([]byte(`{
		"groups": ["0b6f...-admins", "a1c2...-staff"],
		"realm_access": {"roles": ["cccp-admin", "offline_access"]},
		"role": "single"
	}`), &claims)
	if v, ok := claimValues(claims, "groups"); !ok || len(v) != 2 {
		t.Errorf("groups: %v %v", v, ok)
	}
	if v, ok := claimValues(claims, "realm_access.roles"); !ok || v[0] != "cccp-admin" {
		t.Errorf("realm_access.roles: %v %v", v, ok)
	}
	if v, ok := claimValues(claims, "role"); !ok || len(v) != 1 {
		t.Errorf("single string: %v %v", v, ok)
	}
	if _, ok := claimValues(claims, "roles"); ok {
		t.Error("missing claim reported as found")
	}
}

func TestSafeNext(t *testing.T) {
	for in, want := range map[string]string{
		"/assets/3?tab=sbom":    "/assets/3?tab=sbom",
		"":                      "/",
		"https://evil.example/": "/",
		"//evil.example/":       "/",
		"/\\evil.example":       "/",
	} {
		if got := safeNext(in); got != want {
			t.Errorf("safeNext(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFailureLimiter(t *testing.T) {
	l := newFailureLimiter(3, 60_000_000_000)
	for i := 0; i < 3; i++ {
		if l.blocked("1.2.3.4") {
			t.Fatalf("blocked after %d failures", i)
		}
		l.fail("1.2.3.4")
	}
	if !l.blocked("1.2.3.4") || l.blocked("5.6.7.8") {
		t.Fatal("limiter does not block the right address")
	}
	l.reset("1.2.3.4")
	if l.blocked("1.2.3.4") {
		t.Fatal("reset did not unblock")
	}
}
