package auth

import (
	"context"
	"errors"
	"testing"
)

type countingAuthenticator struct{ calls int }

func (c *countingAuthenticator) Authenticate(_ context.Context, username string, _ string) (*Identity, error) {
	c.calls++
	return &Identity{Username: username, AuthProvider: "pam"}, nil
}

func TestPanelAccessDefaultsToAdminOnly(t *testing.T) {
	access := NewPanelAccess("admin", nil)
	cases := []struct {
		identity Identity
		want     bool
	}{
		{Identity{Username: "admin", AuthProvider: "panel"}, true},
		{Identity{Username: "admin", AuthProvider: "bootstrap"}, true},
		{Identity{Username: "admin", AuthProvider: "passkey"}, true},
		{Identity{Username: "admin", AuthProvider: "pam"}, false},
		{Identity{Username: "meetly", AuthProvider: "pam"}, false},
		{Identity{Username: "meetly", AuthProvider: "passkey"}, false},
		{Identity{Username: "meetly", AuthProvider: "panel"}, false},
	}
	for _, tc := range cases {
		if got := access.Allows(tc.identity); got != tc.want {
			t.Errorf("%+v: got %v, want %v", tc.identity, got, tc.want)
		}
	}
	var none *PanelAccess
	if none.Allows(Identity{Username: "admin", AuthProvider: "panel"}) || none.PAMAllowed("admin") {
		t.Fatal("a missing access list allows nobody")
	}
}

func TestPanelAccessAllowlist(t *testing.T) {
	access := NewPanelAccess("admin", []string{" deploy ", "admin", ""})
	if !access.Allows(Identity{Username: "deploy", AuthProvider: "pam"}) || !access.Allows(Identity{Username: "deploy", AuthProvider: "passkey"}) {
		t.Fatal("a listed Linux account may sign in with its password or passkey")
	}
	if access.IsAdmin(Identity{Username: "deploy", AuthProvider: "pam"}) {
		t.Fatal("a listed Linux account is still not the admin")
	}
	if access.PAMAllowed("admin") || access.Allows(Identity{Username: "admin", AuthProvider: "pam"}) {
		t.Fatal("the admin name must never be a PAM login")
	}
}

func TestAllowlistAuthenticatorSkipsUnlistedAccounts(t *testing.T) {
	inner := &countingAuthenticator{}
	authenticator := NewAllowlistAuthenticator(inner, NewPanelAccess("admin", []string{"deploy"}))
	if _, err := authenticator.Authenticate(context.Background(), "meetly", "secret"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("an unlisted account must be refused, got %v", err)
	}
	if inner.calls != 0 {
		t.Fatal("an unlisted account must not reach PAM")
	}
	identity, err := authenticator.Authenticate(context.Background(), "deploy", "secret")
	if err != nil || identity.Username != "deploy" || inner.calls != 1 {
		t.Fatalf("a listed account goes to PAM: %+v %v", identity, err)
	}
}
