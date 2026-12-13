package auth

import (
	"context"
	"strings"
)

// PanelAccess decides who may use the panel. Every panel action runs through
// the root helper, so a Linux account that can sign in can change the whole
// server. Only the panel admin is allowed by default; Linux accounts sign in
// through PAM only when listed in PANEL_PAM_ALLOWED_USERS.
type PanelAccess struct {
	adminUsername string
	pamUsers      map[string]bool
}

func NewPanelAccess(adminUsername string, pamAllowed []string) *PanelAccess {
	access := &PanelAccess{adminUsername: strings.TrimSpace(adminUsername), pamUsers: map[string]bool{}}
	for _, name := range pamAllowed {
		name = strings.TrimSpace(name)
		// The admin name is never a PAM login: a Linux account with the same
		// name would otherwise share the admin's passkeys and 2FA settings.
		if name != "" && name != access.adminUsername {
			access.pamUsers[name] = true
		}
	}
	return access
}

// PAMAllowed reports whether a Linux account may sign in through PAM.
func (p *PanelAccess) PAMAllowed(username string) bool {
	if p == nil {
		return false
	}
	return p.pamUsers[strings.TrimSpace(username)]
}

// IsAdmin reports whether the identity is the panel admin account.
func (p *PanelAccess) IsAdmin(identity Identity) bool {
	if p == nil || p.adminUsername == "" {
		return false
	}
	return identity.Username == p.adminUsername && identity.AuthProvider != "pam"
}

// Allows reports whether a signed-in identity may still use the panel. It is
// checked on every request, so taking a user off the list ends their sessions
// and passkey sign-ins too.
func (p *PanelAccess) Allows(identity Identity) bool {
	if p.IsAdmin(identity) {
		return true
	}
	switch identity.AuthProvider {
	case "pam", "passkey":
		return p.PAMAllowed(identity.Username)
	}
	return false
}

// AllowlistAuthenticator only passes PAM sign-ins of listed accounts, so a
// refused account does not even reach the PAM stack.
type AllowlistAuthenticator struct {
	inner  Authenticator
	access *PanelAccess
}

func NewAllowlistAuthenticator(inner Authenticator, access *PanelAccess) *AllowlistAuthenticator {
	return &AllowlistAuthenticator{inner: inner, access: access}
}

func (a *AllowlistAuthenticator) Authenticate(ctx context.Context, username string, password string) (*Identity, error) {
	if !a.access.PAMAllowed(username) {
		return nil, ErrInvalidCredentials
	}
	return a.inner.Authenticate(ctx, username, password)
}
