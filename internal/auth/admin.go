package auth

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"
)

// PasswordHashLookup returns the stored panel password hash for a user, or ""
// when none has been set.
type PasswordHashLookup func(ctx context.Context, username string) (string, error)

// AdminAuthenticator signs in the panel's admin account. Until the admin sets
// a password from Settings it accepts the installer password from panel.env;
// once a hash is stored, only that hash is accepted.
type AdminAuthenticator struct {
	username    string
	envPassword string
	lookup      PasswordHashLookup
}

func NewAdminAuthenticator(username string, envPassword string, lookup PasswordHashLookup) *AdminAuthenticator {
	return &AdminAuthenticator{username: strings.TrimSpace(username), envPassword: envPassword, lookup: lookup}
}

func (a *AdminAuthenticator) Username() string {
	if a == nil {
		return ""
	}
	return a.username
}

func (a *AdminAuthenticator) Authenticate(ctx context.Context, username string, password string) (*Identity, error) {
	if a == nil || a.username == "" {
		return nil, ErrInvalidCredentials
	}
	if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(username)), []byte(a.username)) != 1 {
		return nil, ErrInvalidCredentials
	}
	storedHash := ""
	if a.lookup != nil {
		hash, err := a.lookup(ctx, a.username)
		if err != nil {
			return nil, fmt.Errorf("load admin password: %w", err)
		}
		storedHash = strings.TrimSpace(hash)
	}
	if storedHash != "" {
		if bcrypt.CompareHashAndPassword([]byte(storedHash), []byte(password)) != nil {
			return nil, ErrInvalidCredentials
		}
		return &Identity{Username: a.username, DisplayName: a.username, AuthProvider: "panel"}, nil
	}
	if a.envPassword == "" || subtle.ConstantTimeCompare([]byte(password), []byte(a.envPassword)) != 1 {
		return nil, ErrInvalidCredentials
	}
	return &Identity{Username: a.username, DisplayName: a.username, AuthProvider: "bootstrap"}, nil
}

var ErrWeakPassword = errors.New("password must be 12-72 characters and mix letters with numbers or symbols")

// HashPanelPassword validates a new admin password and returns its bcrypt hash.
func HashPanelPassword(password string) (string, error) {
	if err := ValidatePanelPassword(password); err != nil {
		return "", err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), 12)
	if err != nil {
		return "", fmt.Errorf("hash password: %w", err)
	}
	return string(hash), nil
}

// ValidatePanelPassword enforces a minimum strength. bcrypt ignores bytes past
// 72, so longer passwords are rejected instead of silently truncated.
func ValidatePanelPassword(password string) error {
	if utf8.RuneCountInString(password) < 12 || len(password) > 72 {
		return ErrWeakPassword
	}
	hasLetter, hasOther := false, false
	for _, r := range password {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
			hasLetter = true
		case r == ' ' || r == '\t':
		default:
			hasOther = true
		}
	}
	if !hasLetter || !hasOther {
		return ErrWeakPassword
	}
	return nil
}
