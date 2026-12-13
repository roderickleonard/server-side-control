package auth

import (
	"context"
	"errors"
	"testing"
)

func TestAdminAuthenticatorUsesEnvPasswordUntilHashIsSet(t *testing.T) {
	authenticator := NewAdminAuthenticator("admin", "env-secret", func(context.Context, string) (string, error) { return "", nil })
	identity, err := authenticator.Authenticate(context.Background(), "admin", "env-secret")
	if err != nil || identity.AuthProvider != "bootstrap" {
		t.Fatalf("expected env password to work, got %v %v", identity, err)
	}
	if _, err := authenticator.Authenticate(context.Background(), "admin", "wrong"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected invalid credentials, got %v", err)
	}
	if _, err := authenticator.Authenticate(context.Background(), "someone", "env-secret"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected other usernames to be rejected, got %v", err)
	}
}

func TestAdminAuthenticatorStoredHashReplacesEnvPassword(t *testing.T) {
	hash, err := HashPanelPassword("new-Password-42")
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	authenticator := NewAdminAuthenticator("admin", "env-secret", func(context.Context, string) (string, error) { return hash, nil })
	identity, err := authenticator.Authenticate(context.Background(), "admin", "new-Password-42")
	if err != nil || identity.AuthProvider != "panel" {
		t.Fatalf("expected stored password to work, got %v %v", identity, err)
	}
	if _, err := authenticator.Authenticate(context.Background(), "admin", "env-secret"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected env password to stop working once a hash is stored, got %v", err)
	}
}

func TestAdminAuthenticatorLookupFailureDoesNotFallBack(t *testing.T) {
	authenticator := NewAdminAuthenticator("admin", "env-secret", func(context.Context, string) (string, error) {
		return "", errors.New("db down")
	})
	if _, err := authenticator.Authenticate(context.Background(), "admin", "env-secret"); err == nil || errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected the lookup error to surface, got %v", err)
	}
}

func TestValidatePanelPassword(t *testing.T) {
	cases := map[string]bool{
		"short1!":                    false,
		"onlylettershere":            false,
		"123456789012":               false,
		"letters-and-1234":           true,
		"Çok güçlü bir parola 2026!": true,
	}
	for password, ok := range cases {
		if err := ValidatePanelPassword(password); (err == nil) != ok {
			t.Fatalf("%q: expected ok=%v, got %v", password, ok, err)
		}
	}
	long := make([]byte, 73)
	for i := range long {
		long[i] = 'a'
	}
	long[0] = '1'
	if ValidatePanelPassword(string(long)) == nil {
		t.Fatal("expected passwords over 72 bytes to be rejected")
	}
}
