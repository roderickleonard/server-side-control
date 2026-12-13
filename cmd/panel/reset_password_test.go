package main

import (
	"bufio"
	"context"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/kaganyegin/server-side-control/internal/domain"
)

type fakeAdminStore struct {
	hashes     map[string]string
	totpOff    []string
	audits     []domain.AuditLog
	setErr     error
	disableErr error
}

func (f *fakeAdminStore) SetPanelUserPasswordHash(_ context.Context, username string, hash string) error {
	if f.setErr != nil {
		return f.setErr
	}
	if f.hashes == nil {
		f.hashes = map[string]string{}
	}
	f.hashes[username] = hash
	return nil
}

func (f *fakeAdminStore) DisablePanelUserTOTP(_ context.Context, username string) error {
	if f.disableErr != nil {
		return f.disableErr
	}
	f.totpOff = append(f.totpOff, username)
	return nil
}

func (f *fakeAdminStore) CreateAuditLog(_ context.Context, entry domain.AuditLog) error {
	f.audits = append(f.audits, entry)
	return nil
}

const strongPassword = "correct-horse-42"

func TestResetAdminPasswordStoresHash(t *testing.T) {
	store := &fakeAdminStore{}
	if err := resetAdminPassword(context.Background(), store, " admin ", strongPassword, false); err != nil {
		t.Fatalf("reset: %v", err)
	}
	hash := store.hashes["admin"]
	if hash == "" || hash == strongPassword {
		t.Fatalf("expected a bcrypt hash, got %q", hash)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(strongPassword)); err != nil {
		t.Fatalf("stored hash does not match the password: %v", err)
	}
	if len(store.totpOff) != 0 {
		t.Fatalf("2FA must stay on without --disable-2fa, got %v", store.totpOff)
	}
	if len(store.audits) != 1 || store.audits[0].Action != "panel.password.reset" || strings.Contains(store.audits[0].Metadata, strongPassword) {
		t.Fatalf("unexpected audit entries: %+v", store.audits)
	}
}

func TestResetAdminPasswordCanDisable2FA(t *testing.T) {
	store := &fakeAdminStore{}
	if err := resetAdminPassword(context.Background(), store, "admin", strongPassword, true); err != nil {
		t.Fatalf("reset: %v", err)
	}
	if len(store.totpOff) != 1 || store.totpOff[0] != "admin" {
		t.Fatalf("expected 2FA to be turned off for admin, got %v", store.totpOff)
	}
}

func TestResetAdminPasswordRejectsBadInput(t *testing.T) {
	cases := map[string]struct {
		username string
		password string
		store    *fakeAdminStore
	}{
		"weak password":  {"admin", "short", &fakeAdminStore{}},
		"empty username": {"  ", strongPassword, &fakeAdminStore{}},
		"store failure":  {"admin", strongPassword, &fakeAdminStore{setErr: errors.New("db down")}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if err := resetAdminPassword(context.Background(), tc.store, tc.username, tc.password, false); err == nil {
				t.Fatal("expected an error")
			}
			if len(tc.store.hashes) != 0 || len(tc.store.audits) != 0 {
				t.Fatalf("nothing may be saved on failure: %+v", tc.store)
			}
		})
	}
}

func TestReadNewAdminPassword(t *testing.T) {
	prompt := func(input string) passwordPrompt {
		return linePasswordPrompt(bufio.NewReader(strings.NewReader(input)))
	}
	got, err := readNewAdminPassword(prompt(strongPassword + "\r\n" + strongPassword))
	if err != nil || got != strongPassword {
		t.Fatalf("expected %q, got %q (%v)", strongPassword, got, err)
	}
	if _, err := readNewAdminPassword(prompt(strongPassword + "\nsomething-else-99\n")); err == nil || !strings.Contains(err.Error(), "do not match") {
		t.Fatalf("expected a mismatch error, got %v", err)
	}
	if _, err := readNewAdminPassword(prompt("weak\nweak\n")); err == nil || !strings.Contains(err.Error(), "too weak") {
		t.Fatalf("expected a weak-password error, got %v", err)
	}
	if _, err := readNewAdminPassword(prompt("")); err == nil {
		t.Fatal("expected an error on empty input")
	}
}
