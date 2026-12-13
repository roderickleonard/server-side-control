package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/kaganyegin/server-side-control/internal/auth"
)

func passwordChangeRequest(values url.Values) *http.Request {
	r := httptest.NewRequest("POST", "/settings", strings.NewReader(values.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return r
}

func TestChangeCurrentUserPasswordAdminNeedsNoCurrentPassword(t *testing.T) {
	app := &App{adminAuth: auth.NewAdminAuthenticator("admin", "env-secret-123", nil)}
	identity := auth.Identity{Username: "admin"}

	// No current_password: the admin path goes straight to saving, which
	// fails here only because the test app has no database.
	message, ok := app.changeCurrentUserPassword(passwordChangeRequest(url.Values{
		"new_password":     {"brand-new-pass-42"},
		"confirm_password": {"brand-new-pass-42"},
	}), identity)
	if ok || !strings.Contains(message, "database is required") {
		t.Fatalf("admin change must not ask for the current password, got %q", message)
	}

	message, ok = app.changeCurrentUserPassword(passwordChangeRequest(url.Values{
		"new_password":     {"brand-new-pass-42"},
		"confirm_password": {"different-pass-42"},
	}), identity)
	if ok || !strings.Contains(message, "do not match") {
		t.Fatalf("expected a mismatch error, got %q", message)
	}

	message, ok = app.changeCurrentUserPassword(passwordChangeRequest(url.Values{
		"new_password":     {"weak"},
		"confirm_password": {"weak"},
	}), identity)
	if ok || !strings.Contains(message, "too weak") {
		t.Fatalf("expected a weak-password error, got %q", message)
	}
}

func TestChangeCurrentUserPasswordLinuxUserNeedsCurrentPassword(t *testing.T) {
	app := &App{adminAuth: auth.NewAdminAuthenticator("admin", "env-secret-123", nil)}
	message, ok := app.changeCurrentUserPassword(passwordChangeRequest(url.Values{
		"new_password":     {"brand-new-pass-42"},
		"confirm_password": {"brand-new-pass-42"},
	}), auth.Identity{Username: "deploy"})
	if ok || !strings.Contains(message, "current password") {
		t.Fatalf("a Linux account must confirm its current password, got %q", message)
	}
}
