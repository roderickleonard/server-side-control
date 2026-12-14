package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kaganyegin/server-side-control/internal/auth"
	"github.com/kaganyegin/server-side-control/internal/system"
)

func contextAs(username string, provider string) context.Context {
	return auth.ContextWithIdentity(context.Background(), auth.Identity{Username: username, AuthProvider: provider})
}

func TestIsPanelAdmin(t *testing.T) {
	app := &App{adminAuth: auth.NewAdminAuthenticator("admin", "secret-env-123", nil)}
	cases := []struct {
		user, provider string
		want           bool
	}{
		{"admin", "panel", true},
		{"admin", "bootstrap", true},
		{"admin", "passkey", true},
		{"admin", "pam", false}, // a Linux account called admin is not the panel admin
		{"meetly", "pam", false},
		{"meetly", "passkey", false},
	}
	for _, tc := range cases {
		if got := app.isPanelAdmin(contextAs(tc.user, tc.provider)); got != tc.want {
			t.Errorf("%s via %s: got %v, want %v", tc.user, tc.provider, got, tc.want)
		}
	}
	if app.isPanelAdmin(context.Background()) {
		t.Error("an anonymous request is not the admin")
	}
}

func TestMaintenanceActionRequiresAdmin(t *testing.T) {
	app := &App{adminAuth: auth.NewAdminAuthenticator("admin", "secret-env-123", nil)}
	request := httptest.NewRequest(http.MethodPost, "/maintenance/action", strings.NewReader(`{"action":"reboot","mode":"soon"}`))
	request = request.WithContext(contextAs("meetly", "pam"))
	recorder := httptest.NewRecorder()
	app.handleMaintenanceAction(recorder, request)
	if recorder.Code != http.StatusForbidden || !strings.Contains(recorder.Body.String(), "panel admin") {
		t.Fatalf("a Linux account must not reboot the server: %d %s", recorder.Code, recorder.Body.String())
	}

	cancel := httptest.NewRequest(http.MethodPost, "/jobs/cancel", strings.NewReader(`{"id":"20261213-091500-1a2b3c4d"}`))
	cancel = cancel.WithContext(contextAs("meetly", "pam"))
	recorder = httptest.NewRecorder()
	app.handleJobCancel(recorder, cancel)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("a Linux account must not cancel jobs: %d", recorder.Code)
	}
}

func TestRunMaintenanceActionValidatesInput(t *testing.T) {
	app := &App{}
	ctx := contextAs("admin", "panel")
	cases := map[string]maintenanceActionRequest{
		"unknown update mode": {Action: "apply_updates", Mode: "dist-upgrade"},
		"bad exclusion":       {Action: "apply_updates", Mode: "all", Skip: []string{"mysql-;reboot"}},
		"bad reboot time":     {Action: "reboot", Mode: "at", At: "25:00"},
		"unknown reboot mode": {Action: "reboot", Mode: "halt"},
		"unknown action":      {Action: "rm_rf"},
	}
	for name, request := range cases {
		_, err := app.runMaintenanceAction(ctx, request)
		if err == nil || strings.Contains(err.Error(), "helper") {
			t.Errorf("%s: expected a validation error, got %v", name, err)
		}
	}
}

func TestJobLogRejectsBadIDs(t *testing.T) {
	app := &App{helper: nil}
	for _, id := range []string{"../../etc/passwd", "", "20261213"} {
		request := httptest.NewRequest(http.MethodGet, "/jobs/log?id="+id, nil)
		recorder := httptest.NewRecorder()
		app.handleJobLog(recorder, request)
		if recorder.Code != http.StatusBadRequest {
			t.Errorf("id %q must be refused as invalid, got %d", id, recorder.Code)
		}
	}
}

func TestMigrationEndpointsRequireAdmin(t *testing.T) {
	app := &App{adminAuth: auth.NewAdminAuthenticator("admin", "secret-env-123", nil)}
	ctx := contextAs("meetly", "pam")

	action := httptest.NewRequest(http.MethodPost, "/migration/action", strings.NewReader(`{"action":"start","host":"203.0.113.10","new_ip":"203.0.113.10","confirm":true}`)).WithContext(ctx)
	recorder := httptest.NewRecorder()
	app.handleMigrationAction(recorder, action)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("a Linux account must not start a migration: %d", recorder.Code)
	}

	inventory := httptest.NewRequest(http.MethodGet, "/migration/inventory", nil).WithContext(ctx)
	recorder = httptest.NewRecorder()
	app.handleMigrationInventory(recorder, inventory)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("a Linux account must not read the inventory: %d", recorder.Code)
	}
}

func TestRunMigrationActionValidatesInput(t *testing.T) {
	app := &App{}
	ctx := contextAs("admin", "panel")
	cases := map[string]migrationActionRequest{
		"host with shell characters":         {Action: "preflight", Host: "x;reboot"},
		"host that looks like an ssh option": {Action: "preflight", Host: "-oProxyCommand=id"},
		"bad user":                           {Action: "preflight", Host: "203.0.113.10", User: "root id"},
		"missing confirmation":               {Action: "start", Host: "203.0.113.10", NewIP: "203.0.113.10"},
		"ipv6 as new ip":                     {Action: "start", Host: "203.0.113.10", NewIP: "2001:db8::1", Confirm: true},
		"bad job id":                         {Action: "dns", JobID: "../../etc"},
		"unknown":                            {Action: "wipe"},
	}
	for name, request := range cases {
		_, err := app.runMigrationAction(ctx, request)
		if err == nil || strings.Contains(err.Error(), "helper") {
			t.Errorf("%s: expected a validation error, got %v", name, err)
		}
	}
}

func TestSessionMiddlewareEndsSessionsWithoutPanelAccess(t *testing.T) {
	sessions := auth.NewSessionManager(time.Hour)
	app := &App{adminAuth: auth.NewAdminAuthenticator("admin", "secret-env-123", nil), sessions: sessions}
	app.cfg.SessionCookieName = "ssc_session"
	reached := false
	handler := app.sessionMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached = true }))

	request := func(identity auth.Identity) (*httptest.ResponseRecorder, string) {
		session, err := sessions.Create(context.Background(), identity, "")
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodGet, "/sites", nil)
		r.AddCookie(&http.Cookie{Name: "ssc_session", Value: session.ID})
		recorder := httptest.NewRecorder()
		reached = false
		handler.ServeHTTP(recorder, r)
		return recorder, session.ID
	}

	if recorder, _ := request(auth.Identity{Username: "admin", AuthProvider: "passkey"}); !reached || recorder.Code != http.StatusOK {
		t.Fatalf("the admin keeps access: %d", recorder.Code)
	}
	recorder, id := request(auth.Identity{Username: "meetly", AuthProvider: "pam"})
	if reached || recorder.Code != http.StatusSeeOther || recorder.Header().Get("Location") != "/login" {
		t.Fatalf("an unlisted Linux account must be sent to /login: %d", recorder.Code)
	}
	if _, err := sessions.Get(context.Background(), id); err == nil {
		t.Fatal("the refused session must be deleted")
	}

	app.cfg.PAMAllowedUsers = []string{"meetly"}
	if recorder, _ := request(auth.Identity{Username: "meetly", AuthProvider: "pam"}); !reached {
		t.Fatalf("a listed Linux account keeps access: %d", recorder.Code)
	}
}

func TestJobFinishedRecently(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	jobs := []system.JobStatus{{ID: "a", FinishedAt: now.Add(-10 * time.Minute).Unix()}, {ID: "b"}}
	if jobFinishedRecently(jobs, now, 5*time.Minute) {
		t.Fatal("an old job and a running one do not clear the cache")
	}
	jobs = append(jobs, system.JobStatus{ID: "c", FinishedAt: now.Add(-2 * time.Minute).Unix()})
	if !jobFinishedRecently(jobs, now, 5*time.Minute) {
		t.Fatal("a job that just finished clears the cache")
	}
}
