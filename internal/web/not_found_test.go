package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kaganyegin/server-side-control/internal/auth"
)

func TestUnknownPathShowsPanelNotFoundPage(t *testing.T) {
	app := &App{}

	signedIn := httptest.NewRequest(http.MethodGet, "/no-such-page", nil)
	signedIn = signedIn.WithContext(auth.ContextWithIdentity(signedIn.Context(), auth.Identity{Username: "admin", DisplayName: "admin"}))
	recorder := httptest.NewRecorder()
	app.handleDashboard(recorder, signedIn)
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", recorder.Code)
	}
	body := recorder.Body.String()
	if !strings.Contains(body, "Page not found") || !strings.Contains(body, "/no-such-page") || !strings.Contains(body, `href="/"`) {
		t.Fatalf("the panel 404 page must name the path and link back, got %.200q", body)
	}

	recorder = httptest.NewRecorder()
	app.handleDashboard(recorder, httptest.NewRequest(http.MethodGet, "/no-such-page", nil))
	if recorder.Code != http.StatusNotFound || strings.Contains(recorder.Body.String(), "<html") {
		t.Fatalf("without a session the reply stays a bare 404, got %d", recorder.Code)
	}

	post := httptest.NewRequest(http.MethodPost, "/no-such-page", nil)
	post = post.WithContext(signedIn.Context())
	recorder = httptest.NewRecorder()
	app.handleDashboard(recorder, post)
	if recorder.Code != http.StatusNotFound || strings.Contains(recorder.Body.String(), "<html") {
		t.Fatalf("a POST to an unknown path gets a bare 404, got %d", recorder.Code)
	}
}
