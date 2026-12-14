package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kaganyegin/server-side-control/internal/auth"
)

func TestNewAPIToken(t *testing.T) {
	token, prefix, hash, err := newAPIToken()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(token, apiTokenPrefix) || len(token) != len(apiTokenPrefix)+43 {
		t.Fatalf("unexpected token shape %q", token)
	}
	if !strings.HasPrefix(token, prefix) || len(prefix) != len(apiTokenPrefix)+6 {
		t.Fatalf("prefix %q must be the start of the token", prefix)
	}
	if hash != hashAPIToken(token) || len(hash) != 64 || strings.Contains(hash, token) {
		t.Fatal("only the SHA-256 hash of the token is stored")
	}
	other, _, _, _ := newAPIToken()
	if other == token {
		t.Fatal("tokens must be random")
	}
}

func TestBearerToken(t *testing.T) {
	cases := map[string]string{
		"Bearer sscro_abc":    "sscro_abc",
		"bearer  sscro_abc  ": "sscro_abc",
		"Basic abc":           "",
		"Bearer":              "",
		"":                    "",
	}
	for header, want := range cases {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil)
		if header != "" {
			r.Header.Set("Authorization", header)
		}
		if got := bearerToken(r); got != want {
			t.Errorf("%q: got %q, want %q", header, got, want)
		}
	}
}

func TestAPIRejectsWritesAndMissingTokens(t *testing.T) {
	app := &App{loginRateLimiter: auth.NewLoginRateLimiter(3, time.Minute, time.Minute)}
	serve := func(method string, header string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/api/v1/overview", nil)
		r.RemoteAddr = "203.0.113.9:5000"
		if header != "" {
			r.Header.Set("Authorization", header)
		}
		recorder := httptest.NewRecorder()
		app.handleAPI(recorder, r)
		return recorder
	}

	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
		if recorder := serve(method, "Bearer sscro_x"); recorder.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s must be refused, got %d", method, recorder.Code)
		}
	}
	if recorder := serve(http.MethodGet, ""); recorder.Code != http.StatusUnauthorized || recorder.Header().Get("WWW-Authenticate") == "" {
		t.Fatalf("a request without a token gets 401, got %d", recorder.Code)
	}
	serve(http.MethodGet, "Bearer not-a-token")
	serve(http.MethodGet, "Bearer sscro_unknown")
	if recorder := serve(http.MethodGet, "Bearer sscro_x"); recorder.Code != http.StatusTooManyRequests {
		t.Fatalf("repeated bad tokens from one address are rate limited, got %d", recorder.Code)
	}
}

func TestSessionMiddlewareLeavesAPIToTokens(t *testing.T) {
	app := &App{sessions: auth.NewSessionManager(time.Hour)}
	app.cfg.SessionCookieName = "ssc_session"
	reached := false
	handler := app.sessionMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached = true }))
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/api/v1/overview", nil))
	if !reached {
		t.Fatal("API requests carry a token, not a session cookie, and must not be redirected to /login")
	}
}
