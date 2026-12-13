package web

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/kaganyegin/server-side-control/internal/domain"
)

func TestRootsOverlap(t *testing.T) {
	tests := []struct {
		a, b string
		want bool
	}{
		{"/var/www/app/main", "/var/www/app/main", true},
		{"/var/www/app/main/", "/var/www/app/main", true},
		{"/var/www/app/main/api", "/var/www/app/main", true},
		{"/var/www/app", "/var/www/app/main", true},
		{"/var/www/app/main-api", "/var/www/app/main", false},
		{"/var/www/app/api", "/var/www/app/main", false},
		{"", "/var/www/app/main", false},
	}
	for _, tc := range tests {
		if got := rootsOverlap(tc.a, tc.b); got != tc.want {
			t.Errorf("rootsOverlap(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestSubdomainRootConflict(t *testing.T) {
	site := domain.ManagedSite{Name: "meetlyme", RootDirectory: "/var/www/meetly/meetlyme-app"}
	others := []domain.SiteSubdomain{
		{ID: 1, FullDomain: "service.meetlyme.com", RootDirectory: "/var/www/meetly/service-app"},
		{ID: 2, FullDomain: "ai.meetlyme.com", RootDirectory: "/var/www/meetly/ai-app"},
	}

	if err := subdomainRootConflict(site, others, 0, "/var/www/meetly/new-app"); err != nil {
		t.Fatalf("free root rejected: %v", err)
	}
	if err := subdomainRootConflict(site, others, 1, "/var/www/meetly/service-app"); err != nil {
		t.Fatalf("own root rejected: %v", err)
	}
	if err := subdomainRootConflict(site, others, 0, site.RootDirectory); err == nil || !strings.Contains(err.Error(), "site root") {
		t.Fatalf("parent root accepted: %v", err)
	}
	if err := subdomainRootConflict(site, others, 0, "/var/www/meetly/meetlyme-app/api"); err == nil {
		t.Fatal("root inside the parent root accepted")
	}
	if err := subdomainRootConflict(site, others, 2, "/var/www/meetly/service-app"); err == nil || !strings.Contains(err.Error(), "service.meetlyme.com") {
		t.Fatalf("sibling root accepted: %v", err)
	}
	if err := subdomainRootConflict(site, others, 0, "relative/dir"); err == nil {
		t.Fatal("relative root accepted")
	}
}

func TestShellWorkingDirectoryWithin(t *testing.T) {
	root := "/var/www/meetly/service-app"
	tests := []struct {
		requested string
		want      string
		wantErr   bool
	}{
		{"", root, false},
		{"src", root + "/src", false},
		{root + "/public", root + "/public", false},
		{"../meetlyme-app", "", true},
		{"/var/www/meetly/meetlyme-app", "", true},
		{"/etc", "", true},
	}
	for _, tc := range tests {
		got, err := shellWorkingDirectoryWithin(root, tc.requested)
		if (err != nil) != tc.wantErr || got != tc.want {
			t.Errorf("shellWorkingDirectoryWithin(%q) = %q, %v; want %q, err=%v", tc.requested, got, err, tc.want, tc.wantErr)
		}
	}
	if _, err := shellWorkingDirectoryWithin("", "x"); err == nil {
		t.Error("empty root accepted")
	}
}

func TestCronRunInRootFromForm(t *testing.T) {
	tests := []struct {
		name string
		form url.Values
		want bool
	}{
		{"hidden zero then checked", url.Values{"cron_run_in_site_root": {"0", "1"}}, true},
		{"unchecked", url.Values{"cron_run_in_site_root": {"0"}}, false},
		{"field absent", url.Values{}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/", strings.NewReader(tc.form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if err := r.ParseForm(); err != nil {
				t.Fatal(err)
			}
			if got := cronRunInRootFromForm(r); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestCronEditIDForAction(t *testing.T) {
	if got := cronEditIDForAction("update_cron_job", " abc "); got != "abc" {
		t.Fatalf("update: got %q", got)
	}
	for _, action := range []string{"delete_cron_job", "clear_cron_log", "rotate_cron_log", "create_cron_job", ""} {
		if got := cronEditIDForAction(action, "abc"); got != "" {
			t.Errorf("%s: got %q, want empty", action, got)
		}
	}
}

func TestLastBytes(t *testing.T) {
	if got := lastBytes("short", 10); got != "short" {
		t.Fatalf("short: %q", got)
	}
	if got := lastBytes("abcdef", 3); got != "def" {
		t.Fatalf("tail: %q", got)
	}
	// "ğ" is two bytes: cutting inside it must not leave a broken rune.
	if got := lastBytes("ağb", 2); got != "b" {
		t.Fatalf("rune boundary: %q", got)
	}
}
