package web

import "testing"

func TestMatchProjectRoot(t *testing.T) {
	roots := []projectRoot{
		{Root: "/var/www/meetly/meetlyme-app", Label: "meetlyme"},
		{Root: "/var/www/meetly/meetlyme-app/admin", Label: "admin.meetlyme.com"},
		{Root: "/var/www/meetly/service-app", Label: "service.meetlyme.com"},
	}
	tests := []struct {
		dir  string
		want string
		ok   bool
	}{
		{"/var/www/meetly/meetlyme-app", "meetlyme", true},
		{"/var/www/meetly/meetlyme-app/dist", "meetlyme", true},
		{"/var/www/meetly/meetlyme-app/admin/server", "admin.meetlyme.com", true},
		{"/var/www/meetly/service-app/", "service.meetlyme.com", true},
		{"/var/www/meetly/service-app-old", "", false},
		{"", "", false},
	}
	for _, tc := range tests {
		got, ok := matchProjectRoot(roots, tc.dir)
		if ok != tc.ok || got.Label != tc.want {
			t.Errorf("matchProjectRoot(%q) = %q, %v; want %q, %v", tc.dir, got.Label, ok, tc.want, tc.ok)
		}
	}
}

func TestPM2StatusRank(t *testing.T) {
	if !(pm2StatusRank("errored") < pm2StatusRank("online") && pm2StatusRank("online") < pm2StatusRank("stopped")) {
		t.Fatal("errored processes should sort before online ones, and online before stopped")
	}
}
