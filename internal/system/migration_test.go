package system

import (
	"reflect"
	"strings"
	"testing"
)

const sampleProbe = `hostname=new-box
os_id=ubuntu
os_version="26.04"
os_name="Ubuntu 26.04.1 LTS"
arch=amd64
cpus=8
mem_kb=32765432
disk_free_kb=500000000
login_home=/home/ubuntu
privileged=yes
listen=22
listen=53
listen=22
panel=no
mysql=no
site_configs=0
apt=yes
ipv4=51.75.10.20
ipv4=10.0.0.5
user=ubuntu:1000
group=ubuntu:1000
noise line without equals
`

func sampleSource() SourceInventory {
	return SourceInventory{
		OSID: "ubuntu", OSVersion: "26.04", OSName: "Ubuntu 26.04.1 LTS", Arch: "amd64",
		CPUs: 16, MemoryMB: 63000, UsedBytes: 150 << 30, MySQLAdminOK: true,
		Users:     []MigrationUser{{Name: "ubuntu", UID: 1000, GID: 1000}, {Name: "meetly", UID: 1001, GID: 1001}},
		Databases: []MigrationDatabase{{Name: "app", Bytes: 1 << 20}},
	}
}

func statusOf(checks []PreflightCheck, id string) string {
	for _, check := range checks {
		if check.ID == id {
			return check.Status
		}
	}
	return ""
}

func TestParseTargetProbe(t *testing.T) {
	facts := ParseTargetProbe(sampleProbe)
	if facts.OSVersion != "26.04" || facts.OSName != "Ubuntu 26.04.1 LTS" || facts.Arch != "amd64" || facts.CPUs != 8 {
		t.Fatalf("basic facts: %+v", facts)
	}
	if facts.MemoryMB != 31997 || facts.DiskFreeBytes != 500000000*1024 || !facts.Privileged || !facts.AptReachable {
		t.Fatalf("sizes/flags: %+v", facts)
	}
	if !reflect.DeepEqual(facts.Listening, []int{22, 53}) {
		t.Fatalf("ports must be unique and sorted: %v", facts.Listening)
	}
	if facts.Users["ubuntu"] != 1000 || facts.Extra["login_home"] != "/home/ubuntu" || len(facts.IPv4) != 2 {
		t.Fatalf("users/extra: %+v", facts)
	}
}

func TestEvaluatePreflightReadyServer(t *testing.T) {
	facts := ParseTargetProbe(sampleProbe)
	if checks := EvaluatePreflight(sampleSource(), facts, 22); statusOf(checks, "memory") != "ok" || statusOf(checks, "cpu") != "ok" {
		t.Fatalf("half the memory and cores is still fine: %+v", checks)
	}
	facts.MemoryMB, facts.CPUs = 24000, 6
	checks := EvaluatePreflight(sampleSource(), facts, 22)
	if !PreflightReady(checks) {
		t.Fatalf("a fresh matching server must be ready: %+v", checks)
	}
	if statusOf(checks, "memory") != "warn" || statusOf(checks, "cpu") != "warn" {
		t.Fatalf("less than half the memory and cores should warn: %+v", checks)
	}
}

func TestEvaluatePreflightFailures(t *testing.T) {
	facts := ParseTargetProbe(sampleProbe)
	facts.OSVersion = "24.04"
	facts.OSName = "Ubuntu 24.04 LTS"
	facts.Arch = "arm64"
	facts.DiskFreeBytes = 100 << 30
	facts.Privileged = false
	facts.Listening = []int{22, 80}
	facts.Users["deploy"] = 1001
	checks := EvaluatePreflight(sampleSource(), facts, 22)
	for _, id := range []string{"os", "arch", "disk", "access", "clean", "users"} {
		if statusOf(checks, id) != "fail" {
			t.Errorf("%s should fail: %+v", id, checks)
		}
	}
	if PreflightReady(checks) {
		t.Fatal("must not be ready")
	}
	if PreflightReady(nil) {
		t.Fatal("no checks means not ready")
	}
}

func TestEvaluatePreflightFirewallAndUnmanaged(t *testing.T) {
	source := sampleSource()
	source.FirewallOn = true
	source.FirewallSSH = []int{22}
	source.Unmanaged = []string{"us2usmail-postfix-stage", "docker"}
	checks := EvaluatePreflight(source, ParseTargetProbe(sampleProbe), 2222)
	if statusOf(checks, "firewall") != "warn" {
		t.Fatalf("a different SSH port must not enable the copied firewall: %+v", checks)
	}
	if statusOf(checks, "unmanaged") != "warn" || !PreflightReady(checks) {
		t.Fatalf("unmanaged services only warn: %+v", checks)
	}
}

func TestPlanDNSCutover(t *testing.T) {
	zone := DNSHostedZone{ID: "Z1", Name: "example.com."}
	private := DNSHostedZone{ID: "Z2", Name: "internal.", PrivateZone: true}
	zones := map[DNSHostedZone][]DNSRecord{
		zone: {
			{Name: "example.com.", Type: "A", TTL: 3600, Values: []string{"57.128.72.13"}},
			{Name: `\052.example.com.`, Type: "A", TTL: 300, Values: []string{"57.128.72.13", "1.2.3.4"}},
			{Name: "other.example.com.", Type: "A", TTL: 300, Values: []string{"9.9.9.9"}},
			{Name: "example.com.", Type: "AAAA", TTL: 300, Values: []string{"2001:db8::1"}},
			{Name: "example.com.", Type: "MX", TTL: 300, Values: []string{"10 mail.example.com."}},
		},
		private: {{Name: "db.internal.", Type: "A", TTL: 60, Values: []string{"57.128.72.13"}}},
	}
	plan, manual := PlanDNSCutover(zones, []string{"57.128.72.13"}, []string{"2001:db8::1"}, "51.75.10.20",
		[]string{"example.com", "shop.example.com", "elsewhere.net"}, nil)
	if len(plan) != 2 {
		t.Fatalf("two public A records point here: %+v", plan)
	}
	if !reflect.DeepEqual(plan[1].NewValues, []string{"51.75.10.20", "1.2.3.4"}) || plan[0].TTL != 3600 {
		t.Fatalf("only this server's value is replaced: %+v", plan)
	}
	joined := strings.Join(manual, "\n")
	if !strings.Contains(joined, "AAAA") || !strings.Contains(joined, "elsewhere.net") || strings.Contains(joined, "shop.example.com") {
		t.Fatalf("manual list: %v (wildcard covers shop.example.com)", manual)
	}
}

func TestParseNginx(t *testing.T) {
	config := `
server {
    listen 80 default_server;
    server_name _;
    root /var/www/html;
}
server {
    server_name example.com www.example.com *.example.com 57.128.72.13;
    root /srv/shop/public;
}
server {
    server_name  api.example.com;
    root "/home/meetly/app/dist";
    location / { root $document_root; }
}
`
	if got := ParseNginxServerNames(config); !reflect.DeepEqual(got, []string{"api.example.com", "example.com", "www.example.com"}) {
		t.Fatalf("server names: %v", got)
	}
	roots := ParseNginxRoots(config)
	if !reflect.DeepEqual(roots, []string{"/home/meetly/app/dist", "/srv/shop/public", "/var/www/html"}) {
		t.Fatalf("roots: %v", roots)
	}
	more := append(roots, "/opt/site", "/usr/share/nginx/html", "/data", "/opt/us2usdrive/site/current", "/opt/us2usdrive/web/current", "/data/apps/blog/public", "/opt/server-side-control/static")
	if got := MigrationCopyRoots(more); !reflect.DeepEqual(got, []string{"/data/apps/blog", "/opt/site", "/opt/us2usdrive", "/srv/shop"}) {
		t.Fatalf("copy roots: %v", got)
	}
}

func TestFilterMigrationPackages(t *testing.T) {
	got := FilterMigrationPackages([]string{"nginx", "php8.4-fpm", "php8.4-mysql", "linux-image-generic", "mysql-server", "openssh-server", "nodejs", "postgresql-17", "redis-server", "nginx", "libnginx-mod-http-geoip2:amd64", ""})
	want := []string{"libnginx-mod-http-geoip2", "mysql-server", "nginx", "nodejs", "php8.4-fpm", "php8.4-mysql", "redis-server"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
}

func TestParseUFWStatusForMigration(t *testing.T) {
	active, ports := ParseUFWStatus("Status: active\n\nTo                         Action      From\n--                         ------      ----\nOpenSSH                    ALLOW       Anywhere\n80/tcp                     ALLOW       Anywhere\n2222                       ALLOW       Anywhere\n3306                       DENY        Anywhere\n")
	if !active || !reflect.DeepEqual(ports, []int{22, 80, 2222}) {
		t.Fatalf("active=%v ports=%v", active, ports)
	}
	if active, _ := ParseUFWStatus("Status: inactive\n"); active {
		t.Fatal("inactive is not active")
	}
}

func TestMigrationSpecValidate(t *testing.T) {
	good := MigrationSpec{Target: MigrationTarget{Host: "51.75.10.20"}, NewIP: " 51.75.10.20 "}
	if err := good.Validate(); err != nil || good.Target.User != "root" || good.Target.Port != 22 || good.NewIP != "51.75.10.20" {
		t.Fatalf("defaults: %+v %v", good, err)
	}
	bad := []MigrationSpec{
		{Target: MigrationTarget{Host: "a;rm -rf /"}, NewIP: "1.2.3.4"},
		{Target: MigrationTarget{Host: "-oProxyCommand=x"}, NewIP: "1.2.3.4"},
		{Target: MigrationTarget{Host: "new.example.com", User: "root; id"}, NewIP: "1.2.3.4"},
		{Target: MigrationTarget{Host: "new.example.com", Port: 70000}, NewIP: "1.2.3.4"},
		{Target: MigrationTarget{Host: "new.example.com"}, NewIP: "2001:db8::1"},
		{Target: MigrationTarget{Host: "new.example.com"}, NewIP: ""},
	}
	for _, spec := range bad {
		if err := spec.Validate(); err == nil {
			t.Errorf("expected an error for %+v", spec)
		}
	}
}

func TestParseMigrationUsersAndIPs(t *testing.T) {
	users := ParseMigrationUsers("root:x:0:0:root:/root:/bin/bash\nubuntu:x:1000:1000::/home/ubuntu:/bin/bash\nnobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\nmeetly:x:1001:1001::/home/meetly:/bin/bash\n")
	if len(users) != 2 || users[1].Name != "meetly" || users[1].Home != "/home/meetly" {
		t.Fatalf("users: %+v", users)
	}
	v4, v6 := ParseIPAddrs("2: ens3    inet 57.128.72.13/32 metric 100 scope global dynamic ens3\n3: docker0    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0\n2: ens3    inet6 2001:41d0:1::1/128 scope global\n")
	if !reflect.DeepEqual(v4, []string{"57.128.72.13"}) || !reflect.DeepEqual(v6, []string{"2001:41d0:1::1"}) {
		t.Fatalf("v4=%v v6=%v", v4, v6)
	}
	if MigrationSiteOK(0) || MigrationSiteOK(502) || !MigrationSiteOK(301) || !MigrationSiteOK(404) {
		t.Fatal("site status rules")
	}
	if FormatBytes(150<<30) != "150 GB" || FormatBytes(1536) != "1.5 KB" {
		t.Fatalf("format: %s %s", FormatBytes(150<<30), FormatBytes(1536))
	}
}

func TestPlanDNSCutoverKeepsMailAndOtherHosts(t *testing.T) {
	zone := DNSHostedZone{ID: "Z1", Name: "example.com."}
	zones := map[DNSHostedZone][]DNSRecord{
		zone: {
			{Name: "example.com.", Type: "A", TTL: 300, Values: []string{"57.128.72.13"}},
			{Name: "mail.example.com.", Type: "A", TTL: 300, Values: []string{"57.128.72.13"}},
			{Name: "relay.example.com.", Type: "A", TTL: 300, Values: []string{"57.128.72.13"}},
			{Name: "example.com.", Type: "MX", TTL: 300, Values: []string{"10 mail.example.com."}},
		},
	}
	// mail.example.com is also a site (webmail), but it receives mail.
	plan, manual := PlanDNSCutover(zones, []string{"57.128.72.13"}, nil, "51.75.10.20", []string{"example.com", "mail.example.com"}, nil)
	if len(plan) != 1 || dnsPlainName(plan[0].Name) != "example.com" {
		t.Fatalf("only the site record moves: %+v", plan)
	}
	joined := strings.Join(manual, "\n")
	if !strings.Contains(joined, "mail.example.com receives mail") || !strings.Contains(joined, "relay.example.com points here but no site") {
		t.Fatalf("kept records are explained: %v", manual)
	}
}

func TestParseUFWStatusIgnoresRulesForOneAddress(t *testing.T) {
	_, ports := ParseUFWStatus("Status: active\n\nTo                         Action      From\n22                         ALLOW       203.0.113.5\n2222/tcp                   ALLOW IN    Anywhere\n443 (v6)                   ALLOW       Anywhere (v6)\n")
	if !reflect.DeepEqual(ports, []int{443, 2222}) {
		t.Fatalf("ports: %v", ports)
	}
}

func TestMigrationSiteMatches(t *testing.T) {
	cases := []struct {
		here, there int
		want        bool
	}{
		{200, 200, true},
		{200, 302, true},
		{301, 200, true},
		{200, 404, false},
		{200, 502, false},
		{200, 0, false},
		{404, 404, true},
		{401, 403, true},
		{404, 200, false},
		{0, 200, true},
		{0, 404, true},
		{502, 200, true},
		{502, 502, false},
	}
	for _, c := range cases {
		if got := MigrationSiteMatches(c.here, c.there); got != c.want {
			t.Errorf("here %d there %d: got %v", c.here, c.there, got)
		}
	}
}

func TestPreflightGroupsAndLiveTarget(t *testing.T) {
	source := sampleSource()
	source.Groups = []MigrationGroup{{Name: "devs", GID: 1500}, {Name: "web", GID: 1600}}
	facts := ParseTargetProbe(sampleProbe + "\ngroup=devs:1501\ngroup=other:1600\n")
	checks := EvaluatePreflight(source, facts, 22)
	if statusOf(checks, "users") != "fail" {
		t.Fatalf("GID clashes fail: %+v", checks)
	}
	for _, check := range checks {
		if check.ID == "users" && (!strings.Contains(check.Detail, "group devs has GID 1501") || !strings.Contains(check.Detail, "GID 1600 belongs to group other")) {
			t.Fatalf("detail: %s", check.Detail)
		}
	}
	live := ParseTargetProbe(sampleProbe + "\nmigration_live=2026-12-20 10:00 UTC\n")
	if statusOf(EvaluatePreflight(sampleSource(), live, 22), "live") != "fail" {
		t.Fatal("a target that already serves the sites must not be overwritten")
	}
	if statusOf(EvaluatePreflight(sampleSource(), ParseTargetProbe(sampleProbe), 22), "live") != "" {
		t.Fatal("no live check for a fresh server")
	}
	groups := ParseMigrationGroups("root:x:0:\nsudo:x:27:ubuntu\nubuntu:x:1000:\nweb:x:1600:a,b\nnogroup:x:65534:\n")
	if !reflect.DeepEqual(groups, []MigrationGroup{{Name: "ubuntu", GID: 1000}, {Name: "web", GID: 1600}}) {
		t.Fatalf("groups: %+v", groups)
	}
}

func TestMigrationOtherPackages(t *testing.T) {
	manual := strings.Fields("age apt-transport-https base-files bash clamav-daemon cloud-init grub-efi-amd64 linux-generic mysql-server-8.0 nginx openjdk-21-jre-headless openssh-server postfix python3-jinja2 rspamd ubuntu-server xsltproc zfsutils-linux")
	if got := MigrationOtherPackages(manual); !reflect.DeepEqual(got, []string{"age", "clamav-daemon", "openjdk-21-jre-headless", "postfix", "rspamd", "xsltproc"}) {
		t.Fatalf("other packages: %v", got)
	}
	if got := FilterMigrationPackages(manual); !reflect.DeepEqual(got, []string{"mysql-server-8.0", "nginx"}) {
		t.Fatalf("moved packages: %v", got)
	}
	source := sampleSource()
	source.OtherPackages = []string{"postfix"}
	if statusOf(EvaluatePreflight(source, ParseTargetProbe(sampleProbe), 22), "packages") != "warn" {
		t.Fatal("packages left behind are reported")
	}
}

func TestParseLocalIPv4KeepsPrivateAddresses(t *testing.T) {
	got := ParseLocalIPv4("1: lo    inet 127.0.0.1/8 scope host lo\n2: ens5    inet 172.31.5.9/20 scope global dynamic ens5\n3: eth1    inet 57.128.72.13/32 scope global eth1\n2: ens5    inet6 2001:db8::1/64 scope global\n")
	if !reflect.DeepEqual(got, []string{"172.31.5.9", "57.128.72.13"}) {
		t.Fatalf("local v4: %v", got)
	}
}

const sampleNginxT = `nginx: the configuration file /etc/nginx/nginx.conf syntax is ok
# configuration file /etc/nginx/nginx.conf:
http {
    include /etc/nginx/sites-enabled/*;
}

# configuration file /etc/nginx/sites-enabled/shop.conf:
server {
    server_name shop.example.com www.shop.example.com;
    root /srv/shop/current/public;
    location /api/ { proxy_pass http://127.0.0.1:3120/; }
}

# configuration file /etc/nginx/snippets/ssl.conf:
ssl_protocols TLSv1.3;

# configuration file /etc/nginx/sites-enabled/drive.conf:
upstream drive_api { server 127.0.0.1:3160; }
server {
    server_name drive.example.com shared.example.com;
    root /opt/drive/web/dist;
    location / { proxy_pass http://drive_api; }
    location /files/ { proxy_pass $files_backend; }
}

# configuration file /etc/nginx/conf.d/mail.conf:
server {
    server_name mail.example.com;
    location / { proxy_pass http://127.0.0.1:3141; }
}

# configuration file /etc/nginx/conf.d/default.conf:
server { server_name _; }
`

func TestParseNginxSites(t *testing.T) {
	sites := ParseNginxSites(sampleNginxT)
	want := []MigrationSite{
		{File: "/etc/nginx/conf.d/mail.conf", Names: []string{"mail.example.com"}, Upstreams: []string{"127.0.0.1:3141"}},
		{File: "/etc/nginx/sites-enabled/drive.conf", Names: []string{"drive.example.com", "shared.example.com"}, Roots: []string{"/opt/drive/web/dist"}, Upstreams: []string{"drive_api"}, Defines: []string{"drive_api"}},
		{File: "/etc/nginx/sites-enabled/shop.conf", Names: []string{"shop.example.com", "www.shop.example.com"}, Roots: []string{"/srv/shop/current/public"}, Upstreams: []string{"127.0.0.1:3120"}},
	}
	if !reflect.DeepEqual(sites, want) {
		t.Fatalf("sites:\n got %+v\nwant %+v", sites, want)
	}
	if got := ParseNginxSites(""); len(got) != 0 {
		t.Fatalf("empty config has no sites: %+v", got)
	}
}

func TestNormalizeMigrationKeep(t *testing.T) {
	got, err := NormalizeMigrationKeep([]string{"/etc/nginx/sites-enabled/b.conf", " /etc/nginx/conf.d/a.conf", "/etc/nginx/sites-enabled/b.conf"})
	if err != nil || !reflect.DeepEqual(got, []string{"/etc/nginx/conf.d/a.conf", "/etc/nginx/sites-enabled/b.conf"}) {
		t.Fatalf("got %v, %v", got, err)
	}
	if got, err := NormalizeMigrationKeep(nil); err != nil || got != nil {
		t.Fatalf("nothing kept: %v, %v", got, err)
	}
	for _, bad := range []string{
		"/etc/nginx/sites-enabled/../../passwd",
		"/etc/passwd",
		"/etc/nginx/sites-enabled/",
		"/etc/nginx/sites-enabled/a b.conf",
		"/etc/nginx/sites-enabled/a';reboot;'.conf",
		"/etc/nginx/sites-enabled/.hidden",
		"etc/nginx/sites-enabled/a.conf",
	} {
		if _, err := NormalizeMigrationKeep([]string{bad}); err == nil {
			t.Fatalf("%q must be refused", bad)
		}
	}
	spec := MigrationSpec{Target: MigrationTarget{Host: "203.0.113.10"}, NewIP: "203.0.113.10", Keep: []string{"/root/.ssh/authorized_keys"}}
	if err := spec.Validate(); err == nil {
		t.Fatal("a spec with a bad kept file must be refused")
	}
}

func TestApplyMigrationKeep(t *testing.T) {
	sites := ParseNginxSites(sampleNginxT)
	// shared.example.com is served by drive.conf and by shop's second file.
	sites = append(sites, MigrationSite{File: "/etc/nginx/sites-enabled/shop-extra.conf", Names: []string{"shared.example.com"}})
	inv := SourceInventory{
		Domains:   []string{"drive.example.com", "mail.example.com", "shared.example.com", "shop.example.com", "www.shop.example.com"},
		Sites:     sites,
		SiteRoots: MigrationCopyRoots([]string{"/opt/drive/web/dist", "/srv/shop/current/public"}),
	}
	out, kept, err := ApplyMigrationKeep(inv, []string{"/etc/nginx/sites-enabled/drive.conf", "/etc/nginx/conf.d/mail.conf"})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(kept, []string{"drive.example.com", "mail.example.com"}) {
		t.Fatalf("kept names: %v", kept)
	}
	if !reflect.DeepEqual(out.Domains, []string{"shared.example.com", "shop.example.com", "www.shop.example.com"}) {
		t.Fatalf("moved names: %v", out.Domains)
	}
	if !reflect.DeepEqual(out.SiteRoots, []string{"/srv/shop"}) {
		t.Fatalf("a root only a kept site uses is not copied: %v", out.SiteRoots)
	}
	if !reflect.DeepEqual(inv.Domains, []string{"drive.example.com", "mail.example.com", "shared.example.com", "shop.example.com", "www.shop.example.com"}) {
		t.Fatal("the input inventory must not change")
	}

	same, kept, err := ApplyMigrationKeep(inv, nil)
	if err != nil || kept != nil || !reflect.DeepEqual(same.Domains, inv.Domains) {
		t.Fatalf("nothing kept changes nothing: %v %v", kept, err)
	}
	if _, _, err := ApplyMigrationKeep(inv, []string{"/etc/nginx/sites-enabled/gone.conf"}); err == nil {
		t.Fatal("a kept file that no longer exists must be refused")
	}

	// A moved site that proxies to an upstream declared in a kept file
	// would break nginx on the new server.
	withUser := inv
	withUser.Sites = append(append([]MigrationSite(nil), inv.Sites...), MigrationSite{File: "/etc/nginx/sites-enabled/drive-admin.conf", Names: []string{"admin.example.com"}, Upstreams: []string{"drive_api"}})
	if _, _, err := ApplyMigrationKeep(withUser, []string{"/etc/nginx/sites-enabled/drive.conf"}); err == nil || !strings.Contains(err.Error(), "drive_api") {
		t.Fatalf("a shared upstream must be caught: %v", err)
	}
	if _, _, err := ApplyMigrationKeep(withUser, []string{"/etc/nginx/sites-enabled/drive.conf", "/etc/nginx/sites-enabled/drive-admin.conf"}); err != nil {
		t.Fatalf("keeping both is fine: %v", err)
	}
}

func TestPlanDNSCutoverLeavesKeptSites(t *testing.T) {
	zone := DNSHostedZone{ID: "Z1", Name: "example.com."}
	zones := map[DNSHostedZone][]DNSRecord{
		zone: {
			{Name: "shop.example.com.", Type: "A", TTL: 300, Values: []string{"57.128.72.13"}},
			{Name: "drive.example.com.", Type: "A", TTL: 300, Values: []string{"57.128.72.13"}},
			{Name: "other.example.com.", Type: "A", TTL: 300, Values: []string{"57.128.72.13"}},
		},
	}
	plan, manual := PlanDNSCutover(zones, []string{"57.128.72.13"}, nil, "51.75.10.20", []string{"shop.example.com"}, []string{"drive.example.com"})
	if len(plan) != 1 || dnsPlainName(plan[0].Name) != "shop.example.com" {
		t.Fatalf("only the moved site switches: %+v", plan)
	}
	joined := strings.Join(manual, "\n")
	if !strings.Contains(joined, "drive.example.com stays on this server") || !strings.Contains(joined, "other.example.com points here but no site") {
		t.Fatalf("notes: %v", manual)
	}
	if strings.Contains(joined, "drive.example.com → point") {
		t.Fatalf("a kept site gets no manual DNS step: %v", manual)
	}
}

func TestMigrationKeepCheck(t *testing.T) {
	check := migrationKeepCheck([]string{"/etc/nginx/sites-enabled/a", "/etc/nginx/sites-enabled/b"}, []string{"a.test", "b.test", "www.b.test"})
	if check.Status != "ok" || !strings.HasPrefix(check.Detail, "2 site files stay on this server, serving a.test, b.test, www.b.test.") {
		t.Fatalf("check: %+v", check)
	}
	if check := migrationKeepCheck([]string{"/etc/nginx/sites-enabled/a"}, nil); !strings.HasPrefix(check.Detail, "1 site file stays on this server, but every name") {
		t.Fatalf("shared names: %+v", check)
	}
}
