package system

import (
	"strings"
	"testing"
	"time"
)

const sampleAptUpgradable = `Listing...
apt/resolute-updates 3.2.2ubuntu0.1 amd64 [upgradable from: 3.2.1ubuntu0.1]
linux-image-generic/resolute-updates,resolute-security 7.0.0-48.48 amd64 [upgradable from: 7.0.0-44.44]
mysql-server/resolute-security 8.4.13.1-0ubuntu0.26.04.1 amd64 [upgradable from: 8.4.13-0ubuntu0.26.04.2]
WARNING: apt does not have a stable CLI interface.
`

func TestParseAptUpgradable(t *testing.T) {
	packages := ParseAptUpgradable(sampleAptUpgradable)
	if len(packages) != 3 {
		t.Fatalf("expected 3 packages, got %d: %+v", len(packages), packages)
	}
	// Security packages come first, then by name.
	if packages[0].Name != "linux-image-generic" || !packages[0].Security || !packages[0].Kernel {
		t.Fatalf("unexpected first package: %+v", packages[0])
	}
	if packages[1].Name != "mysql-server" || packages[1].Installed != "8.4.13-0ubuntu0.26.04.2" || packages[1].Candidate != "8.4.13.1-0ubuntu0.26.04.1" {
		t.Fatalf("unexpected mysql entry: %+v", packages[1])
	}
	if packages[2].Name != "apt" || packages[2].Security || packages[2].Kernel {
		t.Fatalf("apt is a normal update: %+v", packages[2])
	}
	if got := ParseAptUpgradable("Listing...\n"); len(got) != 0 {
		t.Fatalf("no updates must give an empty list, got %+v", got)
	}
}

const sampleChangelog = `mysql-8.4 (8.4.13.1-0ubuntu0.26.04.1) resolute-security; urgency=medium

  * SECURITY UPDATE: Update to 8.4.13.1 to fix security issues
    - CVE-2026-114949, CVE-2026-114950,
      CVE-2026-114951

 -- Marc Deslauriers <marc@example.com>  Mon, 30 Nov 2026 11:21:09 -0500

mysql-8.4 (8.4.13-0ubuntu0.26.04.2) resolute-security; urgency=high

  * SECURITY UPDATE: Update to 8.4.13 to fix security issues
    - CVE-2026-101607, CVE-2026-101608
`

func TestParseChangelogCVEs(t *testing.T) {
	cves, urgency := ParseChangelogCVEs(sampleChangelog, "8.4.13-0ubuntu0.26.04.2")
	if strings.Join(cves, ",") != "CVE-2026-114949,CVE-2026-114950,CVE-2026-114951" || urgency != "medium" {
		t.Fatalf("only entries newer than the installed version count: %v %q", cves, urgency)
	}
	// Installed version not in the changelog: read a bounded number of entries.
	cves, urgency = ParseChangelogCVEs(sampleChangelog, "1.0")
	if len(cves) != 5 || urgency != "high" {
		t.Fatalf("expected all 5 CVEs and the highest urgency, got %v %q", cves, urgency)
	}
	if cves, urgency := ParseChangelogCVEs("", "1.0"); len(cves) != 0 || urgency != "" {
		t.Fatalf("empty changelog: %v %q", cves, urgency)
	}
}

func TestParseNeedrestartBatch(t *testing.T) {
	report := ParseNeedrestartBatch("NEEDRESTART-VER: 3.11\nNEEDRESTART-KCUR: 7.0.0-44-generic\nNEEDRESTART-KEXP: 7.0.0-48-generic\nNEEDRESTART-KSTA: 3\nNEEDRESTART-UCSTA: 2\nNEEDRESTART-SVC: nginx.service\nNEEDRESTART-SVC: dbus.service\n")
	if report.RunningKernel != "7.0.0-44-generic" || report.ExpectedKernel != "7.0.0-48-generic" || report.KernelStatus != 3 || !report.MicrocodePending {
		t.Fatalf("unexpected report: %+v", report)
	}
	if strings.Join(report.Services, ",") != "dbus.service,nginx.service" {
		t.Fatalf("services: %v", report.Services)
	}
	if empty := ParseNeedrestartBatch("garbage"); empty.KernelStatus != 0 || len(empty.Services) != 0 {
		t.Fatalf("unexpected: %+v", empty)
	}
}

func TestParseScheduledShutdown(t *testing.T) {
	if got := ParseScheduledShutdown(`(st) "" 18446744073709551615`); got != nil {
		t.Fatalf("nothing scheduled must give nil, got %+v", got)
	}
	got := ParseScheduledShutdown(`(st) "reboot" 1797152400000000`)
	if got == nil || got.Kind != "reboot" || got.At != 1797152400 {
		t.Fatalf("unexpected: %+v", got)
	}
	if ParseScheduledShutdown("Failed to get property") != nil {
		t.Fatal("errors must give nil")
	}
}

func TestPM2BootSafety(t *testing.T) {
	names, err := ParsePM2DumpNames([]byte(`[{"name":"api"},{"name":"worker"},{"name":""}]`))
	if err != nil || strings.Join(names, ",") != "api,worker" {
		t.Fatalf("dump names: %v %v", names, err)
	}
	if _, err := ParsePM2DumpNames([]byte("not json")); err == nil {
		t.Fatal("a broken dump must be an error")
	}
	processes := []PM2Process{{Name: "api", Status: "online"}, {Name: "web", Status: "online"}, {Name: "web", Status: "online"}, {Name: "old", Status: "stopped"}}
	if unsaved := UnsavedPM2Apps(processes, names); strings.Join(unsaved, ",") != "web" {
		t.Fatalf("unsaved: %v", unsaved)
	}

	status := UpdatesStatus{PM2: []PM2BootStatus{
		{User: "ok", Online: 2, StartupEnabled: true, Saved: true},
		{User: "idle", Online: 0},
		{User: "nostartup", Online: 1, Saved: true},
		{User: "unsaved", Online: 2, StartupEnabled: true, Saved: true, Unsaved: []string{"web"}},
	}}
	var risky []string
	for _, entry := range status.RebootRisks() {
		risky = append(risky, entry.User)
	}
	if strings.Join(risky, ",") != "nostartup,unsaved" {
		t.Fatalf("risks: %v", risky)
	}
}

func TestKernelVersions(t *testing.T) {
	if KernelVersionFromPackage("linux-image-7.0.0-48-generic") != "7.0.0-48-generic" || KernelVersionFromPackage("linux-image-generic") != "" {
		t.Fatal("kernel version from package name")
	}
	if CompareKernelVersions("7.0.0-44-generic", "7.0.0-48-generic") != -1 || CompareKernelVersions("7.0.0-100-generic", "7.0.0-48-generic") != 1 || CompareKernelVersions("6.8.0-1", "6.8.0-1") != 0 {
		t.Fatal("kernel version ordering")
	}
}

func TestRebootRequestAndNextTime(t *testing.T) {
	for _, ok := range []RebootRequest{{Mode: "soon"}, {Mode: "cancel"}, {Mode: "at", At: "03:30"}} {
		if err := ok.Validate(); err != nil {
			t.Fatalf("%+v: %v", ok, err)
		}
	}
	for _, bad := range []RebootRequest{{Mode: "now"}, {Mode: "at", At: "24:00"}, {Mode: "at", At: "3:30"}, {Mode: "at", At: "03:30; rm -rf /"}} {
		if err := bad.Validate(); err == nil {
			t.Fatalf("%+v must be refused", bad)
		}
	}
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	if next, _ := NextRebootTime(now, "03:30"); !next.Equal(time.Date(2026, 12, 14, 3, 30, 0, 0, time.UTC)) {
		t.Fatalf("a past time today means tomorrow: %v", next)
	}
	if next, _ := NextRebootTime(now, "23:00"); !next.Equal(time.Date(2026, 12, 13, 23, 0, 0, 0, time.UTC)) {
		t.Fatalf("a later time today stays today: %v", next)
	}
}

func TestApplyUpdatesSpecValidate(t *testing.T) {
	if (ApplyUpdatesSpec{Mode: "security"}).Validate() != nil || (ApplyUpdatesSpec{Mode: "all"}).Validate() != nil {
		t.Fatal("valid modes refused")
	}
	if (ApplyUpdatesSpec{Mode: "dist"}).Validate() == nil {
		t.Fatal("unknown mode accepted")
	}
}

func TestSelectUpdatesAndBlacklist(t *testing.T) {
	packages := ParseAptUpgradable(sampleAptUpgradable)
	spec := ApplyUpdatesSpec{Mode: UpdateModeSecurity, Exclude: []string{"mysql-"}}
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	selected, skipped := spec.SelectUpdates(packages)
	if len(selected) != 1 || selected[0].Name != "linux-image-generic" || len(skipped) != 1 || skipped[0].Name != "mysql-server" {
		t.Fatalf("security without mysql: %+v / %+v", selected, skipped)
	}
	all, _ := ApplyUpdatesSpec{Mode: UpdateModeAll}.SelectUpdates(packages)
	if len(all) != 3 {
		t.Fatalf("all mode installs everything: %+v", all)
	}
	if (ApplyUpdatesSpec{Mode: "all", Exclude: []string{"mysql-; rm"}}).Validate() == nil {
		t.Fatal("a bad prefix must be refused")
	}
	blacklist := ParseAptConfigBlacklist("APT::Periodic::Unattended-Upgrade \"1\";\nUnattended-Upgrade::Package-Blacklist \"\";\nUnattended-Upgrade::Package-Blacklist:: \"mysql-\";\nUnattended-Upgrade::Package-Blacklist:: \"linux-\";\n")
	if strings.Join(blacklist, ",") != "mysql-,linux-" {
		t.Fatalf("blacklist: %v", blacklist)
	}
}
