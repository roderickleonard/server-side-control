package system

import (
	"bufio"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// UpdatesStatus is what the Maintenance page shows about the host.
type UpdatesStatus struct {
	OS             string `json:"os"`
	RunningKernel  string `json:"running_kernel"`
	LatestKernel   string `json:"latest_kernel"`
	KernelPending  bool   `json:"kernel_pending"`
	RebootRequired bool   `json:"reboot_required"`
	// RebootPackages lists the packages that asked for the reboot.
	RebootPackages []string `json:"reboot_packages,omitempty"`
	// ListsUpdatedAt is when the package lists were last refreshed (unix).
	ListsUpdatedAt         int64               `json:"lists_updated_at"`
	Packages               []UpgradablePackage `json:"packages"`
	SecurityCount          int                 `json:"security_count"`
	CVECount               int                 `json:"cve_count"`
	Livepatch              string              `json:"livepatch,omitempty"`
	ServicesNeedingRestart []string            `json:"services_needing_restart,omitempty"`
	MicrocodePending       bool                `json:"microcode_pending"`
	AutoUpdates            AutoUpdatesStatus   `json:"auto_updates"`
	ScheduledReboot        *ScheduledReboot    `json:"scheduled_reboot,omitempty"`
	PM2                    []PM2BootStatus     `json:"pm2"`
	MySQLRestart           bool                `json:"mysql_restart"`
	Notes                  []string            `json:"notes,omitempty"`
	CollectedAt            int64               `json:"collected_at"`
}

// UpgradablePackage is one package with a newer version available.
type UpgradablePackage struct {
	Name      string   `json:"name"`
	Source    string   `json:"source,omitempty"`
	Installed string   `json:"installed"`
	Candidate string   `json:"candidate"`
	Suites    []string `json:"suites"`
	Security  bool     `json:"security"`
	Kernel    bool     `json:"kernel"`
	CVEs      []string `json:"cves,omitempty"`
	Urgency   string   `json:"urgency,omitempty"`
}

// AutoUpdatesStatus describes unattended-upgrades on the host.
type AutoUpdatesStatus struct {
	Installed  bool `json:"installed"`
	Enabled    bool `json:"enabled"`
	ListsDaily bool `json:"lists_daily"`
	// Blacklist holds the package prefixes unattended-upgrades never touches.
	Blacklist []string `json:"blacklist,omitempty"`
	LastRun   string   `json:"last_run,omitempty"`
}

// ScheduledReboot is a pending reboot set with shutdown(8).
type ScheduledReboot struct {
	Kind string `json:"kind"`
	At   int64  `json:"at"`
}

// PM2BootStatus tells whether a user's PM2 apps come back after a reboot.
type PM2BootStatus struct {
	User           string   `json:"user"`
	Home           string   `json:"home"`
	Online         int      `json:"online"`
	StartupEnabled bool     `json:"startup_enabled"`
	Saved          bool     `json:"saved"`
	SavedAt        int64    `json:"saved_at,omitempty"`
	Unsaved        []string `json:"unsaved,omitempty"`
}

// Safe reports whether the user's running apps will be restored on boot.
func (s PM2BootStatus) Safe() bool {
	return s.Online == 0 || (s.StartupEnabled && s.Saved && len(s.Unsaved) == 0)
}

// RebootRisks lists the users whose PM2 apps would not come back.
func (s UpdatesStatus) RebootRisks() []PM2BootStatus {
	var risks []PM2BootStatus
	for _, entry := range s.PM2 {
		if !entry.Safe() {
			risks = append(risks, entry)
		}
	}
	return risks
}

// UpdateMode selects which packages an update job installs.
const (
	UpdateModeSecurity = "security"
	UpdateModeAll      = "all"
)

// ApplyUpdatesSpec is the spec of a maintenance.apply_updates job.
type ApplyUpdatesSpec struct {
	Mode string `json:"mode"`
	// Exclude holds package name prefixes to leave alone, such as "mysql-".
	Exclude []string `json:"exclude,omitempty"`
}

var packagePrefixPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9+.\-]{0,63}$`)

// Validate checks the update mode and the exclusions.
func (s ApplyUpdatesSpec) Validate() error {
	switch s.Mode {
	case UpdateModeSecurity, UpdateModeAll:
	default:
		return fmt.Errorf("unknown update mode %q", s.Mode)
	}
	for _, prefix := range s.Exclude {
		if !packagePrefixPattern.MatchString(prefix) {
			return fmt.Errorf("invalid package prefix %q", prefix)
		}
	}
	return nil
}

// SelectUpdates returns the packages a job with this spec installs.
func (s ApplyUpdatesSpec) SelectUpdates(packages []UpgradablePackage) (selected []UpgradablePackage, skipped []UpgradablePackage) {
	for _, pkg := range packages {
		if s.Mode == UpdateModeSecurity && !pkg.Security {
			continue
		}
		if s.excludes(pkg.Name) {
			skipped = append(skipped, pkg)
			continue
		}
		selected = append(selected, pkg)
	}
	return selected, skipped
}

func (s ApplyUpdatesSpec) excludes(name string) bool {
	for _, prefix := range s.Exclude {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// RebootRequest is the input of the system.reboot helper action.
type RebootRequest struct {
	// Mode is "soon" (one minute from now), "at" (next HH:MM) or "cancel".
	Mode string `json:"mode"`
	At   string `json:"at,omitempty"`
}

var rebootTimePattern = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)

// Validate checks the reboot mode and time.
func (r RebootRequest) Validate() error {
	switch r.Mode {
	case "soon", "cancel":
		return nil
	case "at":
		if !rebootTimePattern.MatchString(r.At) {
			return fmt.Errorf("reboot time must be HH:MM, got %q", r.At)
		}
		return nil
	}
	return fmt.Errorf("unknown reboot mode %q", r.Mode)
}

var aptUpgradableLine = regexp.MustCompile(`^([a-z0-9][a-z0-9+.\-]*)/(\S+)\s+(\S+)\s+(\S+)\s+\[upgradable from:\s+([^\]]+)\]`)

// ParseAptUpgradable parses `apt list --upgradable` output.
func ParseAptUpgradable(output string) []UpgradablePackage {
	var packages []UpgradablePackage
	scanner := bufio.NewScanner(strings.NewReader(output))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		match := aptUpgradableLine.FindStringSubmatch(strings.TrimSpace(scanner.Text()))
		if match == nil {
			continue
		}
		suites := strings.Split(match[2], ",")
		pkg := UpgradablePackage{
			Name:      match[1],
			Suites:    suites,
			Candidate: match[3],
			Installed: strings.TrimSpace(match[5]),
			Kernel:    IsKernelPackage(match[1]),
		}
		for _, suite := range suites {
			if strings.HasSuffix(suite, "-security") {
				pkg.Security = true
			}
		}
		packages = append(packages, pkg)
	}
	sort.SliceStable(packages, func(i, j int) bool {
		if packages[i].Security != packages[j].Security {
			return packages[i].Security
		}
		return packages[i].Name < packages[j].Name
	})
	return packages
}

var aptConfigListItem = regexp.MustCompile(`^Unattended-Upgrade::Package-Blacklist::\s+"([^"]+)";`)

// ParseAptConfigBlacklist reads the unattended-upgrades package blacklist
// from `apt-config dump` output.
func ParseAptConfigBlacklist(output string) []string {
	var prefixes []string
	for _, line := range strings.Split(output, "\n") {
		if match := aptConfigListItem.FindStringSubmatch(strings.TrimSpace(line)); match != nil {
			prefixes = append(prefixes, match[1])
		}
	}
	return prefixes
}

// IsKernelPackage reports whether a package is (part of) the Linux kernel.
func IsKernelPackage(name string) bool {
	for _, prefix := range []string{"linux-image", "linux-modules", "linux-headers", "linux-generic", "linux-virtual", "linux-kvm", "linux-aws", "linux-azure", "linux-gcp", "linux-oracle", "linux-lowlatency"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return name == "linux-base"
}

// NeedrestartReport is the parsed output of `needrestart -b`.
type NeedrestartReport struct {
	RunningKernel  string
	ExpectedKernel string
	// KernelStatus: 1 current, 2 ABI-compatible upgrade, 3 version upgrade.
	KernelStatus     int
	MicrocodePending bool
	Services         []string
}

// ParseNeedrestartBatch parses `needrestart -b` output.
func ParseNeedrestartBatch(output string) NeedrestartReport {
	var report NeedrestartReport
	for _, line := range strings.Split(output, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ": ")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch key {
		case "NEEDRESTART-KCUR":
			report.RunningKernel = value
		case "NEEDRESTART-KEXP":
			report.ExpectedKernel = value
		case "NEEDRESTART-KSTA":
			report.KernelStatus, _ = strconv.Atoi(value)
		case "NEEDRESTART-UCSTA":
			report.MicrocodePending = value == "2"
		case "NEEDRESTART-SVC":
			if value != "" {
				report.Services = append(report.Services, value)
			}
		}
	}
	sort.Strings(report.Services)
	return report
}

var (
	changelogHeader = regexp.MustCompile(`^(\S+) \(([^)]+)\) [^;]*;\s*urgency=(\w+)`)
	cvePattern      = regexp.MustCompile(`CVE-\d{4}-\d{4,7}`)
)

// maxChangelogEntries bounds the search when the installed version never
// shows up in the changelog (for example a locally built package).
const maxChangelogEntries = 5

// ParseChangelogCVEs returns the CVE IDs fixed between the installed version
// and the newest changelog entry, plus the highest urgency among them.
func ParseChangelogCVEs(changelog string, installed string) ([]string, string) {
	installed = strings.TrimSpace(installed)
	seen := map[string]bool{}
	var cves []string
	urgency := ""
	entries := 0
	for _, line := range strings.Split(changelog, "\n") {
		if header := changelogHeader.FindStringSubmatch(line); header != nil {
			if header[2] == installed {
				break
			}
			entries++
			if entries > maxChangelogEntries {
				break
			}
			urgency = higherUrgency(urgency, strings.ToLower(header[3]))
			continue
		}
		if entries == 0 {
			continue
		}
		for _, cve := range cvePattern.FindAllString(line, -1) {
			if !seen[cve] {
				seen[cve] = true
				cves = append(cves, cve)
			}
		}
	}
	sort.Strings(cves)
	return cves, urgency
}

var urgencyRank = map[string]int{"low": 1, "medium": 2, "high": 3, "emergency": 4, "critical": 4}

func higherUrgency(current string, next string) string {
	if urgencyRank[next] > urgencyRank[current] {
		return next
	}
	return current
}

var scheduledShutdownPattern = regexp.MustCompile(`^\(st\)\s+"([^"]*)"\s+(\d+)`)

// ParseScheduledShutdown parses the login1 ScheduledShutdown property as
// printed by `busctl get-property`, for example `(st) "reboot" 1765620000000000`.
func ParseScheduledShutdown(output string) *ScheduledReboot {
	match := scheduledShutdownPattern.FindStringSubmatch(strings.TrimSpace(output))
	if match == nil || match[1] == "" {
		return nil
	}
	usec, err := strconv.ParseInt(match[2], 10, 64)
	if err != nil || usec == 0 {
		return nil
	}
	return &ScheduledReboot{Kind: match[1], At: usec / 1_000_000}
}

// ParsePM2DumpNames returns the app names saved in a PM2 dump.pm2 file.
func ParsePM2DumpNames(data []byte) ([]string, error) {
	var entries []struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, fmt.Errorf("decode pm2 dump: %w", err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.Name != "" {
			names = append(names, entry.Name)
		}
	}
	return names, nil
}

// UnsavedPM2Apps returns the online apps missing from the saved dump.
func UnsavedPM2Apps(processes []PM2Process, saved []string) []string {
	savedSet := map[string]bool{}
	for _, name := range saved {
		savedSet[name] = true
	}
	var missing []string
	seen := map[string]bool{}
	for _, process := range processes {
		if process.Status != "online" || savedSet[process.Name] || seen[process.Name] {
			continue
		}
		seen[process.Name] = true
		missing = append(missing, process.Name)
	}
	sort.Strings(missing)
	return missing
}

// CompareKernelVersions compares versions such as 7.0.0-44-generic by their
// numeric parts. It returns -1, 0 or 1.
func CompareKernelVersions(a string, b string) int {
	numbers := func(value string) []int {
		var parts []int
		for _, field := range regexp.MustCompile(`\d+`).FindAllString(value, -1) {
			number, _ := strconv.Atoi(field)
			parts = append(parts, number)
		}
		return parts
	}
	left, right := numbers(a), numbers(b)
	for i := 0; i < len(left) && i < len(right); i++ {
		if left[i] != right[i] {
			if left[i] < right[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(left) < len(right):
		return -1
	case len(left) > len(right):
		return 1
	}
	return 0
}

// KernelVersionFromPackage turns linux-image-7.0.0-48-generic into 7.0.0-48-generic.
func KernelVersionFromPackage(name string) string {
	version := strings.TrimPrefix(name, "linux-image-unsigned-")
	version = strings.TrimPrefix(version, "linux-image-")
	if version == name || version == "" || version[0] < '0' || version[0] > '9' {
		return ""
	}
	return version
}

// NextRebootTime returns the next occurrence of HH:MM after now, in now's zone.
func NextRebootTime(now time.Time, hhmm string) (time.Time, error) {
	if !rebootTimePattern.MatchString(hhmm) {
		return time.Time{}, fmt.Errorf("reboot time must be HH:MM, got %q", hhmm)
	}
	hour, _ := strconv.Atoi(hhmm[:2])
	minute, _ := strconv.Atoi(hhmm[3:])
	next := time.Date(now.Year(), now.Month(), now.Day(), hour, minute, 0, 0, now.Location())
	if !next.After(now) {
		next = next.AddDate(0, 0, 1)
	}
	return next, nil
}
