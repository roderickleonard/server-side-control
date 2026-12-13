//go:build linux

package system

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	changelogCacheDir   = "/var/cache/server-side-control/changelogs"
	changelogFetchLimit = 4
)

// aptEnv keeps apt quiet and non-interactive. needrestart only lists the
// services that use old libraries: restarting PM2 units mid-upgrade would
// resurrect apps from a possibly stale dump.
func aptEnv() []string {
	return append(os.Environ(),
		"DEBIAN_FRONTEND=noninteractive",
		"NEEDRESTART_MODE=l",
		"APT_LISTCHANGES_FRONTEND=none",
		"LC_ALL=C",
	)
}

var aptInstallOptions = []string{
	"-y",
	"-o", "Dpkg::Options::=--force-confdef",
	"-o", "Dpkg::Options::=--force-confold",
	"-o", "DPkg::Lock::Timeout=600",
}

func commandOutput(ctx context.Context, timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = aptEnv()
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return stdout.String(), fmt.Errorf("%s: %v: %s", name, err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

// CollectUpdatesStatus gathers everything the Maintenance page shows. Parts
// that fail are reported in Notes instead of failing the whole status.
func CollectUpdatesStatus(ctx context.Context) UpdatesStatus {
	status := UpdatesStatus{CollectedAt: time.Now().Unix()}
	note := func(format string, args ...any) {
		status.Notes = append(status.Notes, fmt.Sprintf(format, args...))
	}

	status.OS = readOSPrettyName()
	if release, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		status.RunningKernel = strings.TrimSpace(string(release))
	}
	status.LatestKernel = latestInstalledKernel(ctx)
	if status.LatestKernel != "" && status.RunningKernel != "" && CompareKernelVersions(status.LatestKernel, status.RunningKernel) > 0 {
		status.KernelPending = true
	}
	if _, err := os.Stat("/var/run/reboot-required"); err == nil {
		status.RebootRequired = true
		if data, err := os.ReadFile("/var/run/reboot-required.pkgs"); err == nil {
			status.RebootPackages = uniqueLines(string(data))
		}
	}
	status.ListsUpdatedAt = aptListsUpdatedAt()

	if output, err := commandOutput(ctx, time.Minute, "apt", "list", "--upgradable"); err != nil {
		note("Could not list upgradable packages: %v", err)
	} else {
		status.Packages = ParseAptUpgradable(output)
	}
	attachSecurityDetails(ctx, &status, note)

	status.Livepatch = livepatchStatus(ctx)
	if _, err := exec.LookPath("needrestart"); err == nil {
		if output, err := commandOutput(ctx, time.Minute, "needrestart", "-b"); err == nil {
			report := ParseNeedrestartBatch(output)
			status.ServicesNeedingRestart = report.Services
			status.MicrocodePending = report.MicrocodePending
			if report.KernelStatus >= 2 {
				status.KernelPending = true
			}
		}
	}
	status.AutoUpdates = autoUpdatesStatus(ctx)
	if output, err := commandOutput(ctx, 10*time.Second, "busctl", "get-property", "org.freedesktop.login1", "/org/freedesktop/login1", "org.freedesktop.login1.Manager", "ScheduledShutdown"); err == nil {
		status.ScheduledReboot = ParseScheduledShutdown(output)
	}
	status.PM2 = collectPM2BootStatus(ctx, note)
	for _, pkg := range status.Packages {
		if strings.HasPrefix(pkg.Name, "mysql-server") {
			status.MySQLRestart = true
		}
	}
	return status
}

func readOSPrettyName() string {
	data, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if value, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
			return strings.Trim(value, `"`)
		}
	}
	return ""
}

func latestInstalledKernel(ctx context.Context) string {
	output, err := commandOutput(ctx, 30*time.Second, "dpkg-query", "-W", "-f=${Package}\t${db:Status-Abbrev}\n", "linux-image-*")
	if err != nil && output == "" {
		return ""
	}
	latest := ""
	for _, line := range strings.Split(output, "\n") {
		name, state, ok := strings.Cut(line, "\t")
		if !ok || !strings.HasPrefix(state, "ii") {
			continue
		}
		version := KernelVersionFromPackage(name)
		if version != "" && (latest == "" || CompareKernelVersions(version, latest) > 0) {
			latest = version
		}
	}
	return latest
}

func aptListsUpdatedAt() int64 {
	for _, path := range []string{"/var/lib/apt/periodic/update-success-stamp", "/var/lib/apt/lists"} {
		if info, err := os.Stat(path); err == nil {
			return info.ModTime().Unix()
		}
	}
	return 0
}

func uniqueLines(text string) []string {
	seen := map[string]bool{}
	var lines []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !seen[line] {
			seen[line] = true
			lines = append(lines, line)
		}
	}
	return lines
}

// attachSecurityDetails fills in source packages and the CVEs each security
// update fixes, read from the package changelogs (cached per version).
func attachSecurityDetails(ctx context.Context, status *UpdatesStatus, note func(string, ...any)) {
	var security []string
	for _, pkg := range status.Packages {
		if pkg.Security {
			security = append(security, pkg.Name)
		}
	}
	status.SecurityCount = len(security)
	if len(security) == 0 {
		return
	}
	sources := map[string]string{}
	args := append([]string{"-W", "-f=${Package}\t${source:Package}\n"}, security...)
	if output, err := commandOutput(ctx, 30*time.Second, "dpkg-query", args...); err == nil || output != "" {
		for _, line := range strings.Split(output, "\n") {
			if name, source, ok := strings.Cut(line, "\t"); ok && source != "" {
				sources[name] = source
			}
		}
	}

	type changelogKey struct{ source, binary, installed, candidate string }
	keys := map[string]changelogKey{}
	for i := range status.Packages {
		pkg := &status.Packages[i]
		if !pkg.Security {
			continue
		}
		pkg.Source = sources[pkg.Name]
		if pkg.Source == "" {
			pkg.Source = pkg.Name
		}
		id := pkg.Source + "_" + pkg.Candidate
		if _, ok := keys[id]; !ok {
			keys[id] = changelogKey{source: pkg.Source, binary: pkg.Name, installed: pkg.Installed, candidate: pkg.Candidate}
		}
	}

	type result struct {
		cves    []string
		urgency string
	}
	results := map[string]result{}
	var (
		mu       sync.Mutex
		wg       sync.WaitGroup
		failures []string
	)
	limit := make(chan struct{}, changelogFetchLimit)
	for id, key := range keys {
		wg.Add(1)
		go func(id string, key changelogKey) {
			defer wg.Done()
			limit <- struct{}{}
			defer func() { <-limit }()
			cves, urgency, err := changelogCVEs(ctx, key.binary, key.installed, key.candidate)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				failures = append(failures, key.source)
				return
			}
			results[id] = result{cves: cves, urgency: urgency}
		}(id, key)
	}
	wg.Wait()
	if len(failures) > 0 {
		sort.Strings(failures)
		note("CVE details could not be downloaded for: %s", strings.Join(failures, ", "))
	}

	unique := map[string]bool{}
	for i := range status.Packages {
		pkg := &status.Packages[i]
		if res, ok := results[pkg.Source+"_"+pkg.Candidate]; ok {
			pkg.CVEs = res.cves
			pkg.Urgency = res.urgency
			for _, cve := range res.cves {
				unique[cve] = true
			}
		}
	}
	status.CVECount = len(unique)
}

var cacheNameUnsafe = regexp.MustCompile(`[^A-Za-z0-9.+~_-]`)

type changelogCacheEntry struct {
	CVEs    []string `json:"cves"`
	Urgency string   `json:"urgency"`
}

func changelogCVEs(ctx context.Context, binary string, installed string, candidate string) ([]string, string, error) {
	cachePath := filepath.Join(changelogCacheDir, cacheNameUnsafe.ReplaceAllString(binary+"_"+installed+"_"+candidate, "_")+".json")
	if data, err := os.ReadFile(cachePath); err == nil {
		var entry changelogCacheEntry
		if json.Unmarshal(data, &entry) == nil {
			return entry.CVEs, entry.Urgency, nil
		}
	}
	output, err := commandOutput(ctx, 30*time.Second, "apt-get", "changelog", "-qq", binary+"="+candidate)
	if err != nil {
		return nil, "", err
	}
	cves, urgency := ParseChangelogCVEs(output, installed)
	if payload, err := json.Marshal(changelogCacheEntry{CVEs: cves, Urgency: urgency}); err == nil {
		if os.MkdirAll(changelogCacheDir, 0o755) == nil {
			_ = os.WriteFile(cachePath, payload, 0o644)
		}
	}
	return cves, urgency, nil
}

func livepatchStatus(ctx context.Context) string {
	if _, err := exec.LookPath("pro"); err != nil {
		return ""
	}
	output, err := commandOutput(ctx, 30*time.Second, "pro", "status", "--format", "json")
	if err != nil {
		return ""
	}
	var payload struct {
		Attached bool `json:"attached"`
		Services []struct {
			Name     string `json:"name"`
			Status   string `json:"status"`
			Entitled string `json:"entitled"`
		} `json:"services"`
	}
	if json.Unmarshal([]byte(output), &payload) != nil {
		return ""
	}
	if !payload.Attached {
		return "not attached"
	}
	for _, service := range payload.Services {
		if service.Name == "livepatch" {
			if service.Status != "" {
				return service.Status
			}
			return service.Entitled
		}
	}
	return ""
}

func autoUpdatesStatus(ctx context.Context) AutoUpdatesStatus {
	var status AutoUpdatesStatus
	if _, err := os.Stat("/usr/bin/unattended-upgrade"); err == nil {
		status.Installed = true
	}
	if output, err := commandOutput(ctx, 10*time.Second, "apt-config", "dump"); err == nil {
		status.Blacklist = ParseAptConfigBlacklist(output)
		for _, line := range strings.Split(output, "\n") {
			line = strings.TrimSpace(line)
			switch {
			case strings.HasPrefix(line, `APT::Periodic::Unattended-Upgrade "`):
				status.Enabled = !strings.HasPrefix(line, `APT::Periodic::Unattended-Upgrade "0"`)
			case strings.HasPrefix(line, `APT::Periodic::Update-Package-Lists "`):
				status.ListsDaily = !strings.HasPrefix(line, `APT::Periodic::Update-Package-Lists "0"`)
			}
		}
	}
	status.Enabled = status.Enabled && status.Installed
	if file, err := os.Open("/var/log/unattended-upgrades/unattended-upgrades.log"); err == nil {
		defer file.Close()
		last := ""
		scanner := bufio.NewScanner(file)
		scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for scanner.Scan() {
			if line := scanner.Text(); len(line) >= 19 && line[4] == '-' {
				last = line
			}
		}
		if len(last) >= 19 {
			status.LastRun = last[:19]
		}
	}
	return status
}

// pm2Users lists regular accounts that have a PM2 home.
func pm2Users() ([]struct{ name, home string }, error) {
	file, err := os.Open("/etc/passwd")
	if err != nil {
		return nil, fmt.Errorf("read /etc/passwd: %w", err)
	}
	defer file.Close()
	var users []struct{ name, home string }
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Split(scanner.Text(), ":")
		if len(fields) < 7 {
			continue
		}
		uid, err := strconv.Atoi(fields[2])
		if err != nil || uid < 1000 || uid >= 65534 || !usernamePattern.MatchString(fields[0]) {
			continue
		}
		if info, err := os.Stat(filepath.Join(fields[5], ".pm2")); err == nil && info.IsDir() {
			users = append(users, struct{ name, home string }{fields[0], fields[5]})
		}
	}
	return users, scanner.Err()
}

func collectPM2BootStatus(ctx context.Context, note func(string, ...any)) []PM2BootStatus {
	users, err := pm2Users()
	if err != nil {
		note("Could not list PM2 users: %v", err)
		return nil
	}
	statuses := make([]PM2BootStatus, len(users))
	var wg sync.WaitGroup
	for i, user := range users {
		wg.Add(1)
		go func(i int, name string, home string) {
			defer wg.Done()
			entry := PM2BootStatus{User: name, Home: home}
			processes, err := NewPM2Manager().Processes(name)
			if err == nil {
				for _, process := range processes {
					if process.Status == "online" {
						entry.Online++
					}
				}
			}
			if output, _ := commandOutput(ctx, 10*time.Second, "systemctl", "is-enabled", "pm2-"+name+".service"); strings.TrimSpace(output) == "enabled" {
				entry.StartupEnabled = true
			}
			dumpPath := filepath.Join(home, ".pm2", "dump.pm2")
			if info, err := os.Stat(dumpPath); err == nil {
				entry.SavedAt = info.ModTime().Unix()
				if data, err := os.ReadFile(dumpPath); err == nil {
					if names, err := ParsePM2DumpNames(data); err == nil {
						entry.Saved = true
						entry.Unsaved = UnsavedPM2Apps(processes, names)
					}
				}
			} else {
				entry.Unsaved = UnsavedPM2Apps(processes, nil)
			}
			statuses[i] = entry
		}(i, user.name, user.home)
	}
	wg.Wait()
	return statuses
}

// RefreshPackageLists runs apt-get update.
func RefreshPackageLists(ctx context.Context) (string, error) {
	output, err := commandOutput(ctx, 5*time.Minute, "apt-get", "update", "-o", "DPkg::Lock::Timeout=120")
	return output, err
}

// ApplyUpdatesJob is the maintenance.apply_updates job handler.
func ApplyUpdatesJob(ctx context.Context, job *JobContext) error {
	var spec ApplyUpdatesSpec
	if err := json.Unmarshal(job.Spec, &spec); err != nil {
		return fmt.Errorf("decode job spec: %w", err)
	}
	if err := spec.Validate(); err != nil {
		return err
	}
	// apt must never be killed half way, so it does not follow ctx.
	run := func(name string, args ...string) error {
		job.Logf("$ %s %s", name, strings.Join(args, " "))
		cmd := exec.Command(name, args...)
		cmd.Env = aptEnv()
		cmd.Stdout = job.Log
		cmd.Stderr = job.Log
		return cmd.Run()
	}

	job.Step("Refreshing package lists")
	if err := run("apt-get", "update", "-o", "DPkg::Lock::Timeout=600"); err != nil {
		return fmt.Errorf("apt-get update: %w", err)
	}
	output, err := commandOutput(context.Background(), time.Minute, "apt", "list", "--upgradable")
	if err != nil {
		return err
	}
	selected, skipped := spec.SelectUpdates(ParseAptUpgradable(output))
	for _, pkg := range skipped {
		job.Logf("Skipped (excluded): %s %s -> %s", pkg.Name, pkg.Installed, pkg.Candidate)
	}
	if len(selected) == 0 {
		job.Logf("Nothing to install.")
		return nil
	}

	names := make([]string, 0, len(selected))
	for _, pkg := range selected {
		names = append(names, pkg.Name)
	}
	job.Step(fmt.Sprintf("Installing %d package updates", len(names)))
	args := append([]string{"install", "--only-upgrade"}, aptInstallOptions...)
	args = append(args, names...)
	if err := run("apt-get", args...); err != nil {
		return fmt.Errorf("apt-get install: %w", err)
	}

	job.Step("Checking the result")
	if _, err := os.Stat("/var/run/reboot-required"); err == nil {
		job.Logf("A reboot is required to finish the update (new kernel or core libraries).")
	} else {
		job.Logf("No reboot required.")
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return nil
}

// ScheduleReboot schedules, or cancels, a reboot with shutdown(8).
func ScheduleReboot(ctx context.Context, request RebootRequest) (*ScheduledReboot, error) {
	if err := request.Validate(); err != nil {
		return nil, err
	}
	const message = "Server Side Control: reboot requested from the panel"
	var args []string
	switch request.Mode {
	case "soon":
		args = []string{"-r", "+1", message}
	case "at":
		args = []string{"-r", request.At, message}
	case "cancel":
		args = []string{"-c", "Server Side Control: reboot cancelled"}
	}
	if _, err := commandOutput(ctx, 30*time.Second, "shutdown", args...); err != nil {
		return nil, err
	}
	output, err := commandOutput(ctx, 10*time.Second, "busctl", "get-property", "org.freedesktop.login1", "/org/freedesktop/login1", "org.freedesktop.login1.Manager", "ScheduledShutdown")
	if err != nil {
		return nil, nil
	}
	return ParseScheduledShutdown(output), nil
}

// EnsurePM2Startup makes a user's PM2 apps start on boot: it installs the
// pm2-<user> systemd unit and saves the current process list.
func EnsurePM2Startup(ctx context.Context, user string) (string, error) {
	user = strings.TrimSpace(user)
	if !usernamePattern.MatchString(user) {
		return "", ErrInvalidRunAsUser
	}
	users, err := pm2Users()
	if err != nil {
		return "", err
	}
	home := ""
	for _, entry := range users {
		if entry.name == user {
			home = entry.home
		}
	}
	if home == "" {
		return "", fmt.Errorf("%s has no PM2 home", user)
	}
	pm2, err := exec.LookPath("pm2")
	if err != nil {
		return "", errors.New("pm2 is not installed globally")
	}
	var log strings.Builder
	output, err := commandOutput(ctx, 2*time.Minute, pm2, "startup", "systemd", "-u", user, "--hp", home)
	log.WriteString(output)
	if err != nil {
		return log.String(), fmt.Errorf("pm2 startup: %w", err)
	}
	saved, err := runPM2(user, "save")
	log.WriteString(saved)
	if err != nil {
		return log.String(), err
	}
	return strings.TrimSpace(log.String()), nil
}
