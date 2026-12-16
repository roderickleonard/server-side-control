//go:build linux

package system

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// MigrationDeps carries what the migration needs from the panel config.
type MigrationDeps struct {
	DNS               DNSManager
	MySQLDefaultsFile string
}

const (
	migrationMarker = "/var/lib/server-side-control-migrated-from"
	// migrationLiveMarker is written on the new server once DNS points there.
	migrationLiveMarker = "/var/lib/server-side-control-migration-live"
)

// migrationPanelMySQLConfigs hold the MySQL tuning the panel manages.
var migrationPanelMySQLConfigs = []string{"/etc/mysql/conf.d/server-side-control.cnf", "/etc/mysql/mysql.conf.d/zzz-server-side-control.cnf"}

var migrationSystemDBUsers = []string{"mysql.sys", "mysql.session", "mysql.infoschema", "debian-sys-maint"}

// ── SSH key ──

// EnsureMigrationKey creates the panel's migration key on first use.
func EnsureMigrationKey(ctx context.Context) (MigrationKeyInfo, error) {
	if err := os.MkdirAll(MigrationDir, 0o700); err != nil {
		return MigrationKeyInfo{}, fmt.Errorf("create %s: %w", MigrationDir, err)
	}
	if _, err := os.Stat(MigrationKeyPath); errors.Is(err, os.ErrNotExist) {
		host, _ := os.Hostname()
		if _, err := commandOutput(ctx, 30*time.Second, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "server-side-control-migration@"+host, "-f", MigrationKeyPath); err != nil {
			return MigrationKeyInfo{}, err
		}
	}
	public, err := os.ReadFile(MigrationKeyPath + ".pub")
	if err != nil {
		return MigrationKeyInfo{}, fmt.Errorf("read public key: %w", err)
	}
	fingerprint, _ := commandOutput(ctx, 10*time.Second, "ssh-keygen", "-l", "-f", MigrationKeyPath+".pub")
	fields := strings.Fields(fingerprint)
	info := MigrationKeyInfo{PublicKey: strings.TrimSpace(string(public))}
	if len(fields) > 1 {
		info.Fingerprint = fields[1]
	}
	return info, nil
}

// ── SSH transport ──

type migrationSSH struct {
	target MigrationTarget
	strict bool
}

func (s migrationSSH) options() []string {
	hostKey := "yes"
	if !s.strict {
		hostKey = "accept-new"
	}
	return []string{
		"-i", MigrationKeyPath,
		"-p", strconv.Itoa(s.target.Port),
		"-o", "BatchMode=yes",
		"-o", "IdentitiesOnly=yes",
		"-o", "UserKnownHostsFile=" + MigrationKnownHosts,
		"-o", "StrictHostKeyChecking=" + hostKey,
		"-o", "ConnectTimeout=15",
		"-o", "ServerAliveInterval=30",
		"-o", "ServerAliveCountMax=6",
		"-o", "LogLevel=ERROR",
	}
}

func (s migrationSSH) login() string {
	return s.target.User + "@" + s.target.Host
}

func (s migrationSSH) rsyncDest(path string) string {
	host := s.target.Host
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		host = "[" + host + "]"
	}
	return s.target.User + "@" + host + ":" + path
}

func (s migrationSSH) sudo() string {
	if s.target.User == "root" {
		return ""
	}
	return "sudo -n "
}

// command builds an ssh command that runs `remote` on the new server.
func (s migrationSSH) command(ctx context.Context, remote string) *exec.Cmd {
	args := append(s.options(), s.login(), "--", remote)
	return exec.CommandContext(ctx, "ssh", args...)
}

// script runs a bash script as root on the new server.
func (s migrationSSH) script(ctx context.Context, log io.Writer, script string) error {
	cmd := s.command(ctx, s.sudo()+"bash -s")
	cmd.Stdin = strings.NewReader("set -o pipefail\n" + script)
	if log == nil {
		log = io.Discard
	}
	cmd.Stdout = log
	cmd.Stderr = log
	return cmd.Run()
}

func (s migrationSSH) scriptOutput(ctx context.Context, script string, asRoot bool) (string, error) {
	prefix := ""
	if asRoot {
		prefix = s.sudo()
	}
	cmd := s.command(ctx, prefix+"bash -s")
	cmd.Stdin = strings.NewReader(script)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return stdout.String(), sshError(err, stderr.String())
	}
	return stdout.String(), nil
}

func sshError(err error, stderr string) error {
	stderr = strings.TrimSpace(stderr)
	switch {
	case strings.Contains(stderr, "Permission denied"):
		return errors.New("the new server refused the panel's key; add the public key to ~/.ssh/authorized_keys of the SSH user")
	case strings.Contains(stderr, "REMOTE HOST IDENTIFICATION HAS CHANGED"), strings.Contains(stderr, "Host key verification failed"):
		return errors.New("the new server's SSH host key changed since the check; run the check again")
	case strings.Contains(stderr, "Connection refused"), strings.Contains(stderr, "timed out"), strings.Contains(stderr, "No route to host"), strings.Contains(stderr, "Could not resolve"):
		return fmt.Errorf("cannot reach the new server: %s", stderr)
	case stderr != "":
		return fmt.Errorf("%v: %s", err, stderr)
	}
	return err
}

// ── Probe and inventory ──

const migrationProbeScript = `set +e
echo "hostname=$(hostname)"
if [ -r /etc/os-release ]; then . /etc/os-release; echo "os_id=$ID"; echo "os_version=$VERSION_ID"; echo "os_name=$PRETTY_NAME"; fi
echo "arch=$(dpkg --print-architecture 2>/dev/null || uname -m)"
echo "cpus=$(nproc)"
echo "mem_kb=$(awk '/MemTotal/{print $2}' /proc/meminfo)"
echo "disk_free_kb=$(df -Pk / | awk 'NR==2{print $4}')"
echo "login_home=$HOME"
if [ "$(id -u)" = 0 ] || sudo -n true 2>/dev/null; then echo privileged=yes; else echo privileged=no; fi
ss -Htln 2>/dev/null | awk '{print $4}' | sed -E 's/.*:([0-9]+)$/listen=\1/'
[ -e /etc/server-side-control ] && echo panel=yes || echo panel=no
command -v mysqld >/dev/null 2>&1 && echo mysql=yes || echo mysql=no
echo "site_configs=$(ls /etc/nginx/sites-enabled 2>/dev/null | grep -vx default | wc -l)"
if timeout 10 bash -c 'exec 3<>/dev/tcp/archive.ubuntu.com/80' 2>/dev/null; then echo apt=yes; else echo apt=no; fi
ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | sed 's/^/ipv4=/'
getent passwd | awk -F: '$3>=1000 && $3<65534 {print "user="$1":"$3}'
getent group | awk -F: '$3>=1000 && $3<65534 {print "group="$1":"$3}'
[ -r ` + migrationMarker + ` ] && echo "migrated_from=$(cat ` + migrationMarker + ` 2>/dev/null || sudo -n cat ` + migrationMarker + `)"
[ -e ` + migrationLiveMarker + ` ] && echo "migration_live=$(cat ` + migrationLiveMarker + ` 2>/dev/null || echo yes)"
true
`

func probeTarget(ctx context.Context, ssh migrationSSH) (TargetFacts, error) {
	output, err := ssh.scriptOutput(ctx, migrationProbeScript, false)
	if err != nil {
		return TargetFacts{}, err
	}
	facts := ParseTargetProbe(output)
	if facts.OSID == "" && facts.Arch == "" {
		return facts, errors.New("the new server answered, but the check script printed nothing; is bash installed?")
	}
	return facts, nil
}

func machineID() string {
	content, _ := os.ReadFile("/etc/machine-id")
	return strings.TrimSpace(string(content))
}

func sourceMySQL(ctx context.Context, defaultsFile string, timeout time.Duration, query string) (string, error) {
	args := []string{}
	if defaultsFile != "" {
		if _, err := os.Stat(defaultsFile); err == nil {
			args = append(args, "--defaults-extra-file="+defaultsFile)
		}
	}
	args = append(args, "-NBr", "-e", query)
	return commandOutput(ctx, timeout, "mysql", args...)
}

func sqlString(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	return "'" + strings.ReplaceAll(value, "'", `\'`) + "'"
}

// CollectSourceInventory lists what a migration would move.
func CollectSourceInventory(ctx context.Context, deps MigrationDeps) (SourceInventory, error) {
	var inv SourceInventory
	inv.Hostname, _ = os.Hostname()
	if content, err := os.ReadFile("/etc/os-release"); err == nil {
		values := parseOSRelease(string(content))
		inv.OSID, inv.OSVersion, inv.OSName = values["ID"], values["VERSION_ID"], values["PRETTY_NAME"]
	}
	if arch, err := commandOutput(ctx, 5*time.Second, "dpkg", "--print-architecture"); err == nil {
		inv.Arch = strings.TrimSpace(arch)
	}
	if cpus, err := commandOutput(ctx, 5*time.Second, "nproc"); err == nil {
		inv.CPUs, _ = strconv.Atoi(strings.TrimSpace(cpus))
	}
	if meminfo, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, line := range strings.Split(string(meminfo), "\n") {
			if fields := strings.Fields(line); len(fields) > 1 && fields[0] == "MemTotal:" {
				kb, _ := strconv.ParseInt(fields[1], 10, 64)
				inv.MemoryMB = kb / 1024
			}
		}
	}
	inv.UsedBytes = migrationUsedBytes(ctx)
	if addrs, err := commandOutput(ctx, 5*time.Second, "ip", "-o", "addr", "show", "scope", "global"); err == nil {
		inv.IPv4, inv.IPv6 = ParseIPAddrs(addrs)
		inv.LocalIPv4 = ParseLocalIPv4(addrs)
	}
	if passwd, err := os.ReadFile("/etc/passwd"); err == nil {
		inv.Users = ParseMigrationUsers(string(passwd))
	}

	dbs, err := sourceMySQL(ctx, deps.MySQLDefaultsFile, 30*time.Second, "SELECT s.schema_name, COALESCE(SUM(t.data_length+t.index_length),0) FROM information_schema.schemata s LEFT JOIN information_schema.tables t ON t.table_schema=s.schema_name WHERE s.schema_name NOT IN ('mysql','information_schema','performance_schema','sys') GROUP BY s.schema_name ORDER BY s.schema_name")
	if err == nil {
		inv.MySQLAdminOK = true
		for _, line := range strings.Split(strings.TrimSpace(dbs), "\n") {
			fields := strings.Split(line, "\t")
			if len(fields) == 2 && fields[0] != "" {
				size, _ := strconv.ParseInt(fields[1], 10, 64)
				inv.Databases = append(inv.Databases, MigrationDatabase{Name: fields[0], Bytes: size})
			}
		}
		if users, err := migrationDBUsers(ctx, deps.MySQLDefaultsFile); err == nil {
			inv.DBUsers = len(users)
		}
	}

	if config, err := commandOutput(ctx, 20*time.Second, "nginx", "-T"); err == nil {
		inv.Domains = ParseNginxServerNames(config)
		inv.Sites = ParseNginxSites(config)
		inv.SiteRoots = MigrationCopyRoots(ParseNginxRoots(config))
	}
	if manual, err := commandOutput(ctx, 20*time.Second, "apt-mark", "showmanual"); err == nil {
		inv.Packages = FilterMigrationPackages(strings.Split(manual, "\n"))
		inv.OtherPackages = MigrationOtherPackages(strings.Split(manual, "\n"))
	}
	inv.Groups = migrationGroups()
	if users, err := pm2Users(); err == nil {
		for _, user := range users {
			inv.PM2Users = append(inv.PM2Users, user.name)
		}
	}
	inv.Services = migrationActiveServices(ctx)
	inv.Unmanaged = migrationUnmanagedServices(ctx)
	if _, err := exec.LookPath("ufw"); err == nil {
		if status, err := commandOutput(ctx, 10*time.Second, "ufw", "status"); err == nil {
			inv.FirewallOn, inv.FirewallSSH = ParseUFWStatus(status)
		}
	}
	inv.Paths = migrationCopyPaths(inv)
	return inv, nil
}

// migrationGroups lists the regular groups that are recreated there.
func migrationGroups() []MigrationGroup {
	content, err := os.ReadFile("/etc/group")
	if err != nil {
		return nil
	}
	return ParseMigrationGroups(string(content))
}

func parseOSRelease(content string) map[string]string {
	values := map[string]string{}
	for _, line := range strings.Split(content, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok {
			values[key] = strings.Trim(value, `"`)
		}
	}
	return values
}

func migrationUsedBytes(ctx context.Context) int64 {
	output, err := commandOutput(ctx, 10*time.Second, "df", "-Pk", "/", "/home", "/var/lib/mysql", "/var/www")
	if err != nil {
		return 0
	}
	seen := map[string]bool{}
	var total int64
	for _, line := range strings.Split(output, "\n")[1:] {
		fields := strings.Fields(line)
		if len(fields) < 6 || seen[fields[0]] {
			continue
		}
		seen[fields[0]] = true
		used, _ := strconv.ParseInt(fields[2], 10, 64)
		total += used * 1024
	}
	return total
}

func migrationActiveServices(ctx context.Context) []string {
	output, err := commandOutput(ctx, 10*time.Second, "systemctl", "list-units", "--type=service", "--state=active", "--no-legend", "--plain")
	if err != nil {
		return nil
	}
	var services []string
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		name := strings.TrimSuffix(fields[0], ".service")
		switch {
		case name == "nginx", name == "mysql", name == "redis-server", name == "supervisor", name == "cron", name == "server-side-control",
			strings.HasPrefix(name, "php") && strings.HasSuffix(name, "-fpm"), strings.HasPrefix(name, "pm2-"):
			services = append(services, name)
		}
	}
	sort.Strings(services)
	return services
}

// migrationUnmanagedServices lists services someone installed by hand, and
// well-known daemons the panel does not move.
func migrationUnmanagedServices(ctx context.Context) []string {
	seen := map[string]bool{}
	var out []string
	entries, _ := os.ReadDir("/etc/systemd/system")
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".service") || entry.Type()&os.ModeSymlink != 0 || entry.IsDir() {
			continue
		}
		base := strings.TrimSuffix(name, ".service")
		if strings.HasPrefix(base, "pm2-") || strings.HasPrefix(base, "server-side-control") || strings.HasPrefix(base, "ssc-job-") || strings.HasPrefix(base, "snap-") {
			continue
		}
		base = strings.TrimSuffix(base, "@")
		if !seen[base] {
			seen[base] = true
			out = append(out, base)
		}
	}
	for _, daemon := range []string{"postgresql", "mongod", "docker", "postfix", "dovecot", "exim4", "elasticsearch", "rabbitmq-server", "mariadb", "apache2"} {
		if seen[daemon] {
			continue
		}
		if output, _ := commandOutput(ctx, 5*time.Second, "systemctl", "is-active", daemon); strings.TrimSpace(output) == "active" {
			seen[daemon] = true
			out = append(out, daemon)
		}
	}
	sort.Strings(out)
	return out
}

type migrationPath struct {
	path           string
	ignoreExisting bool
	noDelete       bool
}

var migrationFixedPaths = []migrationPath{
	{path: "/etc/nginx/"},
	{path: "/etc/letsencrypt/"},
	{path: "/etc/php/"},
	{path: "/etc/supervisor/"},
	{path: "/etc/redis/"},
	{path: "/var/lib/redis/"},
	{path: "/etc/cron.d/", noDelete: true},
	{path: "/var/spool/cron/crontabs/"},
	{path: "/etc/server-side-control/"},
	{path: "/var/lib/server-side-control/"},
	{path: "/opt/server-side-control/"},
	{path: "/usr/local/", noDelete: true},
	{path: "/usr/lib/node_modules/"},
	{path: "/etc/sudoers.d/", ignoreExisting: true, noDelete: true},
	{path: "/var/www/"},
	{path: "/home/"},
}

func migrationCopyPaths(inv SourceInventory) []string {
	var paths []string
	for _, entry := range migrationFixedPaths {
		if _, err := os.Stat(entry.path); err == nil {
			paths = append(paths, entry.path)
		}
	}
	for _, root := range inv.SiteRoots {
		if _, err := os.Stat(root); err == nil {
			paths = append(paths, root+"/")
		}
	}
	return paths
}

func migrationDBUsers(ctx context.Context, defaultsFile string) ([][2]string, error) {
	output, err := sourceMySQL(ctx, defaultsFile, 30*time.Second, "SELECT user, host FROM mysql.user WHERE user <> '' ORDER BY user, host")
	if err != nil {
		return nil, err
	}
	var users [][2]string
	for _, line := range strings.Split(strings.TrimSpace(output), "\n") {
		fields := strings.Split(line, "\t")
		if len(fields) != 2 || containsString(migrationSystemDBUsers, fields[0]) {
			continue
		}
		users = append(users, [2]string{fields[0], fields[1]})
	}
	return users, nil
}

// ── Preflight ──

// CollectMigrationPreflight connects to the new server and checks it.
func CollectMigrationPreflight(ctx context.Context, target MigrationTarget, keep []string, deps MigrationDeps) (MigrationPreflight, error) {
	if err := target.Normalize(); err != nil {
		return MigrationPreflight{}, err
	}
	keep, err := NormalizeMigrationKeep(keep)
	if err != nil {
		return MigrationPreflight{}, err
	}
	if _, err := EnsureMigrationKey(ctx); err != nil {
		return MigrationPreflight{}, err
	}
	// Every check trusts the host key it sees now; the job then insists on it.
	_, _ = commandOutput(ctx, 10*time.Second, "ssh-keygen", "-R", migrationKnownHostsName(target), "-f", MigrationKnownHosts)
	ssh := migrationSSH{target: target}
	facts, err := probeTarget(ctx, ssh)
	if err != nil {
		return MigrationPreflight{}, err
	}
	source, err := CollectSourceInventory(ctx, deps)
	if err != nil {
		return MigrationPreflight{}, err
	}
	source, kept, err := ApplyMigrationKeep(source, keep)
	if err != nil {
		return MigrationPreflight{}, err
	}
	result := MigrationPreflight{Target: target, TargetFacts: facts, Source: source}
	result.Checks = EvaluatePreflight(source, migrationTargetForChecks(facts), target.Port)
	if len(keep) > 0 {
		result.Checks = append(result.Checks, migrationKeepCheck(keep, kept))
	}
	if keys := migrationHostKeys(ctx, target); len(keys) > 0 {
		result.Checks = append(result.Checks, PreflightCheck{ID: "hostkey", Label: "SSH host key", Detail: "The panel trusts " + strings.Join(keys, ", ") + ". Compare it with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the new server before you start.", Status: "ok"})
	}
	if facts.Extra["migrated_from"] == machineID() && machineID() != "" && facts.Extra["migration_live"] == "" {
		result.Checks = append(result.Checks, PreflightCheck{ID: "resume", Label: "Earlier attempt", Detail: "This server was the target of an earlier migration from here; running again updates it.", Status: "ok"})
	}
	result.SuggestedIP = suggestTargetIP(target.Host, facts.IPv4)
	plan, manual, dnsErr := migrationDNSPlan(deps.DNS, source, kept, result.SuggestedIP)
	result.DNS, result.DNSManual = plan, manual
	if dnsErr != nil {
		result.DNSError = dnsErr.Error()
	}
	result.Ready = PreflightReady(result.Checks)
	return result, nil
}

// migrationTargetForChecks lets a repeated migration pass the "fresh server"
// check: the services it finds there are the ones the first attempt installed.
func migrationTargetForChecks(facts TargetFacts) TargetFacts {
	if id := machineID(); id != "" && facts.Extra["migrated_from"] == id {
		facts.PanelPresent = false
		facts.SiteConfigs = 0
		facts.Listening = nil
	}
	return facts
}

// migrationHostKeys returns the fingerprints the panel stored for the target.
func migrationHostKeys(ctx context.Context, target MigrationTarget) []string {
	output, err := commandOutput(ctx, 10*time.Second, "ssh-keygen", "-l", "-F", migrationKnownHostsName(target), "-f", MigrationKnownHosts)
	if err != nil {
		return nil
	}
	var keys []string
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && strings.HasPrefix(fields[2], "SHA256:") {
			keys = append(keys, fields[1]+" "+fields[2])
		}
	}
	return keys
}

func migrationKnownHostsName(target MigrationTarget) string {
	if target.Port == 22 {
		return target.Host
	}
	return "[" + target.Host + "]:" + strconv.Itoa(target.Port)
}

func suggestTargetIP(host string, addrs []string) string {
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		return ip.String()
	}
	for _, addr := range addrs {
		if ip := net.ParseIP(addr); ip != nil && !ip.IsPrivate() {
			return addr
		}
	}
	if resolved, err := net.LookupIP(host); err == nil {
		for _, ip := range resolved {
			if ip.To4() != nil {
				return ip.String()
			}
		}
	}
	return ""
}

func migrationDNSPlan(dns DNSManager, source SourceInventory, kept []string, newIP string) ([]DNSPlanItem, []string, error) {
	if dns == nil || !dns.Configured() {
		_, manual := PlanDNSCutover(nil, source.IPv4, source.IPv6, newIP, source.Domains, kept)
		return nil, manual, errors.New("Route 53 is not set up in the panel; change DNS by hand")
	}
	zones, err := dns.ListHostedZones()
	if err != nil {
		_, manual := PlanDNSCutover(nil, source.IPv4, source.IPv6, newIP, source.Domains, kept)
		return nil, manual, fmt.Errorf("read Route 53 zones: %w", err)
	}
	records := map[DNSHostedZone][]DNSRecord{}
	for _, zone := range zones {
		if zone.PrivateZone {
			continue
		}
		list, err := dns.ListRecords(zone.ID)
		if err != nil {
			return nil, nil, fmt.Errorf("read records of %s: %w", zone.Name, err)
		}
		records[zone] = list
	}
	plan, manual := PlanDNSCutover(records, source.IPv4, source.IPv6, newIP, source.Domains, kept)
	return plan, manual, nil
}

// ── DNS state kept with the job ──

type migrationDNSState struct {
	NewIP     string        `json:"new_ip"`
	Items     []DNSPlanItem `json:"items"`
	LoweredAt int64         `json:"lowered_at"`
	Switched  bool          `json:"switched"`
	// Verified is set once the final sync ran and every site answered on the
	// new server after it; only then may DNS point there.
	Verified bool            `json:"verified"`
	Target   MigrationTarget `json:"target"`
}

func migrationDNSStatePath(jobID string) string {
	return filepath.Join(JobsDir, jobID, "dns-plan.json")
}

func loadMigrationDNSState(jobID string) (migrationDNSState, error) {
	var state migrationDNSState
	if err := ValidateJobID(jobID); err != nil {
		return state, err
	}
	content, err := os.ReadFile(migrationDNSStatePath(jobID))
	if err != nil {
		return state, errors.New("this migration has no saved DNS plan")
	}
	return state, json.Unmarshal(content, &state)
}

func saveMigrationDNSState(jobID string, state migrationDNSState) error {
	payload, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(migrationDNSStatePath(jobID), payload)
}

// applyDNS sends one UPSERT per record; mode is lower, switch, restore.
func applyDNS(dns DNSManager, items []DNSPlanItem, mode string, log io.Writer) error {
	var failed []string
	for _, item := range items {
		record := DNSRecord{Name: item.Name, Type: item.Type, TTL: item.TTL, Values: item.Values}
		switch mode {
		case "lower":
			if item.TTL <= migrationLoweredTTL {
				continue
			}
			record.TTL = migrationLoweredTTL
		case "switch":
			record.TTL = migrationLoweredTTL
			record.Values = item.NewValues
		}
		if err := dns.ApplyChange(DNSChangeSpec{ZoneID: item.ZoneID, Action: "UPSERT", Record: record}); err != nil {
			failed = append(failed, dnsPlainName(item.Name)+": "+err.Error())
			fmt.Fprintf(log, "  ! %s %s: %v\n", dnsPlainName(item.Name), item.Type, err)
			continue
		}
		fmt.Fprintf(log, "  %s %s → %s (TTL %d)\n", dnsPlainName(item.Name), item.Type, strings.Join(record.Values, ", "), record.TTL)
	}
	if len(failed) > 0 {
		return fmt.Errorf("%d DNS changes failed: %s", len(failed), strings.Join(failed, "; "))
	}
	return nil
}

// SwitchMigrationDNS points the saved records at the new server (forward) or
// back at this one (rollback).
func SwitchMigrationDNS(jobID string, rollback bool, dns DNSManager) (string, error) {
	if dns == nil || !dns.Configured() {
		return "", ErrAWSCredentialsMissing
	}
	state, err := loadMigrationDNSState(jobID)
	if err != nil {
		return "", err
	}
	if len(state.Items) == 0 {
		return "", errors.New("no Route 53 records point at this server")
	}
	if !rollback && !state.Verified {
		return "", errors.New("this migration did not finish its final sync and site check, so the new server may be missing data; run the migration again and switch when it succeeds")
	}
	var log strings.Builder
	mode := "switch"
	if rollback {
		mode = "restore"
	}
	err = applyDNS(dns, state.Items, mode, &log)
	state.Switched = !rollback && err == nil
	if saveErr := saveMigrationDNSState(jobID, state); saveErr != nil && err == nil {
		err = saveErr
	}
	if state.Target.Host != "" && (state.Switched || rollback) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if markErr := markMigrationLive(ctx, migrationSSH{target: state.Target, strict: true}, state.Switched); markErr != nil {
			fmt.Fprintf(&log, "Could not update the marker on the new server: %v\n", markErr)
		}
	}
	return log.String(), err
}

// markMigrationLive records on the new server whether DNS points there, so a
// later migration run does not overwrite the data it collects once live.
func markMigrationLive(ctx context.Context, ssh migrationSSH, live bool) error {
	script := "rm -f " + migrationLiveMarker + "\n"
	if live {
		script = "date -u '+%Y-%m-%d %H:%M UTC' > " + migrationLiveMarker + "\n"
	}
	return ssh.script(ctx, nil, script)
}

// ── The migration job ──

// MigrationJob returns the handler of migration.run jobs.
func MigrationJob(deps MigrationDeps) JobHandler {
	return func(ctx context.Context, jc *JobContext) error {
		var spec MigrationSpec
		if err := json.Unmarshal(jc.Spec, &spec); err != nil {
			return fmt.Errorf("read migration spec: %w", err)
		}
		if err := spec.Validate(); err != nil {
			return err
		}
		m := &migrationRun{deps: deps, jc: jc, spec: spec, ssh: migrationSSH{target: spec.Target, strict: true}}
		return m.run(ctx)
	}
}

type migrationRun struct {
	deps   MigrationDeps
	jc     *JobContext
	spec   MigrationSpec
	ssh    migrationSSH
	facts  TargetFacts
	source SourceInventory
	dns    migrationDNSState
	dnsOn  bool
	// kept are the host names that stay on this server.
	kept []string
	// databasesCopied is set after the first database pass.
	databasesCopied bool
}

func (m *migrationRun) run(ctx context.Context) (err error) {
	jc := m.jc
	defer func() {
		// Put TTLs back if we lowered them but never switched.
		if m.dnsOn && !m.dns.Switched {
			jc.Logf("\nRestoring the original DNS TTLs (records still point here)\n")
			_ = applyDNS(m.deps.DNS, m.dns.Items, "restore", jc.Log)
		}
	}()

	jc.Step("Checking the new server")
	if err := m.check(ctx); err != nil {
		return err
	}

	m.dns = migrationDNSState{NewIP: m.spec.NewIP, Target: m.spec.Target}
	plan, manual, dnsErr := migrationDNSPlan(m.deps.DNS, m.source, m.kept, m.spec.NewIP)
	m.dns.Items = plan
	if err := saveMigrationDNSState(jc.ID, m.dns); err != nil {
		return fmt.Errorf("save DNS plan: %w", err)
	}
	if m.spec.SwitchDNS {
		if dnsErr != nil {
			jc.Logf("DNS will not be changed: %v\n", dnsErr)
		} else if len(plan) > 0 {
			jc.Step("Lowering DNS TTLs")
			// Saved first, so a partial change is still put back.
			m.dnsOn = true
			m.dns.LoweredAt = time.Now().Unix()
			_ = saveMigrationDNSState(jc.ID, m.dns)
			if err := applyDNS(m.deps.DNS, plan, "lower", jc.Log); err != nil {
				return err
			}
		}
	}

	steps := []struct {
		name string
		fn   func(context.Context) error
	}{
		{"Installing packages on the new server", m.installPackages},
		{"Creating Linux accounts", m.createAccounts},
		{"Copying files", func(ctx context.Context) error { return m.copyFiles(ctx, false) }},
		{"Copying databases", m.copyDatabases},
		{"Copying database users", m.copyDatabaseUsers},
		// Only what serves the sites runs now; cron, queue workers and the
		// panel start after the final sync, so nothing runs twice.
		{"Starting the sites on the new server", func(ctx context.Context) error { return m.startServices(ctx, false) }},
	}
	for _, step := range steps {
		if err := ctx.Err(); err != nil {
			return err
		}
		jc.Step(step.name)
		if err := step.fn(ctx); err != nil {
			return fmt.Errorf("%s: %w", strings.ToLower(step.name), err)
		}
	}

	jc.Step("Checking every site on the new server")
	if failures := m.verifySites(ctx, 3); len(failures) > 0 {
		return fmt.Errorf("%d sites did not answer on the new server as they do here (%s); DNS was not changed. Fix them there, then run the migration again", len(failures), strings.Join(failures, ", "))
	}

	jc.Step("Pausing the apps on the new server")
	if err := m.pauseApps(ctx); err != nil {
		return err
	}
	if m.dnsOn {
		// Wait before the final sync, so the switch follows it right away.
		m.waitForTTL(ctx)
		if err := ctx.Err(); err != nil {
			return err
		}
	}

	jc.Step("Final sync of files and databases")
	if err := m.copyFiles(ctx, true); err != nil {
		return fmt.Errorf("final file sync: %w", err)
	}
	if err := m.copyDatabases(ctx); err != nil {
		return fmt.Errorf("final database sync: %w", err)
	}
	if err := m.copyDatabaseUsers(ctx); err != nil {
		return fmt.Errorf("final database user sync: %w", err)
	}

	jc.Step("Starting every service on the new server")
	if err := m.startServices(ctx, true); err != nil {
		return err
	}
	if failures := m.verifySites(ctx, 2); len(failures) > 0 {
		return fmt.Errorf("%d sites stopped answering after the final sync (%s); DNS was not changed", len(failures), strings.Join(failures, ", "))
	}
	m.dns.Verified = true
	if err := saveMigrationDNSState(jc.ID, m.dns); err != nil {
		return fmt.Errorf("save DNS plan: %w", err)
	}

	if m.dnsOn {
		jc.Step("Switching DNS to the new server")
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := applyDNS(m.deps.DNS, m.dns.Items, "switch", jc.Log); err != nil {
			return err
		}
		m.dns.Switched = true
		_ = saveMigrationDNSState(jc.ID, m.dns)
		if err := markMigrationLive(ctx, m.ssh, true); err != nil {
			jc.Logf("Could not mark the new server as live: %v\n", err)
		}
	}

	jc.Step("Summary")
	m.summary(manual, dnsErr)
	return nil
}

func (m *migrationRun) check(ctx context.Context) error {
	facts, err := probeTarget(ctx, m.ssh)
	if err != nil {
		return err
	}
	source, err := CollectSourceInventory(ctx, m.deps)
	if err != nil {
		return err
	}
	source, kept, err := ApplyMigrationKeep(source, m.spec.Keep)
	if err != nil {
		return err
	}
	m.facts, m.source, m.kept = facts, source, kept
	checks := EvaluatePreflight(source, migrationTargetForChecks(facts), m.spec.Target.Port)
	if len(m.spec.Keep) > 0 {
		checks = append(checks, migrationKeepCheck(m.spec.Keep, kept))
	}
	for _, check := range checks {
		mark := "ok  "
		if check.Status == "warn" {
			mark = "warn"
		} else if check.Status == "fail" {
			mark = "FAIL"
		}
		m.jc.Logf("[%s] %s: %s\n", mark, check.Label, check.Detail)
	}
	if !PreflightReady(checks) {
		return errors.New("the new server does not meet the requirements")
	}
	m.jc.Logf("Moving %d accounts, %d databases, %d sites to %s (%s)\n", len(source.Users), len(source.Databases), len(source.Domains), m.spec.Target.Host, m.spec.NewIP)
	return nil
}

func (m *migrationRun) rsync(ctx context.Context, src string, extra ...string) error {
	args := []string{"-aHAXR", "--sparse", "--human-readable", "--stats",
		"-e", "ssh " + strings.Join(m.ssh.options(), " "),
	}
	if m.spec.Target.User != "root" {
		args = append(args, "--rsync-path=sudo -n rsync")
	}
	args = append(args, extra...)
	args = append(args, src, m.ssh.rsyncDest("/"))
	cmd := exec.CommandContext(ctx, "rsync", args...)
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	err := cmd.Run()
	m.logRsyncStats(src, output.String())
	// 24: files vanished while copying (normal on a live server).
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 24 {
		return nil
	}
	if err != nil {
		return fmt.Errorf("rsync %s: %v: %s", src, err, lastLines(output.String(), 6))
	}
	return nil
}

func (m *migrationRun) logRsyncStats(src string, output string) {
	files, size := "", ""
	for _, line := range strings.Split(output, "\n") {
		if value, ok := strings.CutPrefix(line, "Number of regular files transferred: "); ok {
			files = value
		}
		if value, ok := strings.CutPrefix(line, "Total transferred file size: "); ok {
			size = strings.TrimSuffix(value, " bytes")
		}
	}
	if files == "" {
		m.jc.Logf("  %s\n", src)
		return
	}
	m.jc.Logf("  %-34s %s files, %s\n", src, files, size)
}

func lastLines(text string, n int) string {
	lines := strings.Split(strings.TrimSpace(text), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, " | ")
}

func (m *migrationRun) installPackages(ctx context.Context) error {
	if err := m.ssh.script(ctx, m.jc.Log, "command -v rsync >/dev/null || (apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq rsync)"); err != nil {
		return errors.New("could not install rsync on the new server")
	}
	m.jc.Logf("Copying third-party apt sources\n")
	for _, path := range []string{"/etc/apt/sources.list.d/", "/etc/apt/keyrings/", "/etc/apt/trusted.gpg.d/", "/usr/share/keyrings/"} {
		if _, err := os.Stat(path); err != nil {
			continue
		}
		if err := m.rsync(ctx, path, "--ignore-existing"); err != nil {
			return err
		}
	}
	packages := strings.Join(m.source.Packages, " ")
	m.jc.Logf("Installing: %s\n", packages)
	script := `export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
apt-get update -q || exit 1
want=""
for p in ` + packages + `; do
  if apt-cache show "$p" >/dev/null 2>&1; then want="$want $p"; else echo "  skipped $p (not in apt sources)"; fi
done
apt-get install -y -q -o DPkg::Lock::Timeout=600 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold $want || exit 1
# cron and queue workers would run the copied jobs a second time; they start
# after the final sync.
systemctl stop redis-server cron supervisor 2>/dev/null
true
`
	return m.ssh.script(ctx, m.jc.Log, script)
}

func (m *migrationRun) createAccounts(ctx context.Context) error {
	shadow := map[string]string{}
	if content, err := os.ReadFile("/etc/shadow"); err == nil {
		for _, line := range strings.Split(string(content), "\n") {
			fields := strings.Split(line, ":")
			if len(fields) > 1 {
				shadow[fields[0]] = fields[1]
			}
		}
	}
	type group struct {
		name    string
		gid     int
		members []string
	}
	var groups []group
	if content, err := os.ReadFile("/etc/group"); err == nil {
		for _, line := range strings.Split(string(content), "\n") {
			fields := strings.Split(line, ":")
			if len(fields) < 4 {
				continue
			}
			gid, err := strconv.Atoi(fields[2])
			if err != nil || !migrationUserPattern.MatchString(fields[0]) {
				continue
			}
			var members []string
			for _, member := range strings.Split(fields[3], ",") {
				if migrationUserPattern.MatchString(member) {
					members = append(members, member)
				}
			}
			groups = append(groups, group{name: fields[0], gid: gid, members: members})
		}
	}

	var script strings.Builder
	script.WriteString("set -e\n")
	for _, g := range groups {
		if g.gid >= 1000 && g.gid < 65534 {
			fmt.Fprintf(&script, "getent group %s >/dev/null || groupadd -g %d %s\n", g.name, g.gid, g.name)
		}
	}
	for _, user := range m.source.Users {
		if !migrationUserPattern.MatchString(user.Name) || strings.ContainsAny(user.Home+user.Shell, "'\"\\$` \n") {
			m.jc.Logf("  skipped account %s (unusual home or shell)\n", user.Name)
			continue
		}
		fmt.Fprintf(&script, "id -u %s >/dev/null 2>&1 || useradd -u %d -g %d -d %s -s %s -M %s\n", user.Name, user.UID, user.GID, user.Home, user.Shell, user.Name)
		if hash := shadow[user.Name]; hash != "" && !strings.ContainsAny(hash, "'\n") {
			fmt.Fprintf(&script, "usermod -p %s %s\n", shellQuote(hash), user.Name)
		}
		fmt.Fprintf(&script, "echo '  %s (%d)'\n", user.Name, user.UID)
	}
	fmt.Fprintf(&script, "id -u server-side-control >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /var/lib/server-side-control --shell /usr/sbin/nologin server-side-control\n")
	script.WriteString("set +e\n")
	for _, g := range groups {
		for _, member := range g.members {
			fmt.Fprintf(&script, "getent group %s >/dev/null && id -u %s >/dev/null 2>&1 && usermod -aG %s %s\n", g.name, member, g.name, member)
		}
	}
	fmt.Fprintf(&script, "mkdir -p %s && echo %s > %s\ntrue\n", filepath.Dir(migrationMarker), shellQuote(machineID()), migrationMarker)
	return m.ssh.script(ctx, m.jc.Log, script.String())
}

func (m *migrationRun) copyFiles(ctx context.Context, final bool) error {
	loginHome := strings.TrimSuffix(m.facts.Extra["login_home"], "/")
	for _, entry := range migrationFixedPaths {
		if _, err := os.Stat(entry.path); err != nil {
			continue
		}
		var extra []string
		if entry.ignoreExisting {
			extra = append(extra, "--ignore-existing")
		}
		if !entry.noDelete {
			extra = append(extra, "--delete")
		}
		switch entry.path {
		case "/home/":
			extra = append(extra, "--exclude=/home/*/.cache/")
			if loginHome != "" && loginHome != "/root" {
				// Keep the key we log in with on the new server.
				extra = append(extra, "--exclude="+loginHome+"/.ssh/authorized_keys")
			}
		case "/var/lib/server-side-control/":
			extra = append(extra, "--exclude=/var/lib/server-side-control/jobs/", "--exclude=/var/lib/server-side-control/migration/")
		}
		if err := m.rsync(ctx, entry.path, extra...); err != nil {
			return err
		}
	}
	for _, root := range m.source.SiteRoots {
		if _, err := os.Stat(root); err != nil {
			continue
		}
		if err := m.rsync(ctx, root+"/", "--delete"); err != nil {
			return err
		}
	}
	if !final {
		return m.copySingleFiles(ctx)
	}
	return nil
}

// copySingleFiles brings over unit files and global npm command links.
func (m *migrationRun) copySingleFiles(ctx context.Context) error {
	var files []string
	units, _ := filepath.Glob("/etc/systemd/system/pm2-*.service")
	files = append(files, units...)
	if _, err := os.Stat("/etc/systemd/system/server-side-control.service"); err == nil {
		files = append(files, "/etc/systemd/system/server-side-control.service")
	}
	for _, path := range migrationPanelMySQLConfigs {
		if _, err := os.Stat(path); err == nil {
			files = append(files, path)
		}
	}
	entries, _ := os.ReadDir("/usr/bin")
	for _, entry := range entries {
		if entry.Type()&os.ModeSymlink == 0 {
			continue
		}
		if target, err := os.Readlink(filepath.Join("/usr/bin", entry.Name())); err == nil && strings.Contains(target, "lib/node_modules/") {
			files = append(files, filepath.Join("/usr/bin", entry.Name()))
		}
	}
	if m.source.FirewallOn && containsInt(m.source.FirewallSSH, m.spec.Target.Port) {
		for _, path := range []string{"/etc/ufw/user.rules", "/etc/ufw/user6.rules"} {
			if _, err := os.Stat(path); err == nil {
				files = append(files, path)
			}
		}
	}
	for _, file := range files {
		if err := m.rsync(ctx, file); err != nil {
			return err
		}
	}
	return nil
}

// targetMySQL prefers the panel's admin account (after users are copied) and
// falls back to the socket root login of a fresh install.
const targetMySQL = `if mysql --defaults-extra-file=/etc/server-side-control/mysql-admin.cnf -e 'SELECT 1' >/dev/null 2>&1; then exec mysql --defaults-extra-file=/etc/server-side-control/mysql-admin.cnf; else exec mysql; fi`

func (m *migrationRun) pipeSQL(ctx context.Context, producer *exec.Cmd, stdin io.Reader) error {
	remote := m.ssh.command(ctx, m.ssh.sudo()+"bash -c "+shellQuote(targetMySQL))
	var remoteErr bytes.Buffer
	remote.Stderr = &remoteErr
	remote.Stdout = m.jc.Log
	if producer == nil {
		remote.Stdin = stdin
		if err := remote.Run(); err != nil {
			return fmt.Errorf("%v: %s", err, lastLines(remoteErr.String(), 4))
		}
		return nil
	}
	pipe, err := producer.StdoutPipe()
	if err != nil {
		return err
	}
	var producerErr bytes.Buffer
	producer.Stderr = &producerErr
	remote.Stdin = pipe
	if err := producer.Start(); err != nil {
		return err
	}
	remoteRunErr := remote.Run()
	producerRunErr := producer.Wait()
	if producerRunErr != nil {
		return fmt.Errorf("dump: %v: %s", producerRunErr, lastLines(producerErr.String(), 4))
	}
	if remoteRunErr != nil {
		return fmt.Errorf("import: %v: %s", remoteRunErr, lastLines(remoteErr.String(), 4))
	}
	return nil
}

func (m *migrationRun) copyDatabases(ctx context.Context) error {
	// The first pass restarts MySQL so the copied panel settings apply.
	start := "systemctl enable mysql >/dev/null 2>&1; systemctl restart mysql; systemctl is-active --quiet mysql"
	if m.databasesCopied {
		start = "systemctl enable --now mysql >/dev/null 2>&1; systemctl is-active --quiet mysql"
	}
	if err := m.ssh.script(ctx, m.jc.Log, start); err != nil {
		return errors.New("MySQL is not running on the new server; check /var/log/mysql/error.log there")
	}
	m.databasesCopied = true
	for _, db := range m.source.Databases {
		if err := ctx.Err(); err != nil {
			return err
		}
		started := time.Now()
		args := []string{}
		if _, err := os.Stat(m.deps.MySQLDefaultsFile); err == nil && m.deps.MySQLDefaultsFile != "" {
			args = append(args, "--defaults-extra-file="+m.deps.MySQLDefaultsFile)
		}
		args = append(args, "--single-transaction", "--quick", "--routines", "--triggers", "--events", "--hex-blob", "--max-allowed-packet=1G", "--set-gtid-purged=OFF", "--no-tablespaces", "--databases", db.Name)
		dump := exec.CommandContext(ctx, "mysqldump", args...)
		if err := m.pipeSQL(ctx, dump, nil); err != nil {
			return fmt.Errorf("%s: %w", db.Name, err)
		}
		m.jc.Logf("  %-34s %s in %s\n", db.Name, FormatBytes(db.Bytes), time.Since(started).Round(time.Second))
	}
	return nil
}

func (m *migrationRun) copyDatabaseUsers(ctx context.Context) error {
	users, err := migrationDBUsers(ctx, m.deps.MySQLDefaultsFile)
	if err != nil {
		return err
	}
	var sql strings.Builder
	var root strings.Builder
	for _, user := range users {
		account := sqlString(user[0]) + "@" + sqlString(user[1])
		create, err := sourceMySQL(ctx, m.deps.MySQLDefaultsFile, 20*time.Second, "SET SESSION print_identified_with_as_hex = ON; SHOW CREATE USER "+account)
		if err != nil {
			return fmt.Errorf("read %s@%s: %w", user[0], user[1], err)
		}
		grants, err := sourceMySQL(ctx, m.deps.MySQLDefaultsFile, 20*time.Second, "SHOW GRANTS FOR "+account)
		if err != nil {
			return fmt.Errorf("read grants of %s@%s: %w", user[0], user[1], err)
		}
		statement := strings.TrimSpace(create)
		if user[0] == "root" && user[1] == "localhost" {
			// Root is altered last, so the socket login keeps working until then.
			if rest, ok := strings.CutPrefix(statement, "CREATE USER"); ok {
				fmt.Fprintf(&root, "ALTER USER%s;\n", rest)
			}
			continue
		}
		fmt.Fprintf(&sql, "DROP USER IF EXISTS %s;\n%s;\n", account, statement)
		for _, grant := range strings.Split(strings.TrimSpace(grants), "\n") {
			if grant = strings.TrimSpace(grant); grant != "" {
				fmt.Fprintf(&sql, "%s;\n", grant)
			}
		}
		m.jc.Logf("  %s@%s\n", user[0], user[1])
	}
	sql.WriteString(root.String())
	sql.WriteString("FLUSH PRIVILEGES;\n")
	return m.pipeSQL(ctx, nil, strings.NewReader(sql.String()))
}

func (m *migrationRun) nginxIP() string {
	if containsString(m.facts.IPv4, m.spec.NewIP) || len(m.facts.IPv4) == 0 {
		return m.spec.NewIP
	}
	return m.facts.IPv4[0]
}

func (m *migrationRun) startServices(ctx context.Context, final bool) error {
	var script strings.Builder
	script.WriteString("set +e\nfailed=0\nrun() { \"$@\" || { echo \"  ! failed: $*\"; failed=1; }; }\n")
	for _, oldIP := range m.source.LocalIPv4 {
		if oldIP == m.nginxIP() || oldIP == m.spec.NewIP {
			continue
		}
		escaped := strings.ReplaceAll(oldIP, ".", `\.`)
		fmt.Fprintf(&script, "grep -rlF %s /etc/nginx 2>/dev/null | xargs -r sed -i 's/\\b%s\\b/%s/g'\n", shellQuote(oldIP), escaped, m.nginxIP())
		fmt.Fprintf(&script, "[ -f /etc/server-side-control/panel.env ] && sed -i 's/\\b%s\\b/%s/g' /etc/server-side-control/panel.env\n", escaped, m.spec.NewIP)
	}
	// Sites that stay here are not served there; the next sync brings their
	// files back and this removes them again.
	var keepScript strings.Builder
	for _, file := range m.spec.Keep {
		fmt.Fprintf(&keepScript, "if [ -e %s ] || [ -L %s ]; then rm -f %s && echo '  not served here: %s'; fi\n", shellQuote(file), shellQuote(file), shellQuote(file), filepath.Base(file))
	}
	script.WriteString(`[ -f /etc/server-side-control/panel.env ] && chown root:server-side-control /etc/server-side-control/panel.env && chmod 640 /etc/server-side-control/panel.env
[ -d /var/lib/server-side-control ] && chown server-side-control:server-side-control /var/lib/server-side-control
systemctl daemon-reload
for dir in /etc/php/*/fpm; do
  [ -d "$dir" ] || continue
  v=$(basename "$(dirname "$dir")")
  run systemctl enable php$v-fpm --quiet
  run systemctl restart php$v-fpm
done
if systemctl cat redis-server >/dev/null 2>&1; then run systemctl enable redis-server --quiet; run systemctl restart redis-server; fi
`)
	script.WriteString(keepScript.String())
	script.WriteString(`if nginx -t; then run systemctl enable nginx --quiet; run systemctl restart nginx; else echo "  ! nginx config test failed"; exit 3; fi
for unit in /etc/systemd/system/pm2-*.service; do
  [ -f "$unit" ] || continue
  name=$(basename "$unit")
  run systemctl enable "$name" --quiet
  run systemctl restart "$name"
  echo "  started $name"
done
`)
	pm2Units := map[string]bool{}
	units, _ := filepath.Glob("/etc/systemd/system/pm2-*.service")
	for _, unit := range units {
		pm2Units[strings.TrimSuffix(strings.TrimPrefix(filepath.Base(unit), "pm2-"), ".service")] = true
	}
	users, _ := pm2Users()
	for _, user := range users {
		if pm2Units[user.name] {
			continue
		}
		if _, err := os.Stat(filepath.Join(user.home, ".pm2", "dump.pm2")); err != nil {
			continue
		}
		// Apps that had no boot service here get one there.
		// The unit made on the first pass is restarted above on the next one.
		fmt.Fprintf(&script, "if command -v pm2 >/dev/null && [ ! -f /etc/systemd/system/pm2-%s.service ]; then sudo -u %s -H pm2 resurrect >/dev/null 2>&1; run pm2 startup systemd -u %s --hp %s >/dev/null; run systemctl enable pm2-%s --quiet; echo '  %s: PM2 apps started and set to start on boot'; fi\n",
			user.name, user.name, user.name, shellQuote(user.home), user.name, user.name)
	}
	if final {
		script.WriteString(`if systemctl cat supervisor >/dev/null 2>&1; then run systemctl enable supervisor --quiet; run systemctl restart supervisor; fi
run systemctl enable cron --quiet
run systemctl restart cron
`)
		if m.source.FirewallOn && containsInt(m.source.FirewallSSH, m.spec.Target.Port) {
			script.WriteString("command -v ufw >/dev/null && run ufw --force enable\n")
		}
		script.WriteString("if systemctl cat server-side-control >/dev/null 2>&1; then run systemctl enable server-side-control --quiet; run systemctl restart server-side-control; fi\n")
	}
	script.WriteString("exit $failed\n")
	if err := m.ssh.script(ctx, m.jc.Log, script.String()); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 3 {
			return errors.New("nginx rejected the copied configuration on the new server (see `nginx -t` above)")
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		m.jc.Logf("Some services reported errors; the site check below shows whether that matters.\n")
	}
	return nil
}

// pauseApps stops the PM2 apps on the new server until the final sync is in,
// so their jobs do not run there while this server is still live.
func (m *migrationRun) pauseApps(ctx context.Context) error {
	script := `for unit in /etc/systemd/system/pm2-*.service; do
  [ -f "$unit" ] || continue
  systemctl stop "$(basename "$unit")" && echo "  stopped $(basename "$unit")"
done
true
`
	return m.ssh.script(ctx, m.jc.Log, script)
}

// verifySites asks every site on the new server and compares the answer
// with this server's; it returns the sites that still differ.
func (m *migrationRun) verifySites(ctx context.Context, rounds int) []string {
	pending := append([]string(nil), m.source.Domains...)
	var sourceCodes map[string]int
	if len(m.source.LocalIPv4) > 0 {
		sourceCodes = m.probeSites(ctx, pending, m.source.LocalIPv4[0])
	}
	for round := 1; round <= rounds && len(pending) > 0; round++ {
		if round > 1 {
			m.jc.Logf("Waiting 20 seconds before asking %d sites again\n", len(pending))
			select {
			case <-ctx.Done():
				return pending
			case <-time.After(20 * time.Second):
			}
		}
		results := m.probeSites(ctx, pending, m.spec.NewIP)
		var next []string
		for _, domain := range pending {
			code, here := results[domain], sourceCodes[domain]
			if MigrationSiteMatches(here, code) {
				m.jc.Logf("  ok   %-40s %d (here %d)\n", domain, code, here)
			} else if round == rounds {
				m.jc.Logf("  FAIL %-40s %d (here %d)\n", domain, code, here)
				next = append(next, domain)
			} else {
				next = append(next, domain)
			}
		}
		pending = next
	}
	return pending
}

func (m *migrationRun) probeSites(ctx context.Context, domains []string, ip string) map[string]int {
	results := map[string]int{}
	var mu sync.Mutex
	work := make(chan string)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for domain := range work {
				code := probeSite(ctx, domain, ip)
				mu.Lock()
				results[domain] = code
				mu.Unlock()
			}
		}()
	}
	for _, domain := range domains {
		work <- domain
	}
	close(work)
	wg.Wait()
	return results
}

func probeSite(ctx context.Context, domain string, ip string) int {
	for _, scheme := range []string{"https", "http"} {
		output, _ := commandOutput(ctx, 30*time.Second, "curl", "-k", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "20",
			"--resolve", domain+":443:"+ip, "--resolve", domain+":80:"+ip, scheme+"://"+domain+"/")
		if code, err := strconv.Atoi(strings.TrimSpace(output)); err == nil && code > 0 {
			return code
		}
	}
	return 0
}

func (m *migrationRun) waitForTTL(ctx context.Context) {
	var longest int64
	for _, item := range m.dns.Items {
		if item.TTL > longest {
			longest = item.TTL
		}
	}
	if longest > migrationMaxTTLWait {
		longest = migrationMaxTTLWait
	}
	until := time.Unix(m.dns.LoweredAt+longest, 0)
	if wait := time.Until(until); wait > 0 {
		m.jc.Logf("Waiting %s so resolvers forget the old TTL\n", wait.Round(time.Second))
		select {
		case <-ctx.Done():
		case <-time.After(wait):
		}
	}
}

func (m *migrationRun) summary(manual []string, dnsErr error) {
	jc := m.jc
	jc.Logf("The new server %s now serves %d sites.\n", m.spec.NewIP, len(m.source.Domains))
	if len(m.kept) > 0 {
		jc.Logf("Stay on this server (not served there, DNS unchanged): %s\n", strings.Join(m.kept, ", "))
	}
	if m.dnsOn {
		jc.Logf("%d Route 53 records point to %s (TTL %d s). Use \"Roll back DNS\" on the Migration page to go back.\n", len(m.dns.Items), m.spec.NewIP, migrationLoweredTTL)
	} else if dnsErr != nil {
		jc.Logf("DNS was not changed: %v\n", dnsErr)
	} else {
		jc.Logf("DNS was not changed. Use \"Switch DNS\" on the Migration page when you are ready.\n")
	}
	if len(manual) > 0 {
		jc.Logf("DNS notes:\n")
		for _, line := range manual {
			jc.Logf("  - %s\n", line)
		}
	}
	if len(m.source.Unmanaged) > 0 {
		jc.Logf("Not moved (the panel does not manage them): %s\n", strings.Join(m.source.Unmanaged, ", "))
	}
	if m.dnsOn {
		jc.Logf("This server was not changed and still runs. Visitors whose resolvers have not seen the change yet still reach it for a few minutes; what they write here is not on the new server.\n")
		jc.Logf("Cron jobs, queue workers and PM2 apps now run on both servers: stop them here once the new server looks right.\n")
	} else {
		jc.Logf("This server was not changed. Data written here from now on is not on the new server: run the migration again right before you switch DNS.\n")
	}
}

// ReadMigrationDNSState is used by the panel to show the DNS buttons.
func ReadMigrationDNSState(jobID string) (switched bool, records int, err error) {
	state, err := loadMigrationDNSState(jobID)
	if err != nil {
		return false, 0, err
	}
	return state.Switched, len(state.Items), nil
}
