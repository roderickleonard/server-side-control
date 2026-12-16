package system

import (
	"errors"
	"fmt"
	"net"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Server migration copies everything the panel manages to a fresh server over
// SSH: Linux users, homes and site roots, MySQL databases and users, nginx,
// TLS certificates, PHP, Redis, Supervisor, cron, PM2 and the panel itself.
// The source server is only read; going back is a DNS change.

const (
	MigrationDir          = "/var/lib/server-side-control/migration"
	MigrationKeyPath      = MigrationDir + "/id_ed25519"
	MigrationKnownHosts   = MigrationDir + "/known_hosts"
	migrationLoweredTTL   = 60
	migrationMaxTTLWait   = 3600
	migrationDiskHeadroom = 1.15
	migrationMinMemoryMB  = 1800
)

var (
	migrationHostPattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	migrationUserPattern = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	// migrationPackagePattern selects the manually installed packages the new
	// server needs for the services the panel runs.
	migrationPackagePattern = regexp.MustCompile(`^(nginx|nginx-[a-z0-9.+-]+|libnginx-mod-[a-z0-9.+-]+|mysql-server|mysql-client|mysql-server-[0-9.]+|mysql-client-[0-9.]+|php[0-9.]*-[a-z0-9.+-]+|php[0-9.]*|redis-server|redis-tools|supervisor|certbot|python3-certbot-[a-z0-9-]+|nodejs|npm|git|rsync|ufw|acl|zip|unzip|composer|curl|cron|imagemagick|ffmpeg|memcached|jq|sqlite3|build-essential|libpam0g-dev|python3-pip|python3-venv)$`)
	// migrationBasePackages are part of every Ubuntu install or tied to the
	// old machine's hardware and boot; they are not reported as left behind.
	migrationBasePackages = regexp.MustCompile(`^(base-files|bash|bsdutils|coreutils|dash|diffutils|findutils|grep|gzip|hostname|init|login|ncurses-.*|util-linux|sed|tar|ubuntu-.*|linux-.*|grub-.*|shim-.*|efibootmgr|cloud-.*|zfs.*|lvm2|mdadm|open-iscsi|openssh-.*|ssh-import-id|ca-certificates|apt-transport-https|software-properties-common|lsb-release|eatmydata|libeatmydata1|lib.*|python3?-.*|fonts-.*|fontconfig|netplan.*|systemd.*|udev|sudo|tzdata|locales|language-pack-.*|snapd|ifupdown|isc-dhcp-.*|wget|vim.*|nano|less|htop|screen|tmux|bash-completion|man-db|apparmor|rsyslog|logrotate|unattended-upgrades|needrestart|ufw)$`)
)

// MigrationTarget is where the server is moved to.
type MigrationTarget struct {
	Host string `json:"host"`
	Port int    `json:"port"`
	User string `json:"user"`
}

func (t *MigrationTarget) Normalize() error {
	t.Host = strings.TrimSpace(t.Host)
	t.User = strings.TrimSpace(t.User)
	if t.User == "" {
		t.User = "root"
	}
	if t.Port == 0 {
		t.Port = 22
	}
	if net.ParseIP(t.Host) == nil && !migrationHostPattern.MatchString(t.Host) {
		return errors.New("enter the new server's IP address or host name")
	}
	if t.Port < 1 || t.Port > 65535 {
		return errors.New("the SSH port must be between 1 and 65535")
	}
	if !migrationUserPattern.MatchString(t.User) {
		return errors.New("the SSH user name is not valid")
	}
	return nil
}

// MigrationSpec is the input of a migration job.
type MigrationSpec struct {
	Target    MigrationTarget `json:"target"`
	NewIP     string          `json:"new_ip"`
	SwitchDNS bool            `json:"switch_dns"`
	// Keep lists nginx site files that stay on this server: the new server
	// gets their files but does not serve them, and their DNS is not changed.
	Keep []string `json:"keep,omitempty"`
}

const migrationMaxKeep = 500

func (s *MigrationSpec) Validate() error {
	if err := s.Target.Normalize(); err != nil {
		return err
	}
	ip := net.ParseIP(strings.TrimSpace(s.NewIP))
	if ip == nil || ip.To4() == nil {
		return errors.New("enter the new server's public IPv4 address")
	}
	s.NewIP = ip.String()
	keep, err := NormalizeMigrationKeep(s.Keep)
	if err != nil {
		return err
	}
	s.Keep = keep
	return nil
}

// NormalizeMigrationKeep checks that every kept entry is an nginx site file
// and returns them sorted without duplicates.
func NormalizeMigrationKeep(keep []string) ([]string, error) {
	if len(keep) > migrationMaxKeep {
		return nil, fmt.Errorf("at most %d sites can stay on this server", migrationMaxKeep)
	}
	seen := map[string]bool{}
	var out []string
	for _, file := range keep {
		file = strings.TrimSpace(file)
		if !isMigrationSiteFile(file) {
			return nil, fmt.Errorf("%q is not an nginx site file", file)
		}
		if !seen[file] {
			seen[file] = true
			out = append(out, file)
		}
	}
	sort.Strings(out)
	return out, nil
}

func isMigrationSiteFile(file string) bool {
	if file == "" || strings.ContainsAny(file, " \t\n'\"$`\\") || path.Clean(file) != file {
		return false
	}
	dir, name := path.Split(file)
	if name == "" || strings.HasPrefix(name, ".") {
		return false
	}
	return dir == "/etc/nginx/sites-enabled/" || dir == "/etc/nginx/conf.d/"
}

// MigrationKeyInfo is the panel's migration SSH key.
type MigrationKeyInfo struct {
	PublicKey   string `json:"public_key"`
	Fingerprint string `json:"fingerprint"`
}

// TargetFacts is what the probe script reports about the new server.
type TargetFacts struct {
	Hostname      string            `json:"hostname"`
	OSID          string            `json:"os_id"`
	OSVersion     string            `json:"os_version"`
	OSName        string            `json:"os_name"`
	Arch          string            `json:"arch"`
	CPUs          int               `json:"cpus"`
	MemoryMB      int64             `json:"memory_mb"`
	DiskFreeBytes int64             `json:"disk_free_bytes"`
	Privileged    bool              `json:"privileged"`
	Listening     []int             `json:"listening"`
	PanelPresent  bool              `json:"panel_present"`
	MySQLPresent  bool              `json:"mysql_present"`
	SiteConfigs   int               `json:"site_configs"`
	AptReachable  bool              `json:"apt_reachable"`
	IPv4          []string          `json:"ipv4"`
	Users         map[string]int    `json:"-"`
	Groups        map[string]int    `json:"-"`
	Extra         map[string]string `json:"-"`
}

// MigrationUser is a Linux account that is recreated on the new server.
type MigrationUser struct {
	Name  string `json:"name"`
	UID   int    `json:"uid"`
	GID   int    `json:"gid"`
	Home  string `json:"home"`
	Shell string `json:"shell"`
}

// MigrationGroup is a Linux group that is recreated with the same GID.
type MigrationGroup struct {
	Name string `json:"name"`
	GID  int    `json:"gid"`
}

// MigrationDatabase is a MySQL schema that is copied.
type MigrationDatabase struct {
	Name  string `json:"name"`
	Bytes int64  `json:"bytes"`
}

// SourceInventory is what will be moved.
type SourceInventory struct {
	Hostname  string   `json:"hostname"`
	OSID      string   `json:"os_id"`
	OSVersion string   `json:"os_version"`
	OSName    string   `json:"os_name"`
	Arch      string   `json:"arch"`
	CPUs      int      `json:"cpus"`
	MemoryMB  int64    `json:"memory_mb"`
	UsedBytes int64    `json:"used_bytes"`
	IPv4      []string `json:"ipv4"`
	IPv6      []string `json:"ipv6"`
	// LocalIPv4 also holds private addresses (a cloud server behind NAT
	// binds nginx to those); they are rewritten in the copied configs.
	LocalIPv4 []string            `json:"local_ipv4"`
	Users     []MigrationUser     `json:"users"`
	Databases []MigrationDatabase `json:"databases"`
	DBUsers   int                 `json:"db_users"`
	Domains   []string            `json:"domains"`
	// Sites are the nginx site files, so some can stay on this server.
	Sites     []MigrationSite `json:"sites"`
	SiteRoots []string        `json:"site_roots"`
	Paths     []string        `json:"paths"`
	Packages  []string        `json:"packages"`
	// OtherPackages were installed by hand but are not moved.
	OtherPackages []string         `json:"other_packages"`
	Groups        []MigrationGroup `json:"groups"`
	PM2Users      []string         `json:"pm2_users"`
	Services      []string         `json:"services"`
	Unmanaged     []string         `json:"unmanaged"`
	FirewallOn    bool             `json:"firewall_on"`
	FirewallSSH   []int            `json:"firewall_ssh_ports"`
	MySQLAdminOK  bool             `json:"mysql_admin_ok"`
}

// PreflightCheck is one requirement of the new server.
type PreflightCheck struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Detail string `json:"detail"`
	Status string `json:"status"` // ok, warn, fail
}

// DNSPlanItem is one Route 53 record that is moved to the new IP.
type DNSPlanItem struct {
	ZoneID    string   `json:"zone_id"`
	ZoneName  string   `json:"zone_name"`
	Name      string   `json:"name"`
	Type      string   `json:"type"`
	TTL       int64    `json:"ttl"`
	Values    []string `json:"values"`
	NewValues []string `json:"new_values"`
}

// MigrationPreflight is the answer to "can I move to this server?".
type MigrationPreflight struct {
	Target      MigrationTarget  `json:"target"`
	TargetFacts TargetFacts      `json:"target_facts"`
	Source      SourceInventory  `json:"source"`
	Checks      []PreflightCheck `json:"checks"`
	DNS         []DNSPlanItem    `json:"dns"`
	DNSManual   []string         `json:"dns_manual"`
	DNSError    string           `json:"dns_error,omitempty"`
	SuggestedIP string           `json:"suggested_ip"`
	Ready       bool             `json:"ready"`
}

// MigrationTargetRequirements is shown before anything is connected.
func MigrationTargetRequirements(source SourceInventory) []string {
	need := int64(float64(source.UsedBytes) * migrationDiskHeadroom)
	return []string{
		fmt.Sprintf("A fresh %s server (%s) with nothing else installed", strings.TrimSpace(source.OSName), source.Arch),
		fmt.Sprintf("At least %s free disk space", FormatBytes(need)),
		fmt.Sprintf("At least 2 GB memory; %d GB or more recommended (this server has %d GB)", max64(2, source.MemoryMB/1024/2), max64(1, source.MemoryMB/1024)),
		"SSH access as root, or as a user with password-less sudo",
		"Ports 80 and 443 free, outbound internet access for apt",
	}
}

// ParseTargetProbe reads the key=value lines printed by the probe script.
func ParseTargetProbe(output string) TargetFacts {
	facts := TargetFacts{Users: map[string]int{}, Groups: map[string]int{}, Extra: map[string]string{}}
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch key {
		case "hostname":
			facts.Hostname = value
		case "os_id":
			facts.OSID = strings.Trim(value, `"`)
		case "os_version":
			facts.OSVersion = strings.Trim(value, `"`)
		case "os_name":
			facts.OSName = strings.Trim(value, `"`)
		case "arch":
			facts.Arch = value
		case "cpus":
			facts.CPUs, _ = strconv.Atoi(value)
		case "mem_kb":
			kb, _ := strconv.ParseInt(value, 10, 64)
			facts.MemoryMB = kb / 1024
		case "disk_free_kb":
			kb, _ := strconv.ParseInt(value, 10, 64)
			facts.DiskFreeBytes = kb * 1024
		case "privileged":
			facts.Privileged = value == "yes"
		case "listen":
			if port, err := strconv.Atoi(value); err == nil && !containsInt(facts.Listening, port) {
				facts.Listening = append(facts.Listening, port)
			}
		case "panel":
			facts.PanelPresent = value == "yes"
		case "mysql":
			facts.MySQLPresent = value == "yes"
		case "site_configs":
			facts.SiteConfigs, _ = strconv.Atoi(value)
		case "apt":
			facts.AptReachable = value == "yes"
		case "ipv4":
			if ip := net.ParseIP(value); ip != nil && ip.To4() != nil {
				facts.IPv4 = append(facts.IPv4, ip.String())
			}
		case "user":
			name, id, _ := strings.Cut(value, ":")
			if uid, err := strconv.Atoi(id); err == nil {
				facts.Users[name] = uid
			}
		case "group":
			name, id, _ := strings.Cut(value, ":")
			if gid, err := strconv.Atoi(id); err == nil {
				facts.Groups[name] = gid
			}
		default:
			facts.Extra[key] = value
		}
	}
	sort.Ints(facts.Listening)
	return facts
}

// EvaluatePreflight compares the new server with what has to move.
func EvaluatePreflight(source SourceInventory, target TargetFacts, sshPort int) []PreflightCheck {
	var checks []PreflightCheck
	add := func(id, label, detail, status string) {
		checks = append(checks, PreflightCheck{ID: id, Label: label, Detail: detail, Status: status})
	}

	if live := target.Extra["migration_live"]; live != "" {
		add("live", "New server already live", "DNS was switched to this server ("+live+"). Running the migration again would overwrite the data written there since; roll DNS back first if you really want to start over.", "fail")
	}

	if target.Privileged {
		add("access", "Administrator access", "Connected and can run commands as root.", "ok")
	} else {
		add("access", "Administrator access", "The SSH user cannot run sudo without a password. Use root or add a NOPASSWD sudo rule.", "fail")
	}

	sameOS := target.OSID == source.OSID && target.OSVersion == source.OSVersion
	switch {
	case sameOS:
		add("os", "Operating system", target.OSName+", same as this server.", "ok")
	case target.OSID == "":
		add("os", "Operating system", "Could not read /etc/os-release on the new server.", "fail")
	default:
		add("os", "Operating system", fmt.Sprintf("The new server runs %s; this server runs %s. Install %s so PHP, MySQL and Node versions match.", target.OSName, source.OSName, source.OSName), "fail")
	}

	if target.Arch == source.Arch {
		add("arch", "CPU architecture", target.Arch+", same as this server.", "ok")
	} else {
		add("arch", "CPU architecture", fmt.Sprintf("The new server is %s; this server is %s. Programs in the home folders would not run.", target.Arch, source.Arch), "fail")
	}

	need := int64(float64(source.UsedBytes) * migrationDiskHeadroom)
	diskDetail := fmt.Sprintf("%s free, about %s needed.", FormatBytes(target.DiskFreeBytes), FormatBytes(need))
	switch {
	case target.DiskFreeBytes >= need:
		add("disk", "Disk space", diskDetail, "ok")
	case target.DiskFreeBytes >= source.UsedBytes:
		add("disk", "Disk space", diskDetail+" It fits, but with little room to spare.", "warn")
	default:
		add("disk", "Disk space", diskDetail+" Choose a larger disk.", "fail")
	}

	memDetail := fmt.Sprintf("%.1f GB on the new server, %.1f GB here.", float64(target.MemoryMB)/1024, float64(source.MemoryMB)/1024)
	switch {
	case target.MemoryMB < migrationMinMemoryMB:
		add("memory", "Memory", memDetail+" At least 2 GB is needed.", "fail")
	case source.MemoryMB > 0 && target.MemoryMB*2 < source.MemoryMB:
		add("memory", "Memory", memDetail+" Less than half of this server; busy sites may slow down.", "warn")
	default:
		add("memory", "Memory", memDetail, "ok")
	}

	if target.CPUs > 0 && source.CPUs > 0 && target.CPUs*2 < source.CPUs {
		add("cpu", "CPU", fmt.Sprintf("%d cores on the new server, %d here.", target.CPUs, source.CPUs), "warn")
	} else {
		add("cpu", "CPU", fmt.Sprintf("%d cores.", target.CPUs), "ok")
	}

	var busy []string
	for _, port := range []int{80, 443, 3306} {
		if containsInt(target.Listening, port) {
			busy = append(busy, strconv.Itoa(port))
		}
	}
	if target.PanelPresent || target.SiteConfigs > 0 || len(busy) > 0 {
		detail := "The new server must be empty."
		if target.PanelPresent {
			detail += " The panel is already installed there."
		}
		if target.SiteConfigs > 0 {
			detail += fmt.Sprintf(" nginx has %d site configs.", target.SiteConfigs)
		}
		if len(busy) > 0 {
			detail += " Ports in use: " + strings.Join(busy, ", ") + "."
		}
		add("clean", "Fresh server", detail, "fail")
	} else {
		add("clean", "Fresh server", "No web server, database or panel is running yet.", "ok")
	}

	if target.AptReachable {
		add("internet", "Package downloads", "apt can reach the package mirrors.", "ok")
	} else {
		add("internet", "Package downloads", "apt could not reach the package mirrors; packages cannot be installed.", "fail")
	}

	var conflicts []string
	for _, user := range source.Users {
		if uid, ok := target.Users[user.Name]; ok && uid != user.UID {
			conflicts = append(conflicts, fmt.Sprintf("%s has UID %d there, %d here", user.Name, uid, user.UID))
			continue
		}
		for name, uid := range target.Users {
			if uid == user.UID && name != user.Name {
				conflicts = append(conflicts, fmt.Sprintf("UID %d belongs to %s there, to %s here", uid, name, user.Name))
			}
		}
	}
	for _, group := range source.Groups {
		if gid, ok := target.Groups[group.Name]; ok && gid != group.GID {
			conflicts = append(conflicts, fmt.Sprintf("group %s has GID %d there, %d here", group.Name, gid, group.GID))
			continue
		}
		for name, gid := range target.Groups {
			if gid == group.GID && name != group.Name {
				conflicts = append(conflicts, fmt.Sprintf("GID %d belongs to group %s there, to %s here", gid, name, group.Name))
			}
		}
	}
	if len(conflicts) > 0 {
		sort.Strings(conflicts)
		add("users", "Linux accounts", "Account IDs clash: "+strings.Join(conflicts, "; ")+".", "fail")
	} else {
		add("users", "Linux accounts", fmt.Sprintf("%d accounts and %d groups will be created with the same IDs.", len(source.Users), len(source.Groups)), "ok")
	}

	if source.MySQLAdminOK {
		add("mysql", "MySQL", fmt.Sprintf("%d databases and %d database users will be copied.", len(source.Databases), source.DBUsers), "ok")
	} else {
		add("mysql", "MySQL", "The panel cannot read MySQL on this server, so databases cannot be copied.", "fail")
	}

	if source.FirewallOn {
		if containsInt(source.FirewallSSH, sshPort) {
			add("firewall", "Firewall", "The firewall rules are copied; they allow SSH on the port used here.", "ok")
		} else {
			add("firewall", "Firewall", fmt.Sprintf("The firewall here does not allow port %d, so its rules are not turned on there (you would be locked out). Copy them by hand.", sshPort), "warn")
		}
	}

	if len(source.OtherPackages) > 0 {
		add("packages", "Packages the panel does not install", "Installed here by hand but not installed there: "+strings.Join(source.OtherPackages, ", ")+". Install and set them up on the new server yourself if you still need them.", "warn")
	}

	if len(source.Unmanaged) > 0 {
		add("unmanaged", "Services the panel does not manage", "Not moved: "+strings.Join(source.Unmanaged, ", ")+". Their files in home folders are copied, but they are not installed or started.", "warn")
	}
	return checks
}

// PreflightReady is true when no check failed.
func PreflightReady(checks []PreflightCheck) bool {
	for _, check := range checks {
		if check.Status == "fail" {
			return false
		}
	}
	return len(checks) > 0
}

// PlanDNSCutover finds the Route 53 A records that point at this server and
// the server names no record covers.
// Names in kept stay on this server and are left alone.
func PlanDNSCutover(zones map[DNSHostedZone][]DNSRecord, sourceIPv4 []string, sourceIPv6 []string, newIP string, domains []string, kept []string) ([]DNSPlanItem, []string) {
	var plan []DNSPlanItem
	var manual []string
	covered := map[string]bool{}
	served := map[string]bool{}
	for _, domain := range domains {
		served[strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))] = true
	}
	keptSet := map[string]bool{}
	for _, name := range kept {
		keptSet[strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))] = true
	}
	mailHosts := map[string]bool{}
	for _, records := range zones {
		for _, record := range records {
			if !strings.EqualFold(record.Type, "MX") {
				continue
			}
			for _, value := range record.Values {
				if fields := strings.Fields(value); len(fields) == 2 {
					mailHosts[dnsPlainName(fields[1])] = true
				}
			}
		}
	}
	zoneList := make([]DNSHostedZone, 0, len(zones))
	for zone := range zones {
		zoneList = append(zoneList, zone)
	}
	sort.Slice(zoneList, func(i, j int) bool { return zoneList[i].Name < zoneList[j].Name })
	for _, zone := range zoneList {
		if zone.PrivateZone {
			continue
		}
		for _, record := range zones[zone] {
			name := dnsPlainName(record.Name)
			switch strings.ToUpper(record.Type) {
			case "A":
				if !anyIn(record.Values, sourceIPv4) {
					continue
				}
				if mailHosts[name] {
					manual = append(manual, fmt.Sprintf("Not switched: %s receives mail (MX); mail is not moved, so it keeps pointing here", name))
					continue
				}
				if !dnsServes(name, served) && dnsServes(name, keptSet) {
					manual = append(manual, fmt.Sprintf("Not switched: %s stays on this server, as you chose", name))
					continue
				}
				if !dnsServes(name, served) {
					manual = append(manual, fmt.Sprintf("Not switched: %s points here but no site on this server uses it; what answers there is not moved", name))
					continue
				}
				newValues := make([]string, 0, len(record.Values))
				for _, value := range record.Values {
					if containsString(sourceIPv4, strings.TrimSpace(value)) {
						value = newIP
					}
					if !containsString(newValues, value) {
						newValues = append(newValues, value)
					}
				}
				plan = append(plan, DNSPlanItem{ZoneID: zone.ID, ZoneName: zone.Name, Name: record.Name, Type: "A", TTL: record.TTL, Values: record.Values, NewValues: newValues})
				covered[name] = true
			case "AAAA":
				if anyIn(record.Values, sourceIPv6) {
					manual = append(manual, fmt.Sprintf("%s has an AAAA record for this server's IPv6 address; update or remove it", name))
				}
			}
		}
	}
	for _, domain := range domains {
		domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
		if domain == "" || dnsCovered(domain, covered) {
			continue
		}
		manual = append(manual, fmt.Sprintf("%s → point its A record to %s", domain, newIP))
	}
	return plan, manual
}

func dnsPlainName(name string) string {
	name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	return strings.ReplaceAll(name, `\052`, "*")
}

// dnsServes says whether a record name belongs to a site nginx serves; a
// wildcard record counts when a served name falls under it.
func dnsServes(name string, served map[string]bool) bool {
	if served[name] {
		return true
	}
	if parent, ok := strings.CutPrefix(name, "*."); ok {
		for domain := range served {
			if _, rest, ok := strings.Cut(domain, "."); ok && rest == parent {
				return true
			}
		}
	}
	return false
}

func dnsCovered(domain string, covered map[string]bool) bool {
	if covered[domain] {
		return true
	}
	if _, parent, ok := strings.Cut(domain, "."); ok && covered["*."+parent] {
		return true
	}
	return false
}

// ParseNginxServerNames returns the real host names in `nginx -T` output.
func ParseNginxServerNames(config string) []string {
	seen := map[string]bool{}
	var names []string
	for _, raw := range strings.Split(config, "\n") {
		line := strings.TrimSpace(raw)
		if !strings.HasPrefix(line, "server_name") {
			continue
		}
		line = strings.TrimSuffix(strings.TrimSpace(strings.TrimPrefix(line, "server_name")), ";")
		for _, name := range strings.Fields(line) {
			name = strings.ToLower(strings.TrimSuffix(name, "."))
			if name == "_" || name == "localhost" || strings.ContainsAny(name, "*~$") || net.ParseIP(name) != nil || !strings.Contains(name, ".") || seen[name] {
				continue
			}
			seen[name] = true
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

// ParseNginxRoots returns the directories named by `root` directives.
func ParseNginxRoots(config string) []string {
	seen := map[string]bool{}
	var roots []string
	for _, raw := range strings.Split(config, "\n") {
		line := strings.TrimSpace(raw)
		if !strings.HasPrefix(line, "root ") && !strings.HasPrefix(line, "root\t") {
			continue
		}
		path := strings.Trim(strings.TrimSuffix(strings.TrimSpace(line[4:]), ";"), `"'`)
		if !strings.HasPrefix(path, "/") || strings.Contains(path, "$") || seen[path] {
			continue
		}
		seen[path] = true
		roots = append(roots, path)
	}
	sort.Strings(roots)
	return roots
}

// MigrationSite is one nginx site file and what it serves.
type MigrationSite struct {
	File      string   `json:"file"`
	Names     []string `json:"names"`
	Roots     []string `json:"roots,omitempty"`
	Upstreams []string `json:"upstreams,omitempty"`
	// Defines are the upstream blocks declared in the file.
	Defines []string `json:"defines,omitempty"`
}

// ParseNginxSites splits `nginx -T` output into the site files under
// sites-enabled and conf.d that serve at least one host name.
func ParseNginxSites(config string) []MigrationSite {
	const marker = "# configuration file "
	var sites []MigrationSite
	var file string
	var body strings.Builder
	flush := func() {
		if !isMigrationSiteFile(file) {
			return
		}
		section := body.String()
		names := ParseNginxServerNames(section)
		if len(names) == 0 {
			return
		}
		sites = append(sites, MigrationSite{File: file, Names: names, Roots: ParseNginxRoots(section), Upstreams: parseNginxUpstreams(section), Defines: parseNginxUpstreamBlocks(section)})
	}
	for _, line := range strings.Split(config, "\n") {
		if rest, ok := strings.CutPrefix(line, marker); ok && strings.HasSuffix(rest, ":") {
			flush()
			file = strings.TrimSuffix(rest, ":")
			body.Reset()
			continue
		}
		body.WriteString(line)
		body.WriteByte('\n')
	}
	flush()
	sort.Slice(sites, func(i, j int) bool { return sites[i].File < sites[j].File })
	return sites
}

var nginxUpstreamBlockPattern = regexp.MustCompile(`(?:^|[\s;}])upstream\s+([A-Za-z0-9_.-]+)\s*\{`)

func parseNginxUpstreamBlocks(section string) []string {
	var out []string
	for _, raw := range strings.Split(section, "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "#") {
			continue
		}
		for _, match := range nginxUpstreamBlockPattern.FindAllStringSubmatch(line, -1) {
			if !containsString(out, match[1]) {
				out = append(out, match[1])
			}
		}
	}
	return out
}

var nginxProxyPassPattern = regexp.MustCompile(`(?:^|[\s{;])proxy_pass\s+([^;\s]+)\s*;`)

func parseNginxUpstreams(section string) []string {
	seen := map[string]bool{}
	var out []string
	for _, raw := range strings.Split(section, "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "#") {
			continue
		}
		for _, match := range nginxProxyPassPattern.FindAllStringSubmatch(line, -1) {
			target := match[1]
			if _, rest, ok := strings.Cut(target, "://"); ok {
				target = rest
			}
			target, _, _ = strings.Cut(target, "/")
			if target == "" || strings.Contains(target, "$") || seen[target] {
				continue
			}
			seen[target] = true
			out = append(out, target)
		}
	}
	return out
}

// ApplyMigrationKeep leaves the kept site files out of what the migration
// checks, switches and copies, and returns the host names that stay here.
// A name another moved site also serves is still moved.
func ApplyMigrationKeep(inv SourceInventory, keep []string) (SourceInventory, []string, error) {
	if len(keep) == 0 {
		return inv, nil, nil
	}
	keepSet := map[string]bool{}
	for _, file := range keep {
		keepSet[file] = true
	}
	known := map[string]bool{}
	moved := map[string]bool{}
	var keptRoots, movedRoots []string
	for _, site := range inv.Sites {
		known[site.File] = true
		if keepSet[site.File] {
			keptRoots = append(keptRoots, site.Roots...)
			continue
		}
		movedRoots = append(movedRoots, site.Roots...)
		for _, name := range site.Names {
			moved[name] = true
		}
	}
	for _, file := range keep {
		if !known[file] {
			return inv, nil, fmt.Errorf("%s is no longer an nginx site on this server; check the new server again", file)
		}
	}
	// The new server does not get a kept file, so a moved site must not
	// depend on an upstream block declared there: nginx would refuse to start.
	keptDefines := map[string]string{}
	for _, site := range inv.Sites {
		if keepSet[site.File] {
			for _, name := range site.Defines {
				keptDefines[name] = site.File
			}
		}
	}
	for _, site := range inv.Sites {
		if keepSet[site.File] {
			continue
		}
		for _, upstream := range site.Upstreams {
			if file, ok := keptDefines[upstream]; ok {
				return inv, nil, fmt.Errorf("%s uses the upstream %s declared in %s; keep both on this server or move both", site.File, upstream, file)
			}
		}
	}
	keptSet := map[string]bool{}
	var kept []string
	for _, site := range inv.Sites {
		if !keepSet[site.File] {
			continue
		}
		for _, name := range site.Names {
			if !moved[name] && !keptSet[name] {
				keptSet[name] = true
				kept = append(kept, name)
			}
		}
	}
	sort.Strings(kept)

	domains := make([]string, 0, len(inv.Domains))
	for _, domain := range inv.Domains {
		if !keptSet[domain] {
			domains = append(domains, domain)
		}
	}
	inv.Domains = domains

	onlyKept := map[string]bool{}
	for _, root := range MigrationCopyRoots(keptRoots) {
		onlyKept[root] = true
	}
	for _, root := range MigrationCopyRoots(movedRoots) {
		delete(onlyKept, root)
	}
	roots := make([]string, 0, len(inv.SiteRoots))
	for _, root := range inv.SiteRoots {
		if !onlyKept[root] {
			roots = append(roots, root)
		}
	}
	inv.SiteRoots = roots
	return inv, kept, nil
}

// migrationKeepCheck tells what staying on this server means.
func migrationKeepCheck(keep, kept []string) PreflightCheck {
	files := fmt.Sprintf("%d site files stay", len(keep))
	if len(keep) == 1 {
		files = "1 site file stays"
	}
	detail := fmt.Sprintf("%s on this server, serving %s. Their files are copied, but the new server does not serve them, they are not checked there and their DNS is not changed.", files, strings.Join(kept, ", "))
	if len(kept) == 0 {
		detail = files + " on this server, but every name it serves also belongs to a site that moves, so those names move."
	}
	return PreflightCheck{ID: "keep", Label: "Staying here", Detail: detail, Status: "ok"}
}

// MigrationCopyRoots turns site roots into the folders to copy: roots under
// /home and /var/www are already covered, a project under /opt or /srv is
// copied whole (its root is often a "current" link into a releases folder),
// and a Laravel or build root such as /data/app/public is copied with its
// project folder.
func MigrationCopyRoots(roots []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, root := range roots {
		root = strings.TrimSuffix(root, "/")
		if root == "" || strings.HasPrefix(root, "/home/") || strings.HasPrefix(root, "/var/www/") || root == "/var/www" {
			continue
		}
		if strings.HasPrefix(root, "/usr/share/") || strings.HasPrefix(root, "/etc/") || strings.HasPrefix(root, "/var/lib/") {
			continue
		}
		parts := strings.Split(strings.TrimPrefix(root, "/"), "/")
		if (parts[0] == "opt" || parts[0] == "srv") && len(parts) > 2 {
			parts = parts[:2]
			root = "/" + strings.Join(parts, "/")
		}
		switch parts[len(parts)-1] {
		case "public", "dist", "build", "web", "html", "public_html":
			if len(parts) > 2 {
				root = "/" + strings.Join(parts[:len(parts)-1], "/")
			}
		}
		if len(strings.Split(strings.TrimPrefix(root, "/"), "/")) < 2 || seen[root] || root == "/opt/server-side-control" {
			continue
		}
		seen[root] = true
		out = append(out, root)
	}
	sort.Strings(out)
	return out
}

// FilterMigrationPackages keeps the packages the new server needs.
func FilterMigrationPackages(manual []string) []string {
	var out []string
	for _, name := range manual {
		name = strings.TrimSpace(name)
		if strings.Contains(name, ":") {
			name, _, _ = strings.Cut(name, ":")
		}
		if migrationPackagePattern.MatchString(name) && !containsString(out, name) {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// MigrationOtherPackages lists the hand-installed packages that are neither
// moved nor part of a stock Ubuntu install.
func MigrationOtherPackages(manual []string) []string {
	var out []string
	for _, name := range manual {
		name = strings.TrimSpace(name)
		if strings.Contains(name, ":") {
			name, _, _ = strings.Cut(name, ":")
		}
		if name == "" || migrationPackagePattern.MatchString(name) || migrationBasePackages.MatchString(name) || containsString(out, name) {
			continue
		}
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// ParseUFWStatus reports whether ufw is active and which ports allow SSH
// from anywhere (a rule for one address would lock this server out).
func ParseUFWStatus(output string) (bool, []int) {
	active := false
	var ports []int
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "Status:") {
			active = strings.Contains(line, "active") && !strings.Contains(line, "inactive")
			continue
		}
		fields := strings.Fields(line)
		allow := -1
		for i, field := range fields {
			if field == "ALLOW" {
				allow = i
				break
			}
		}
		if allow < 1 {
			continue
		}
		from := fields[allow+1:]
		if len(from) > 0 && from[0] == "IN" {
			from = from[1:]
		}
		if len(from) == 0 || from[0] != "Anywhere" {
			continue
		}
		target := fields[0]
		if target == "OpenSSH" {
			if !containsInt(ports, 22) {
				ports = append(ports, 22)
			}
			continue
		}
		target = strings.TrimSuffix(target, "/tcp")
		if port, err := strconv.Atoi(target); err == nil && !containsInt(ports, port) {
			ports = append(ports, port)
		}
	}
	sort.Ints(ports)
	return active, ports
}

// ParseMigrationGroups picks the regular groups from /etc/group; they are
// recreated with the same GID.
func ParseMigrationGroups(content string) []MigrationGroup {
	var groups []MigrationGroup
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Split(strings.TrimSpace(line), ":")
		if len(fields) < 4 {
			continue
		}
		gid, err := strconv.Atoi(fields[2])
		if err != nil || gid < 1000 || gid >= 65534 || !migrationUserPattern.MatchString(fields[0]) {
			continue
		}
		groups = append(groups, MigrationGroup{Name: fields[0], GID: gid})
	}
	return groups
}

// ParseMigrationUsers picks the human accounts from /etc/passwd.
func ParseMigrationUsers(passwd string) []MigrationUser {
	var users []MigrationUser
	for _, line := range strings.Split(passwd, "\n") {
		fields := strings.Split(strings.TrimSpace(line), ":")
		if len(fields) < 7 {
			continue
		}
		uid, err1 := strconv.Atoi(fields[2])
		gid, err2 := strconv.Atoi(fields[3])
		if err1 != nil || err2 != nil || uid < 1000 || uid >= 65534 || !migrationUserPattern.MatchString(fields[0]) {
			continue
		}
		users = append(users, MigrationUser{Name: fields[0], UID: uid, GID: gid, Home: fields[5], Shell: fields[6]})
	}
	return users
}

// ParseIPAddrs reads `ip -o addr show scope global` output.
func ParseIPAddrs(output string) (v4 []string, v6 []string) {
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] != "inet" && fields[i] != "inet6" {
				continue
			}
			addr, _, _ := strings.Cut(fields[i+1], "/")
			ip := net.ParseIP(addr)
			if ip == nil || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
				continue
			}
			if ip.To4() != nil {
				v4 = append(v4, ip.String())
			} else {
				v6 = append(v6, ip.String())
			}
		}
	}
	return v4, v6
}

// ParseLocalIPv4 returns every global IPv4 address, private ones included.
func ParseLocalIPv4(output string) []string {
	var v4 []string
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] != "inet" {
				continue
			}
			addr, _, _ := strings.Cut(fields[i+1], "/")
			if ip := net.ParseIP(addr); ip != nil && ip.To4() != nil && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !containsString(v4, ip.String()) {
				v4 = append(v4, ip.String())
			}
		}
	}
	return v4
}

// MigrationSiteOK says whether a probe of a site on the new server passed.
func MigrationSiteOK(code int) bool {
	return code >= 100 && code < 500
}

// MigrationSiteMatches compares a site's answer on the new server with its
// answer here: a site that works here must work there, and a 404 there is
// only fine when it is a 404 here too.
func MigrationSiteMatches(source, target int) bool {
	if target == 0 || target >= 500 {
		return false
	}
	if source == 0 || source >= 500 || source == target {
		return MigrationSiteOK(target)
	}
	if source < 400 {
		return target < 400
	}
	return target >= 400 && target < 500
}

// FormatBytes renders a byte count for people.
func FormatBytes(value int64) string {
	if value < 1024 {
		return fmt.Sprintf("%d B", value)
	}
	units := []string{"KB", "MB", "GB", "TB"}
	size := float64(value) / 1024
	index := 0
	for size >= 1024 && index < len(units)-1 {
		size /= 1024
		index++
	}
	if size >= 100 {
		return fmt.Sprintf("%.0f %s", size, units[index])
	}
	return fmt.Sprintf("%.1f %s", size, units[index])
}

func containsInt(values []int, wanted int) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func containsString(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func anyIn(values []string, set []string) bool {
	for _, value := range values {
		if containsString(set, strings.TrimSpace(value)) {
			return true
		}
	}
	return false
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
