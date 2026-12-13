package web

import (
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/kaganyegin/server-side-control/internal/system"
)

// readCache memoises slow, read-only helper calls (each one forks sudo and
// often nvm/pm2/git under the site user) for a short time. Any state-changing
// request clears it, so pages rendered after an action always see fresh data.
type readCache struct {
	mu      sync.Mutex
	entries map[string]readCacheEntry
	calls   map[string]*readCacheCall
	now     func() time.Time
}

type readCacheEntry struct {
	value     any
	err       error
	expiresAt time.Time
}

type readCacheCall struct {
	done  chan struct{}
	value any
	err   error
}

func newReadCache() *readCache {
	return &readCache{
		entries: make(map[string]readCacheEntry),
		calls:   make(map[string]*readCacheCall),
		now:     time.Now,
	}
}

// get returns the cached value for key or runs load once, sharing the result
// with concurrent callers. Errors are cached too, but only for a few seconds,
// so a broken helper does not make every page wait on the same timeout.
func (c *readCache) get(key string, ttl time.Duration, load func() (any, error)) (any, error) {
	if c == nil {
		return load()
	}
	c.mu.Lock()
	if entry, ok := c.entries[key]; ok && c.now().Before(entry.expiresAt) {
		c.mu.Unlock()
		return entry.value, entry.err
	}
	if call, ok := c.calls[key]; ok {
		c.mu.Unlock()
		<-call.done
		return call.value, call.err
	}
	call := &readCacheCall{done: make(chan struct{})}
	c.calls[key] = call
	c.mu.Unlock()

	call.value, call.err = load()

	c.mu.Lock()
	delete(c.calls, key)
	keep := ttl
	if call.err != nil && keep > 5*time.Second {
		keep = 5 * time.Second
	}
	if keep > 0 {
		c.entries[key] = readCacheEntry{value: call.value, err: call.err, expiresAt: c.now().Add(keep)}
	}
	c.mu.Unlock()
	close(call.done)
	return call.value, call.err
}

func (c *readCache) invalidate() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.entries = make(map[string]readCacheEntry)
	c.mu.Unlock()
}

// delete drops one key.
func (c *readCache) delete(key string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	delete(c.entries, key)
	c.mu.Unlock()
}

func cachedValue[T any](c *readCache, key string, ttl time.Duration, load func() (T, error)) (T, error) {
	value, err := c.get(key, ttl, func() (any, error) { return load() })
	typed, _ := value.(T)
	return typed, err
}

// cacheInvalidationMiddleware drops cached reads around every request that may
// change server state (form posts, action streams, websocket terminals).
func (a *App) cacheInvalidationMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !requestMayMutate(r) {
			next.ServeHTTP(w, r)
			return
		}
		a.cache.invalidate()
		defer a.cache.invalidate()
		next.ServeHTTP(w, r)
	})
}

func requestMayMutate(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return true
	}
	return strings.HasSuffix(r.URL.Path, "/terminal-ws")
}

const (
	runtimeInspectTTL = 2 * time.Minute
	repoInspectTTL    = 20 * time.Second
	gitAuthInspectTTL = time.Minute
	pm2ListTTL        = 5 * time.Second
	linuxUsersTTL     = time.Minute
	phpVersionsTTL    = 2 * time.Minute
	dnsListTTL        = 2 * time.Minute
	metricsTTL        = 3 * time.Second
)

// cachedMetricsCollector shares one snapshot between the renders of a few
// seconds: a snapshot walks every process in /proc.
type cachedMetricsCollector struct {
	system.MetricsCollector
	cache *readCache
}

func (m cachedMetricsCollector) Snapshot() system.Snapshot {
	snapshot, _ := cachedValue(m.cache, "metrics:snapshot", metricsTTL, func() (system.Snapshot, error) {
		return m.MetricsCollector.Snapshot(), nil
	})
	snapshot.Alerts = slices.Clone(snapshot.Alerts)
	snapshot.TopProcesses = slices.Clone(snapshot.TopProcesses)
	return snapshot
}

// runConcurrently runs independent slow reads side by side and waits for all.
func runConcurrently(fns ...func()) {
	var wg sync.WaitGroup
	wg.Add(len(fns))
	for _, fn := range fns {
		go func(fn func()) {
			defer wg.Done()
			fn()
		}(fn)
	}
	wg.Wait()
}

type cachedDNSManager struct {
	system.DNSManager
	cache *readCache
}

func (m cachedDNSManager) ListHostedZones() ([]system.DNSHostedZone, error) {
	zones, err := cachedValue(m.cache, "dns:zones", dnsListTTL, m.DNSManager.ListHostedZones)
	return slices.Clone(zones), err
}

func (m cachedDNSManager) ListRecords(zoneID string) ([]system.DNSRecord, error) {
	records, err := cachedValue(m.cache, "dns:records:"+zoneID, dnsListTTL, func() ([]system.DNSRecord, error) {
		return m.DNSManager.ListRecords(zoneID)
	})
	return slices.Clone(records), err
}

type cachedRuntimeManager struct {
	system.RuntimeManager
	cache *readCache
}

func (m cachedRuntimeManager) Inspect(spec system.RuntimeInspectSpec) (system.RuntimeStatus, error) {
	status, err := cachedValue(m.cache, "runtime:"+spec.User, runtimeInspectTTL, func() (system.RuntimeStatus, error) {
		return m.RuntimeManager.Inspect(spec)
	})
	status.InstalledNodeVersions = slices.Clone(status.InstalledNodeVersions)
	status.AvailableNodeVersions = slices.Clone(status.AvailableNodeVersions)
	return status, err
}

type cachedDeployManager struct {
	system.DeployManager
	cache *readCache
}

func (m cachedDeployManager) Inspect(spec system.RepositoryInspectSpec) (system.RepositoryStatus, error) {
	key := "repo:" + spec.RunAsUser + "\x00" + spec.TargetDirectory
	return cachedValue(m.cache, key, repoInspectTTL, func() (system.RepositoryStatus, error) {
		return m.DeployManager.Inspect(spec)
	})
}

type cachedGitAuthManager struct {
	system.GitAuthManager
	cache *readCache
}

func (m cachedGitAuthManager) Inspect(spec system.GitAuthInspectSpec) (system.GitAuthStatus, error) {
	key := "gitauth:" + spec.User + "\x00" + spec.SiteName + "\x00" + spec.RepositoryURL
	return cachedValue(m.cache, key, gitAuthInspectTTL, func() (system.GitAuthStatus, error) {
		return m.GitAuthManager.Inspect(spec)
	})
}

type cachedPM2Manager struct {
	system.PM2Manager
	cache *readCache
}

func (m cachedPM2Manager) List(user string) (string, error) {
	return cachedValue(m.cache, "pm2:"+user, pm2ListTTL, func() (string, error) {
		return m.PM2Manager.List(user)
	})
}

func (m cachedPM2Manager) Processes(user string) ([]system.PM2Process, error) {
	processes, err := cachedValue(m.cache, "pm2json:"+user, pm2ListTTL, func() ([]system.PM2Process, error) {
		return m.PM2Manager.Processes(user)
	})
	return slices.Clone(processes), err
}

type cachedUserManager struct {
	system.UserManager
	cache *readCache
}

func (m cachedUserManager) ListLinuxUsers() ([]system.LinuxUser, error) {
	users, err := cachedValue(m.cache, "linux-users", linuxUsersTTL, m.UserManager.ListLinuxUsers)
	return slices.Clone(users), err
}

type cachedPHPManager struct {
	system.PHPManager
	cache *readCache
}

func (m cachedPHPManager) ListAvailableVersions() ([]string, error) {
	versions, err := cachedValue(m.cache, "php:available", phpVersionsTTL, m.PHPManager.ListAvailableVersions)
	return slices.Clone(versions), err
}

func (m cachedPHPManager) ListInstallableVersions() ([]string, error) {
	versions, err := cachedValue(m.cache, "php:installable", phpVersionsTTL, m.PHPManager.ListInstallableVersions)
	return slices.Clone(versions), err
}
