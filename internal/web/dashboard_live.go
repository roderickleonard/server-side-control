package web

import (
	"net/http"
	"net/url"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kaganyegin/server-side-control/internal/domain"
	"github.com/kaganyegin/server-side-control/internal/system"
)

const (
	liveSampleInterval = 2 * time.Second
	liveSampleCapacity = 150 // five minutes of history
)

type dashboardLiveResponse struct {
	Supported  bool                `json:"supported"`
	IntervalMS int64               `json:"interval_ms"`
	Samples    []system.LiveSample `json:"samples"`
	Host       dashboardHostInfo   `json:"host"`
}

type dashboardHostInfo struct {
	Hostname      string  `json:"hostname"`
	OSName        string  `json:"os"`
	Uptime        string  `json:"uptime"`
	CPUCores      int     `json:"cpu_cores"`
	MemoryTotalMB uint64  `json:"mem_total_mb"`
	MemoryUsedMB  uint64  `json:"mem_used_mb"`
	DiskTotalGB   uint64  `json:"disk_total_gb"`
	DiskUsedGB    uint64  `json:"disk_used_gb"`
	Load1         float64 `json:"load1"`
	Load5         float64 `json:"load5"`
	Load15        float64 `json:"load15"`
}

// handleDashboardLive returns the live chart samples taken after ?since=
// (unix milliseconds) together with the current host summary.
func (a *App) handleDashboardLive(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	since, _ := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("since")), 10, 64)
	snapshot := a.metrics.Snapshot()
	response := dashboardLiveResponse{
		Supported:  a.live.Supported(),
		IntervalMS: a.live.Interval().Milliseconds(),
		Samples:    a.live.Since(since),
		Host: dashboardHostInfo{
			Hostname:      snapshot.Hostname,
			OSName:        snapshot.OSName,
			Uptime:        snapshot.Uptime,
			CPUCores:      snapshot.CPUCores,
			MemoryTotalMB: snapshot.MemoryTotalMB,
			MemoryUsedMB:  snapshot.MemoryUsedMB,
			DiskTotalGB:   snapshot.DiskTotalGB,
			DiskUsedGB:    snapshot.DiskUsedGB,
			Load1:         snapshot.Load1,
			Load5:         snapshot.Load5,
			Load15:        snapshot.Load15,
		},
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, response)
}

type dashboardPM2Process struct {
	system.PM2Process
	Site     string `json:"site"`
	SiteHref string `json:"site_href"`
}

type dashboardPM2Error struct {
	User  string `json:"user"`
	Error string `json:"error"`
}

type dashboardPM2Response struct {
	Processes []dashboardPM2Process `json:"processes"`
	Errors    []dashboardPM2Error   `json:"errors"`
	Online    int                   `json:"online"`
	Stopped   int                   `json:"stopped"`
	Errored   int                   `json:"errored"`
}

// projectRoot ties a site or subdomain root to the page that manages it.
type projectRoot struct {
	Root  string
	Label string
	Href  string
}

// handleDashboardPM2 lists the PM2 processes of every managed site owner,
// reading the owners side by side.
func (a *App) handleDashboardPM2(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	sites := a.listManagedSites(r)
	roots := a.dashboardProjectRoots(r, sites)

	users := make([]string, 0, len(sites))
	seen := make(map[string]bool, len(sites))
	for _, site := range sites {
		user := strings.TrimSpace(site.OwnerLinuxUser)
		if user != "" && !seen[user] {
			seen[user] = true
			users = append(users, user)
		}
	}
	sort.Strings(users)

	var (
		mu       sync.Mutex
		response = dashboardPM2Response{Processes: []dashboardPM2Process{}, Errors: []dashboardPM2Error{}}
	)
	readers := make([]func(), 0, len(users))
	for _, user := range users {
		user := user
		readers = append(readers, func() {
			processes, err := a.pm2.Processes(user)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				response.Errors = append(response.Errors, dashboardPM2Error{User: user, Error: runtimeErrorMessage(err)})
				return
			}
			for _, process := range processes {
				entry := dashboardPM2Process{PM2Process: process}
				if owner, ok := matchProjectRoot(roots, process.Cwd); ok {
					entry.Site, entry.SiteHref = owner.Label, owner.Href
				}
				response.Processes = append(response.Processes, entry)
			}
		})
	}
	runConcurrently(readers...)

	for _, process := range response.Processes {
		switch process.Status {
		case "online", "launching":
			response.Online++
		case "errored":
			response.Errored++
		default:
			response.Stopped++
		}
	}
	sort.SliceStable(response.Processes, func(i, j int) bool {
		left, right := response.Processes[i], response.Processes[j]
		if pm2StatusRank(left.Status) != pm2StatusRank(right.Status) {
			return pm2StatusRank(left.Status) < pm2StatusRank(right.Status)
		}
		if left.User != right.User {
			return left.User < right.User
		}
		return left.Name < right.Name
	})
	sort.Slice(response.Errors, func(i, j int) bool { return response.Errors[i].User < response.Errors[j].User })
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, response)
}

// pm2StatusRank puts failing processes first, then running, then the rest.
func pm2StatusRank(status string) int {
	switch status {
	case "errored":
		return 0
	case "online", "launching":
		return 1
	default:
		return 2
	}
}

func (a *App) dashboardProjectRoots(r *http.Request, sites []domain.ManagedSite) []projectRoot {
	roots := make([]projectRoot, 0, len(sites))
	for _, site := range sites {
		siteHref := "/sites/details?name=" + url.QueryEscape(site.Name)
		if strings.TrimSpace(site.RootDirectory) != "" {
			roots = append(roots, projectRoot{Root: site.RootDirectory, Label: site.Name, Href: siteHref})
		}
		if a.store == nil {
			continue
		}
		subdomains, err := a.store.ListSiteSubdomains(r.Context(), site.ID)
		if err != nil {
			continue
		}
		for _, subdomain := range subdomains {
			if strings.TrimSpace(subdomain.RootDirectory) == "" {
				continue
			}
			roots = append(roots, projectRoot{
				Root:  subdomain.RootDirectory,
				Label: subdomain.FullDomain,
				Href:  "/sites/subdomains/details?name=" + url.QueryEscape(site.Name) + "&subdomain_id=" + strconv.FormatInt(subdomain.ID, 10),
			})
		}
	}
	return roots
}

// matchProjectRoot finds the deepest project root that contains dir.
func matchProjectRoot(roots []projectRoot, dir string) (projectRoot, bool) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return projectRoot{}, false
	}
	dir = filepath.Clean(dir)
	best := projectRoot{}
	bestLength := -1
	for _, root := range roots {
		clean := filepath.Clean(root.Root)
		if dir != clean && !strings.HasPrefix(dir, strings.TrimSuffix(clean, string(filepath.Separator))+string(filepath.Separator)) {
			continue
		}
		if len(clean) > bestLength {
			best, bestLength = root, len(clean)
		}
	}
	return best, bestLength >= 0
}
