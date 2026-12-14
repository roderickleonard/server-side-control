package web

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/kaganyegin/server-side-control/internal/auth"
	"github.com/kaganyegin/server-side-control/internal/store"
)

// The read-only API serves the mobile app. It only answers GET requests on
// the routes below, authenticated with an API token the admin creates in
// Settings, so a leaked token can read the server's state but never change it.

const (
	apiPathPrefix   = "/api/v1/"
	apiTokenPrefix  = "sscro_"
	apiAuthProvider = "api-token"
)

// newAPIToken returns a fresh token, the prefix shown in the token list and
// the hash that is stored.
func newAPIToken() (token string, prefix string, hash string, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", "", err
	}
	token = apiTokenPrefix + base64.RawURLEncoding.EncodeToString(raw)
	return token, token[:len(apiTokenPrefix)+6], hashAPIToken(token), nil
}

func hashAPIToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func bearerToken(r *http.Request) string {
	header := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(header) < 7 || !strings.EqualFold(header[:7], "bearer ") {
		return ""
	}
	return strings.TrimSpace(header[7:])
}

// handleAPI authenticates an API token and serves one read-only route.
func (a *App) handleAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "the API is read-only"})
		return
	}
	clientIP := a.clientAddress(r)
	if a.loginRateLimiter != nil {
		if err := a.loginRateLimiter.Check(clientIP, ""); err != nil {
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many failed attempts, try again later"})
			return
		}
	}
	token := bearerToken(r)
	if a.store == nil || !strings.HasPrefix(token, apiTokenPrefix) {
		a.rejectAPIToken(w, clientIP)
		return
	}
	record, err := a.store.FindAPITokenByHash(r.Context(), hashAPIToken(token))
	if errors.Is(err, store.ErrAPITokenNotFound) {
		a.rejectAPIToken(w, clientIP)
		return
	}
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "the panel database is not reachable"})
		return
	}
	identity := auth.Identity{Username: record.Owner, DisplayName: record.Owner, AuthProvider: apiAuthProvider}
	// A token keeps working only while its owner is the panel admin.
	if !a.panelAccess().IsAdmin(identity) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "this token's account no longer has panel access"})
		return
	}
	r = r.WithContext(auth.ContextWithIdentity(r.Context(), identity))

	switch strings.TrimPrefix(r.URL.Path, apiPathPrefix) {
	case "overview":
		a.handleAPIOverview(w, r, record)
	case "live":
		a.handleDashboardLive(w, r)
	case "pm2":
		a.handleDashboardPM2(w, r)
	case "updates":
		a.handleMaintenanceStatus(w, r)
	case "sites":
		a.handleAPISites(w, r)
	case "audit":
		a.handleAPIAudit(w, r)
	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown API route"})
	}
}

func (a *App) rejectAPIToken(w http.ResponseWriter, clientIP string) {
	if a.loginRateLimiter != nil {
		a.loginRateLimiter.RecordFailure(clientIP, "")
	}
	w.Header().Set("WWW-Authenticate", `Bearer realm="server-side-control"`)
	writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid or revoked API token"})
}

type apiOverviewResponse struct {
	AppName    string            `json:"app_name"`
	TokenLabel string            `json:"token_label"`
	Account    string            `json:"account"`
	Host       dashboardHostInfo `json:"host"`
	Sites      int               `json:"sites"`
	ServerTime int64             `json:"server_time"`
}

func (a *App) handleAPIOverview(w http.ResponseWriter, r *http.Request, token store.APIToken) {
	snapshot := a.metrics.Snapshot()
	writeJSON(w, http.StatusOK, apiOverviewResponse{
		AppName:    a.cfg.AppName,
		TokenLabel: token.Label,
		Account:    token.Owner,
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
		Sites:      len(a.listManagedSites(r)),
		ServerTime: time.Now().Unix(),
	})
}

// apiSite is what the app shows for a site. Secrets such as the deploy
// webhook secret are left out.
type apiSite struct {
	Name           string `json:"name"`
	Domain         string `json:"domain"`
	Owner          string `json:"owner"`
	Runtime        string `json:"runtime"`
	PHPVersion     string `json:"php_version,omitempty"`
	NodeVersion    string `json:"node_version,omitempty"`
	UpstreamURL    string `json:"upstream_url,omitempty"`
	Root           string `json:"root"`
	Database       string `json:"database,omitempty"`
	AutoDeploy     bool   `json:"auto_deploy"`
	AutoBranch     string `json:"auto_deploy_branch,omitempty"`
	BackupStatus   string `json:"backup_status,omitempty"`
	BackupLastRun  int64  `json:"backup_last_run,omitempty"`
	BackupSchedule int    `json:"backup_schedule_hours,omitempty"`
	CreatedAt      int64  `json:"created_at"`
}

func (a *App) handleAPISites(w http.ResponseWriter, r *http.Request) {
	sites := a.listManagedSites(r)
	response := make([]apiSite, 0, len(sites))
	for _, site := range sites {
		entry := apiSite{
			Name:           site.Name,
			Domain:         site.DomainName,
			Owner:          site.OwnerLinuxUser,
			Runtime:        site.Runtime,
			PHPVersion:     site.PHPVersion,
			NodeVersion:    site.NodeVersion,
			UpstreamURL:    site.UpstreamURL,
			Root:           site.RootDirectory,
			Database:       site.DatabaseName,
			AutoDeploy:     site.AutoDeployEnabled,
			AutoBranch:     site.AutoDeployBranch,
			BackupStatus:   site.BackupLastStatus,
			BackupSchedule: site.BackupScheduleHours,
			CreatedAt:      site.CreatedAt.Unix(),
		}
		if site.BackupLastRunAt != nil {
			entry.BackupLastRun = site.BackupLastRunAt.Unix()
		}
		response = append(response, entry)
	}
	writeJSON(w, http.StatusOK, map[string]any{"sites": response})
}

type apiAuditEntry struct {
	ID        int64  `json:"id"`
	Actor     string `json:"actor"`
	Action    string `json:"action"`
	Target    string `json:"target"`
	Outcome   string `json:"outcome"`
	Metadata  string `json:"metadata,omitempty"`
	CreatedAt int64  `json:"created_at"`
}

func (a *App) handleAPIAudit(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	outcome := strings.TrimSpace(r.URL.Query().Get("outcome"))
	if outcome != "" && outcome != "success" && outcome != "failure" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "outcome must be success or failure"})
		return
	}
	logs, err := a.store.ListAuditLogsFiltered(r.Context(), limit, "created_at", "desc", outcome)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "audit log could not be read"})
		return
	}
	entries := make([]apiAuditEntry, 0, len(logs))
	for _, entry := range logs {
		entries = append(entries, apiAuditEntry{
			ID:        entry.ID,
			Actor:     entry.Actor,
			Action:    entry.Action,
			Target:    entry.Target,
			Outcome:   entry.Outcome,
			Metadata:  entry.Metadata,
			CreatedAt: entry.CreatedAt.Unix(),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

// loadAPITokens lists the admin's API tokens for the Settings page.
func (a *App) loadAPITokens(r *http.Request, data *TemplateData) {
	data.APITokens = nil
	if !data.CanManageAPITokens || a.store == nil {
		return
	}
	identity, ok := auth.IdentityFromContext(r.Context())
	if !ok {
		return
	}
	tokens, err := a.store.ListAPITokens(r.Context(), identity.Username)
	if err != nil {
		if data.RequestError == "" {
			data.RequestError = "API token list could not be loaded: " + err.Error()
		}
		return
	}
	data.APITokens = tokens
}
