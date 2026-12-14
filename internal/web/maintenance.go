package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/kaganyegin/server-side-control/internal/auth"
	"github.com/kaganyegin/server-side-control/internal/system"
)

const (
	maintenanceStatusKey = "maintenance:status"
	maintenanceStatusTTL = 5 * time.Minute
)

// errAdminOnly is returned for actions only the panel admin may run.
var errAdminOnly = errors.New("only the panel admin account can do this")

// isPanelAdmin reports whether the request comes from the panel admin
// account. A Linux account that happens to have the same name and signs in
// through PAM is not the admin.
func (a *App) isPanelAdmin(ctx context.Context) bool {
	identity, ok := auth.IdentityFromContext(ctx)
	if !ok {
		return false
	}
	return a.panelAccess().IsAdmin(identity)
}

// panelAccess returns who may use the panel: the admin, plus the Linux
// accounts listed in PANEL_PAM_ALLOWED_USERS.
func (a *App) panelAccess() *auth.PanelAccess {
	adminUsername := ""
	if a.adminAuth != nil {
		adminUsername = a.adminAuth.Username()
	}
	return auth.NewPanelAccess(adminUsername, a.cfg.PAMAllowedUsers)
}

func (a *App) currentUsername(ctx context.Context) string {
	if identity, ok := auth.IdentityFromContext(ctx); ok {
		return identity.Username
	}
	return ""
}

func (a *App) handleMaintenance(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	data := TemplateData{
		Title:          "Maintenance",
		DatabaseStatus: a.databaseStatus(r.Context()),
		Metrics:        a.metrics.Snapshot(),
		IsPanelAdmin:   a.isPanelAdmin(r.Context()),
	}
	jobs, err := a.listJobs(r.Context())
	if err != nil {
		data.RequestError = "Job history could not be loaded: " + err.Error()
	}
	data.Jobs = jobs
	for i := range jobs {
		if jobs[i].Active() {
			data.ActiveJob = &jobs[i]
			break
		}
	}
	if jobFinishedRecently(jobs, time.Now(), maintenanceStatusTTL) {
		// A job that finished while nobody watched it may have changed the
		// packages; do not show the status cached before it.
		a.slowCache.delete(maintenanceStatusKey)
	}
	a.render(r.Context(), w, r.URL.Path, "maintenance.html", data)
}

// jobFinishedRecently says whether a job ended within the last window.
func jobFinishedRecently(jobs []system.JobStatus, now time.Time, window time.Duration) bool {
	for _, job := range jobs {
		if job.FinishedAt > 0 && now.Sub(time.Unix(job.FinishedAt, 0)) < window {
			return true
		}
	}
	return false
}

func (a *App) listJobs(ctx context.Context) ([]system.JobStatus, error) {
	if a.helper == nil {
		return nil, errors.New("the privileged helper is not configured")
	}
	var jobs []system.JobStatus
	if _, err := a.helper.Call(ctx, "jobs.list", map[string]any{}, &jobs); err != nil {
		return nil, err
	}
	return jobs, nil
}

// maintenanceStatusResponse adds the derived values the page needs.
type maintenanceStatusResponse struct {
	system.UpdatesStatus
	RebootRisks []system.PM2BootStatus `json:"reboot_risks"`
	IsAdmin     bool                   `json:"is_admin"`
}

func (a *App) handleMaintenanceStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if a.helper == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "the privileged helper is not configured"})
		return
	}
	if r.URL.Query().Get("fresh") == "1" {
		a.slowCache.delete(maintenanceStatusKey)
	}
	value, err := a.slowCache.get(maintenanceStatusKey, maintenanceStatusTTL, func() (any, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		var status system.UpdatesStatus
		if _, err := a.helper.Call(ctx, "system.updates_status", map[string]any{}, &status); err != nil {
			return nil, err
		}
		return status, nil
	})
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	status := value.(system.UpdatesStatus)
	response := maintenanceStatusResponse{UpdatesStatus: status, RebootRisks: status.RebootRisks(), IsAdmin: a.isPanelAdmin(r.Context())}
	if response.RebootRisks == nil {
		response.RebootRisks = []system.PM2BootStatus{}
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, response)
}

// maintenanceActionRequest is the JSON body of POST /maintenance/action.
type maintenanceActionRequest struct {
	Action string   `json:"action"`
	Mode   string   `json:"mode"`
	At     string   `json:"at"`
	User   string   `json:"user"`
	Accept bool     `json:"accept_risks"`
	Skip   []string `json:"exclude"`
}

type maintenanceActionResponse struct {
	Message   string                  `json:"message,omitempty"`
	Job       *system.JobStatus       `json:"job,omitempty"`
	Scheduled *system.ScheduledReboot `json:"scheduled,omitempty"`
	Output    string                  `json:"output,omitempty"`
}

func (a *App) handleMaintenanceAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !a.isPanelAdmin(r.Context()) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": errAdminOnly.Error()})
		return
	}
	if a.helper == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "the privileged helper is not configured"})
		return
	}
	var request maintenanceActionRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&request); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	response, err := a.runMaintenanceAction(r.Context(), request)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	a.slowCache.delete(maintenanceStatusKey)
	writeJSON(w, http.StatusOK, response)
}

func (a *App) runMaintenanceAction(ctx context.Context, request maintenanceActionRequest) (maintenanceActionResponse, error) {
	actor := a.currentUsername(ctx)
	switch request.Action {
	case "refresh_lists":
		callCtx, cancel := context.WithTimeout(ctx, 6*time.Minute)
		defer cancel()
		output, err := a.helper.Call(callCtx, "system.refresh_package_lists", map[string]any{}, nil)
		a.recordAudit(ctx, "system.refresh_package_lists", "apt", outcomeOf(err), nil)
		if err != nil {
			return maintenanceActionResponse{Output: output}, err
		}
		return maintenanceActionResponse{Message: "Package lists refreshed."}, nil

	case "apply_updates":
		spec := system.ApplyUpdatesSpec{Mode: request.Mode, Exclude: request.Skip}
		if err := spec.Validate(); err != nil {
			return maintenanceActionResponse{}, err
		}
		var job system.JobStatus
		_, err := a.helper.Call(ctx, "jobs.start", system.JobStartRequest{
			Kind:      system.JobKindApplyUpdates,
			StartedBy: actor,
			Spec:      map[string]any{"mode": spec.Mode, "exclude": spec.Exclude},
		}, &job)
		a.recordAudit(ctx, "system.apply_updates", spec.Mode, outcomeOf(err), map[string]any{"exclude": spec.Exclude, "job": job.ID})
		if err != nil {
			return maintenanceActionResponse{}, err
		}
		return maintenanceActionResponse{Message: "Update started.", Job: &job}, nil

	case "reboot":
		reboot := system.RebootRequest{Mode: request.Mode, At: request.At}
		if err := reboot.Validate(); err != nil {
			return maintenanceActionResponse{}, err
		}
		if reboot.Mode != "cancel" && !request.Accept {
			if risks, err := a.rebootRisks(ctx); err == nil && len(risks) > 0 {
				names := make([]string, 0, len(risks))
				for _, risk := range risks {
					names = append(names, risk.User)
				}
				return maintenanceActionResponse{}, fmt.Errorf("PM2 apps of %s would not start after the reboot; fix them first or confirm the risk", strings.Join(names, ", "))
			}
		}
		var scheduled *system.ScheduledReboot
		_, err := a.helper.Call(ctx, "system.reboot", reboot, &scheduled)
		a.recordAudit(ctx, "system.reboot", reboot.Mode, outcomeOf(err), map[string]any{"at": reboot.At, "accepted_risks": request.Accept})
		if err != nil {
			return maintenanceActionResponse{}, err
		}
		message := "Reboot cancelled."
		switch reboot.Mode {
		case "soon":
			message = "The server reboots in about one minute."
		case "at":
			message = "Reboot scheduled for " + reboot.At + " (server time)."
		}
		return maintenanceActionResponse{Message: message, Scheduled: scheduled}, nil

	case "pm2_startup":
		output, err := a.helper.Call(ctx, "system.pm2_startup", map[string]string{"user": request.User}, nil)
		a.recordAudit(ctx, "system.pm2_startup", request.User, outcomeOf(err), nil)
		if err != nil {
			return maintenanceActionResponse{Output: output}, err
		}
		return maintenanceActionResponse{Message: "PM2 apps of " + request.User + " now start on boot.", Output: output}, nil
	}
	return maintenanceActionResponse{}, fmt.Errorf("unknown action %q", request.Action)
}

// rebootRisks uses the cached status when there is one, so a reboot request
// does not wait for a full status collection.
func (a *App) rebootRisks(ctx context.Context) ([]system.PM2BootStatus, error) {
	value, err := a.slowCache.get(maintenanceStatusKey, maintenanceStatusTTL, func() (any, error) {
		var status system.UpdatesStatus
		if _, err := a.helper.Call(ctx, "system.updates_status", map[string]any{}, &status); err != nil {
			return nil, err
		}
		return status, nil
	})
	if err != nil {
		return nil, err
	}
	return value.(system.UpdatesStatus).RebootRisks(), nil
}

func outcomeOf(err error) string {
	if err != nil {
		return "failure"
	}
	return "success"
}

// handleJobLog returns a job's status and new output (GET /jobs/log).
func (a *App) handleJobLog(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if err := system.ValidateJobID(id); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if a.helper == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "the privileged helper is not configured"})
		return
	}
	offset, _ := strconv.ParseInt(r.URL.Query().Get("offset"), 10, 64)
	var chunk system.JobLogChunk
	if _, err := a.helper.Call(r.Context(), "jobs.status", system.JobLogRequest{ID: id, Offset: offset}, &chunk); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	if chunk.Status.Finished() {
		a.slowCache.delete(maintenanceStatusKey)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, chunk)
}

// handleJobCancel stops a cancellable job (POST /jobs/cancel).
func (a *App) handleJobCancel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !a.isPanelAdmin(r.Context()) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": errAdminOnly.Error()})
		return
	}
	var request struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&request); err != nil || system.ValidateJobID(request.ID) != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid job id"})
		return
	}
	var status system.JobStatus
	_, err := a.helper.Call(r.Context(), "jobs.cancel", map[string]string{"id": request.ID}, &status)
	a.recordAudit(r.Context(), "jobs.cancel", request.ID, outcomeOf(err), nil)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, status)
}
