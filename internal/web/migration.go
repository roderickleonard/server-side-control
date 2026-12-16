package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/kaganyegin/server-side-control/internal/system"
)

const (
	migrationInventoryKey = "migration:inventory"
	migrationInventoryTTL = 5 * time.Minute
)

func (a *App) handleMigration(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	data := TemplateData{
		Title:          "Server migration",
		DatabaseStatus: a.databaseStatus(r.Context()),
		Metrics:        a.metrics.Snapshot(),
		IsPanelAdmin:   a.isPanelAdmin(r.Context()),
	}
	jobs, err := a.listJobs(r.Context())
	if err != nil {
		data.RequestError = "Migration history could not be loaded: " + err.Error()
	}
	for i := range jobs {
		if jobs[i].Kind != system.JobKindMigration {
			continue
		}
		data.Jobs = append(data.Jobs, jobs[i])
		if jobs[i].Active() && data.ActiveJob == nil {
			data.ActiveJob = &jobs[i]
		}
	}
	a.render(r.Context(), w, r.URL.Path, "migration.html", data)
}

type migrationInventoryResponse struct {
	Inventory    system.SourceInventory  `json:"inventory"`
	Requirements []string                `json:"requirements"`
	Key          system.MigrationKeyInfo `json:"key"`
}

// handleMigrationInventory answers with what would move and the panel's
// public key. Both describe the server's layout, so only the admin sees them.
func (a *App) handleMigrationInventory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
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
	if r.URL.Query().Get("fresh") == "1" {
		a.slowCache.delete(migrationInventoryKey)
	}
	value, err := a.slowCache.get(migrationInventoryKey, migrationInventoryTTL, func() (any, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		var response migrationInventoryResponse
		if _, err := a.helper.Call(ctx, "migration.inventory", map[string]any{}, &response); err != nil {
			return nil, err
		}
		if _, err := a.helper.Call(ctx, "migration.key", map[string]any{}, &response.Key); err != nil {
			return nil, err
		}
		return response, nil
	})
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, value)
}

// migrationActionRequest is the JSON body of POST /migration/action.
type migrationActionRequest struct {
	Action    string `json:"action"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	User      string `json:"user"`
	NewIP     string `json:"new_ip"`
	SwitchDNS bool   `json:"switch_dns"`
	Confirm   bool   `json:"confirm"`
	JobID     string `json:"job_id"`
	Rollback  bool   `json:"rollback"`
	// Keep lists the nginx site files that stay on this server.
	Keep []string `json:"keep"`
}

func (a *App) handleMigrationAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !a.isPanelAdmin(r.Context()) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": errAdminOnly.Error()})
		return
	}
	var request migrationActionRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&request); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request"})
		return
	}
	response, err := a.runMigrationAction(r.Context(), request)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, response)
}

func (a *App) runMigrationAction(ctx context.Context, request migrationActionRequest) (map[string]any, error) {
	target := system.MigrationTarget{Host: request.Host, Port: request.Port, User: request.User}
	switch request.Action {
	case "preflight":
		if err := target.Normalize(); err != nil {
			return nil, err
		}
		keep, err := system.NormalizeMigrationKeep(request.Keep)
		if err != nil {
			return nil, err
		}
		if a.helper == nil {
			return nil, errors.New("the privileged helper is not configured")
		}
		callCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
		var preflight system.MigrationPreflight
		input := map[string]any{"host": target.Host, "port": target.Port, "user": target.User, "keep": keep}
		_, err = a.helper.Call(callCtx, "migration.preflight", input, &preflight)
		a.recordAudit(ctx, "migration.preflight", target.Host, outcomeOf(err), map[string]any{"port": target.Port, "user": target.User, "keep": len(keep)})
		if err != nil {
			return nil, err
		}
		return map[string]any{"preflight": preflight}, nil

	case "start":
		spec := system.MigrationSpec{Target: target, NewIP: request.NewIP, SwitchDNS: request.SwitchDNS, Keep: request.Keep}
		if err := spec.Validate(); err != nil {
			return nil, err
		}
		if !request.Confirm {
			return nil, errors.New("confirm that you want to start the migration")
		}
		if a.helper == nil {
			return nil, errors.New("the privileged helper is not configured")
		}
		var job system.JobStatus
		_, err := a.helper.Call(ctx, "jobs.start", system.JobStartRequest{
			Kind:      system.JobKindMigration,
			StartedBy: a.currentUsername(ctx),
			Spec: map[string]any{
				"target":     spec.Target,
				"new_ip":     spec.NewIP,
				"switch_dns": spec.SwitchDNS,
				"keep":       spec.Keep,
			},
		}, &job)
		a.recordAudit(ctx, "migration.start", spec.Target.Host, outcomeOf(err), map[string]any{"new_ip": spec.NewIP, "switch_dns": spec.SwitchDNS, "keep": spec.Keep, "job": job.ID})
		if err != nil {
			return nil, err
		}
		return map[string]any{"message": "Migration started.", "job": job}, nil

	case "dns":
		if err := system.ValidateJobID(request.JobID); err != nil {
			return nil, err
		}
		if a.helper == nil {
			return nil, errors.New("the privileged helper is not configured")
		}
		callCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
		defer cancel()
		output, err := a.helper.Call(callCtx, "migration.dns", map[string]any{"job_id": request.JobID, "rollback": request.Rollback}, nil)
		action := "migration.dns_switch"
		message := "DNS now points to the new server."
		if request.Rollback {
			action = "migration.dns_rollback"
			message = "DNS points to this server again."
		}
		a.recordAudit(ctx, action, request.JobID, outcomeOf(err), nil)
		if err != nil {
			return map[string]any{"output": output}, err
		}
		return map[string]any{"message": message, "output": output}, nil
	}
	return nil, fmt.Errorf("unknown action %q", request.Action)
}
