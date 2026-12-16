package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/kaganyegin/server-side-control/internal/config"
	"github.com/kaganyegin/server-side-control/internal/system"
)

// jobHandlers maps each job kind to the code that runs it.
func jobHandlers(cfg config.Config) map[string]system.JobHandler {
	return map[string]system.JobHandler{
		system.JobKindApplyUpdates: system.ApplyUpdatesJob,
		system.JobKindMigration:    system.MigrationJob(migrationDeps(cfg)),
	}
}

func migrationDeps(cfg config.Config) system.MigrationDeps {
	return system.MigrationDeps{
		DNS:               system.NewRoute53DNSManager(cfg.AWSAccessKeyID, cfg.AWSSecretAccessKey),
		MySQLDefaultsFile: cfg.MySQLAdminDefaultsFile,
	}
}

// validateJobSpec checks a job's input before it is queued, so a bad request
// fails in the panel instead of inside the background unit.
func validateJobSpec(kind string, spec map[string]any) error {
	payload, err := json.Marshal(spec)
	if err != nil {
		return fmt.Errorf("encode job spec: %w", err)
	}
	switch kind {
	case system.JobKindApplyUpdates:
		var updates system.ApplyUpdatesSpec
		if err := json.Unmarshal(payload, &updates); err != nil {
			return fmt.Errorf("decode update spec: %w", err)
		}
		return updates.Validate()
	case system.JobKindMigration:
		var migration system.MigrationSpec
		if err := json.Unmarshal(payload, &migration); err != nil {
			return fmt.Errorf("decode migration spec: %w", err)
		}
		return migration.Validate()
	}
	return fmt.Errorf("job kind %q is not available", kind)
}

// handleRunJob is the entry point of a job's systemd unit. It refuses to run
// outside systemd (sudo clears INVOCATION_ID), so the panel account cannot
// start a job directly and skip the checks in jobs.start.
func handleRunJob(id string) int {
	if os.Getenv("INVOCATION_ID") == "" {
		_, _ = fmt.Fprintln(os.Stderr, "run-job only runs inside its systemd unit")
		return 2
	}
	cfg, err := config.Load()
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "load config: %v\n", err)
		return 1
	}
	if err := system.NewSystemJobStore().Run(id, jobHandlers(cfg)); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "run job %s: %v\n", id, err)
		return 1
	}
	return 0
}

func handleMaintenanceAction(cfg config.Config, request system.HelperRequest) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	store := system.NewSystemJobStore()
	switch request.Action {
	case "jobs.start":
		var input system.JobStartRequest
		if err := json.Unmarshal(request.Input, &input); err != nil {
			writeFailure(err, "")
			return
		}
		if err := validateJobSpec(input.Kind, input.Spec); err != nil {
			writeFailure(err, "")
			return
		}
		helperPath, err := os.Executable()
		if err != nil {
			writeFailure(fmt.Errorf("find helper binary: %w", err), "")
			return
		}
		status, err := store.Create(input)
		if err != nil {
			writeFailure(err, "")
			return
		}
		if err := system.LaunchJob(status.ID, helperPath); err != nil {
			_ = store.MarkFailed(status.ID, err)
			writeFailure(err, "")
			return
		}
		writeSuccess(status, "", nil)
	case "jobs.status":
		var input system.JobLogRequest
		if err := json.Unmarshal(request.Input, &input); err != nil {
			writeFailure(err, "")
			return
		}
		chunk, err := store.ReadLog(input.ID, input.Offset)
		writeSuccess(chunk, "", err)
	case "jobs.list":
		jobs, err := store.List(20)
		writeSuccess(jobs, "", err)
	case "jobs.cancel":
		var input struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(request.Input, &input); err != nil {
			writeFailure(err, "")
			return
		}
		status, err := store.Get(input.ID)
		if err != nil {
			writeFailure(err, "")
			return
		}
		if !status.Cancellable {
			writeFailure(errors.New("this job cannot be cancelled once it has started"), "")
			return
		}
		if !status.Active() {
			writeFailure(errors.New("the job is not running"), "")
			return
		}
		if err := system.StopJob(input.ID); err != nil {
			writeFailure(err, "")
			return
		}
		_ = store.MarkCancelled(input.ID)
		status, err = store.Get(input.ID)
		writeSuccess(status, "", err)
	case "system.updates_status":
		writeSuccess(system.CollectUpdatesStatus(ctx), "", nil)
	case "system.refresh_package_lists":
		output, err := system.RefreshPackageLists(ctx)
		writeSuccess(nil, output, err)
	case "system.reboot":
		var input system.RebootRequest
		if err := json.Unmarshal(request.Input, &input); err != nil {
			writeFailure(err, "")
			return
		}
		scheduled, err := system.ScheduleReboot(ctx, input)
		writeSuccess(scheduled, "", err)
	case "system.pm2_startup":
		var input struct {
			User string `json:"user"`
		}
		if err := json.Unmarshal(request.Input, &input); err != nil {
			writeFailure(err, "")
			return
		}
		output, err := system.EnsurePM2Startup(ctx, input.User)
		writeSuccess(nil, output, err)
	case "migration.key":
		key, err := system.EnsureMigrationKey(ctx)
		writeSuccess(key, "", err)
	case "migration.inventory":
		inventory, err := system.CollectSourceInventory(ctx, migrationDeps(cfg))
		if err != nil {
			writeFailure(err, "")
			return
		}
		writeSuccess(map[string]any{"inventory": inventory, "requirements": system.MigrationTargetRequirements(inventory)}, "", nil)
	case "migration.preflight":
		var input struct {
			system.MigrationTarget
			Keep []string `json:"keep"`
		}
		if err := json.Unmarshal(request.Input, &input); err != nil {
			writeFailure(err, "")
			return
		}
		preflight, err := system.CollectMigrationPreflight(ctx, input.MigrationTarget, input.Keep, migrationDeps(cfg))
		writeSuccess(preflight, "", err)
	case "migration.dns":
		var input struct {
			JobID    string `json:"job_id"`
			Rollback bool   `json:"rollback"`
		}
		if err := json.Unmarshal(request.Input, &input); err != nil {
			writeFailure(err, "")
			return
		}
		if status, err := store.Get(input.JobID); err != nil || status.Kind != system.JobKindMigration || status.Active() {
			writeFailure(errors.New("choose a finished migration"), "")
			return
		}
		output, err := system.SwitchMigrationDNS(input.JobID, input.Rollback, migrationDeps(cfg).DNS)
		writeSuccess(nil, output, err)
	default:
		writeFailure(fmt.Errorf("unhandled action %s", request.Action), "")
	}
}
