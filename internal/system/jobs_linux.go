//go:build linux

package system

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// NewSystemJobStore returns the store the helper uses on the server.
func NewSystemJobStore() *JobStore {
	return &JobStore{Dir: JobsDir, UnitActive: jobUnitActive}
}

func jobUnitActive(id string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	output, _ := exec.CommandContext(ctx, "systemctl", "is-active", JobUnitName(id)).Output()
	switch strings.TrimSpace(string(output)) {
	case "active", "activating", "deactivating", "reloading":
		return true
	}
	return false
}

// LaunchJob starts a queued job in its own transient systemd unit, so it
// keeps running when the panel or the browser goes away.
func LaunchJob(id string, helperBinary string) error {
	if err := ValidateJobID(id); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "systemd-run",
		"--unit="+JobUnitName(id),
		"--description=Server Side Control job "+id,
		"--collect",
		"--quiet",
		"--property=TimeoutStopSec=60",
		"--setenv=DEBIAN_FRONTEND=noninteractive",
		helperBinary, "run-job", id,
	)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("start job unit: %v: %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}

// StopJob stops a job's unit; the job records itself as cancelled.
func StopJob(id string) error {
	if err := ValidateJobID(id); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, "systemctl", "stop", JobUnitName(id)).CombinedOutput()
	if err != nil {
		return fmt.Errorf("stop job unit: %v: %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}
