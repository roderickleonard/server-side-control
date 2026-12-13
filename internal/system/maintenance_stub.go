//go:build !linux

package system

import (
	"context"
	"errors"
	"time"
)

var errMaintenanceUnsupported = errors.New("system maintenance is only available on Ubuntu hosts")

// CollectUpdatesStatus is only available on Linux.
func CollectUpdatesStatus(ctx context.Context) UpdatesStatus {
	return UpdatesStatus{CollectedAt: time.Now().Unix(), Notes: []string{errMaintenanceUnsupported.Error()}}
}

// RefreshPackageLists is only available on Linux.
func RefreshPackageLists(ctx context.Context) (string, error) {
	return "", errMaintenanceUnsupported
}

// ApplyUpdatesJob is only available on Linux.
func ApplyUpdatesJob(ctx context.Context, job *JobContext) error {
	return errMaintenanceUnsupported
}

// ScheduleReboot is only available on Linux.
func ScheduleReboot(ctx context.Context, request RebootRequest) (*ScheduledReboot, error) {
	return nil, errMaintenanceUnsupported
}

// EnsurePM2Startup is only available on Linux.
func EnsurePM2Startup(ctx context.Context, user string) (string, error) {
	return "", errMaintenanceUnsupported
}
