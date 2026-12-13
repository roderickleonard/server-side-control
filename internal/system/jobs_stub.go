//go:build !linux

package system

import "errors"

var errJobsUnsupported = errors.New("background jobs need systemd on a Linux host")

// NewSystemJobStore returns the store the helper uses on the server.
func NewSystemJobStore() *JobStore {
	return &JobStore{Dir: JobsDir}
}

// LaunchJob is only available on Linux.
func LaunchJob(id string, helperBinary string) error {
	return errJobsUnsupported
}

// StopJob is only available on Linux.
func StopJob(id string) error {
	return errJobsUnsupported
}
