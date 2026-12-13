package system

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Background jobs are long privileged operations (package upgrades, server
// migration) that must outlive the HTTP request that started them. The helper
// runs each one as a transient systemd unit and keeps its state and output
// under JobsDir, so a closed browser or a restarted panel does not stop it.

const (
	JobsDir = "/var/lib/server-side-control/jobs"

	JobStateQueued    = "queued"
	JobStateRunning   = "running"
	JobStateSucceeded = "succeeded"
	JobStateFailed    = "failed"
	JobStateCancelled = "cancelled"

	JobKindApplyUpdates = "maintenance.apply_updates"
	JobKindMigration    = "migration.run"

	// MaxJobLogChunk caps how much output one status call returns.
	MaxJobLogChunk = 256 << 10
)

var jobIDPattern = regexp.MustCompile(`^[0-9]{8}-[0-9]{6}-[a-f0-9]{8}$`)

// JobKindInfo describes what the panel may start and how.
type JobKindInfo struct {
	Title string
	// Cancellable jobs may be stopped from the panel. Package upgrades are
	// not: stopping dpkg half way can leave the system broken.
	Cancellable bool
}

var jobKinds = map[string]JobKindInfo{
	JobKindApplyUpdates: {Title: "Apply system updates", Cancellable: false},
	JobKindMigration:    {Title: "Server migration", Cancellable: true},
}

// JobStatus is the persisted state of one job (status.json).
type JobStatus struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"`
	Title       string `json:"title"`
	State       string `json:"state"`
	Step        string `json:"step,omitempty"`
	Error       string `json:"error,omitempty"`
	StartedBy   string `json:"started_by,omitempty"`
	CreatedAt   int64  `json:"created_at"`
	StartedAt   int64  `json:"started_at,omitempty"`
	FinishedAt  int64  `json:"finished_at,omitempty"`
	Cancellable bool   `json:"cancellable"`
}

// Finished reports whether the job has reached a final state.
func (s JobStatus) Finished() bool {
	switch s.State {
	case JobStateSucceeded, JobStateFailed, JobStateCancelled:
		return true
	}
	return false
}

// Active reports whether the job is queued or running.
func (s JobStatus) Active() bool {
	return s.State == JobStateQueued || s.State == JobStateRunning
}

// JobStartRequest is the input of the jobs.start helper action.
type JobStartRequest struct {
	Kind      string         `json:"kind"`
	StartedBy string         `json:"started_by"`
	Spec      map[string]any `json:"spec"`
}

// JobLogRequest is the input of the jobs.status helper action.
type JobLogRequest struct {
	ID     string `json:"id"`
	Offset int64  `json:"offset"`
}

// JobLogChunk is a job's status plus the output written since Offset.
type JobLogChunk struct {
	Status     JobStatus `json:"status"`
	Output     string    `json:"output"`
	NextOffset int64     `json:"next_offset"`
	// Truncated is true when output before Offset was skipped because the
	// caller asked for a position further back than MaxJobLogChunk allows.
	Truncated bool `json:"truncated,omitempty"`
}

// LookupJobKind returns the kind's settings, or an error for unknown kinds.
func LookupJobKind(kind string) (JobKindInfo, error) {
	info, ok := jobKinds[strings.TrimSpace(kind)]
	if !ok {
		return JobKindInfo{}, fmt.Errorf("unknown job kind %q", kind)
	}
	return info, nil
}

// ValidateJobID rejects anything that is not an ID this package generated,
// so an ID can never point outside JobsDir.
func ValidateJobID(id string) error {
	if !jobIDPattern.MatchString(strings.TrimSpace(id)) {
		return errors.New("invalid job id")
	}
	return nil
}

// NewJobID returns a sortable, unique job ID such as 20261213-091500-1a2b3c4d.
func NewJobID(now time.Time) (string, error) {
	random := make([]byte, 4)
	if _, err := rand.Read(random); err != nil {
		return "", fmt.Errorf("generate job id: %w", err)
	}
	return now.UTC().Format("20060102-150405") + "-" + hex.EncodeToString(random), nil
}

// JobUnitName is the transient systemd unit a job runs in.
func JobUnitName(id string) string {
	return "ssc-job-" + id
}
