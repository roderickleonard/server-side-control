package system

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

// JobStore keeps job state on disk: <dir>/<id>/{status.json,spec.json,output.log}.
type JobStore struct {
	Dir string
	// UnitActive reports whether a job's systemd unit is still alive. When it
	// is set, a job that claims to be running but has no live unit (the
	// server rebooted, the unit was killed) is marked as interrupted.
	UnitActive func(id string) bool
	Now        func() time.Time
}

// JobHandler runs one kind of job. It writes progress to job.Log and returns
// nil on success. ctx is cancelled when the job is stopped.
type JobHandler func(ctx context.Context, job *JobContext) error

// JobContext is what a running job can see and change.
type JobContext struct {
	ID   string
	Spec json.RawMessage
	Log  io.Writer

	store *JobStore
}

// Step records the current step in status.json and writes a marker line to
// the log, so the panel can show progress.
func (c *JobContext) Step(name string) {
	name = strings.TrimSpace(name)
	_, _ = fmt.Fprintf(c.Log, "\n==> %s\n", name)
	_ = c.store.update(c.ID, func(status *JobStatus) {
		status.Step = name
	})
}

// Logf writes one formatted line to the job log.
func (c *JobContext) Logf(format string, args ...any) {
	_, _ = fmt.Fprintf(c.Log, format+"\n", args...)
}

func (s *JobStore) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *JobStore) jobDir(id string) (string, error) {
	if err := ValidateJobID(id); err != nil {
		return "", err
	}
	return filepath.Join(s.Dir, id), nil
}

// lock serialises job creation so two requests cannot both pass the
// "nothing else is running" check.
func (s *JobStore) lock() (func(), error) {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("create jobs directory: %w", err)
	}
	file, err := os.OpenFile(filepath.Join(s.Dir, ".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open jobs lock: %w", err)
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("lock jobs directory: %w", err)
	}
	return func() {
		_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
		_ = file.Close()
	}, nil
}

// Create validates the request and records a queued job. Only one job may be
// active at a time: upgrades and migrations both touch the whole system.
func (s *JobStore) Create(request JobStartRequest) (JobStatus, error) {
	info, err := LookupJobKind(request.Kind)
	if err != nil {
		return JobStatus{}, err
	}
	unlock, err := s.lock()
	if err != nil {
		return JobStatus{}, err
	}
	defer unlock()

	existing, err := s.List(0)
	if err != nil {
		return JobStatus{}, err
	}
	for _, job := range existing {
		if job.Active() {
			return JobStatus{}, fmt.Errorf("another job is still running: %s (%s)", job.Title, job.ID)
		}
	}

	id, err := NewJobID(s.now())
	if err != nil {
		return JobStatus{}, err
	}
	dir := filepath.Join(s.Dir, id)
	if err := os.Mkdir(dir, 0o700); err != nil {
		return JobStatus{}, fmt.Errorf("create job directory: %w", err)
	}
	spec, err := json.Marshal(request.Spec)
	if err != nil {
		return JobStatus{}, fmt.Errorf("encode job spec: %w", err)
	}
	if err := writeFileAtomic(filepath.Join(dir, "spec.json"), spec); err != nil {
		return JobStatus{}, err
	}
	if err := os.WriteFile(filepath.Join(dir, "output.log"), nil, 0o600); err != nil {
		return JobStatus{}, fmt.Errorf("create job log: %w", err)
	}
	status := JobStatus{
		ID:          id,
		Kind:        request.Kind,
		Title:       info.Title,
		State:       JobStateQueued,
		StartedBy:   strings.TrimSpace(request.StartedBy),
		CreatedAt:   s.now().Unix(),
		Cancellable: info.Cancellable,
	}
	if err := s.write(status); err != nil {
		return JobStatus{}, err
	}
	return status, nil
}

func (s *JobStore) write(status JobStatus) error {
	dir, err := s.jobDir(status.ID)
	if err != nil {
		return err
	}
	payload, err := json.MarshalIndent(status, "", "  ")
	if err != nil {
		return fmt.Errorf("encode job status: %w", err)
	}
	return writeFileAtomic(filepath.Join(dir, "status.json"), payload)
}

func (s *JobStore) update(id string, change func(*JobStatus)) error {
	status, err := s.read(id)
	if err != nil {
		return err
	}
	change(&status)
	return s.write(status)
}

func (s *JobStore) read(id string) (JobStatus, error) {
	dir, err := s.jobDir(id)
	if err != nil {
		return JobStatus{}, err
	}
	payload, err := os.ReadFile(filepath.Join(dir, "status.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return JobStatus{}, fmt.Errorf("job %s not found", id)
		}
		return JobStatus{}, fmt.Errorf("read job status: %w", err)
	}
	var status JobStatus
	if err := json.Unmarshal(payload, &status); err != nil {
		return JobStatus{}, fmt.Errorf("decode job status: %w", err)
	}
	return status, nil
}

// Get returns a job's status, marking it interrupted when its unit is gone.
func (s *JobStore) Get(id string) (JobStatus, error) {
	status, err := s.read(id)
	if err != nil {
		return JobStatus{}, err
	}
	return s.reconcile(status), nil
}

// reconcile turns a job whose process has disappeared into a failed one.
// Queued jobs get a grace period: systemd-run may not have started yet.
func (s *JobStore) reconcile(status JobStatus) JobStatus {
	if !status.Active() || s.UnitActive == nil {
		return status
	}
	if status.State == JobStateQueued && s.now().Unix()-status.CreatedAt < 30 {
		return status
	}
	if s.UnitActive(status.ID) {
		return status
	}
	status.State = JobStateFailed
	status.Error = "the job stopped unexpectedly (server restart or killed process)"
	status.FinishedAt = s.now().Unix()
	_ = s.write(status)
	return status
}

// List returns the most recent jobs first; limit <= 0 returns all of them.
func (s *JobStore) List(limit int) ([]JobStatus, error) {
	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read jobs directory: %w", err)
	}
	ids := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() && ValidateJobID(entry.Name()) == nil {
			ids = append(ids, entry.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(ids)))
	jobs := make([]JobStatus, 0, len(ids))
	for _, id := range ids {
		status, err := s.Get(id)
		if err != nil {
			continue
		}
		jobs = append(jobs, status)
		if limit > 0 && len(jobs) >= limit {
			break
		}
	}
	return jobs, nil
}

// Spec decodes a job's spec into out.
func (s *JobStore) Spec(id string) (json.RawMessage, error) {
	dir, err := s.jobDir(id)
	if err != nil {
		return nil, err
	}
	payload, err := os.ReadFile(filepath.Join(dir, "spec.json"))
	if err != nil {
		return nil, fmt.Errorf("read job spec: %w", err)
	}
	return payload, nil
}

// ReadLog returns the job status and the output written after offset.
func (s *JobStore) ReadLog(id string, offset int64) (JobLogChunk, error) {
	status, err := s.Get(id)
	if err != nil {
		return JobLogChunk{}, err
	}
	dir, _ := s.jobDir(id)
	file, err := os.Open(filepath.Join(dir, "output.log"))
	if err != nil {
		return JobLogChunk{}, fmt.Errorf("open job log: %w", err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return JobLogChunk{}, fmt.Errorf("stat job log: %w", err)
	}
	size := info.Size()
	chunk := JobLogChunk{Status: status}
	if offset < 0 || offset > size {
		offset = 0
	}
	if size-offset > MaxJobLogChunk {
		offset = size - MaxJobLogChunk
		chunk.Truncated = true
	}
	if _, err := file.Seek(offset, io.SeekStart); err != nil {
		return JobLogChunk{}, fmt.Errorf("seek job log: %w", err)
	}
	data, err := io.ReadAll(io.LimitReader(file, size-offset))
	if err != nil {
		return JobLogChunk{}, fmt.Errorf("read job log: %w", err)
	}
	chunk.Output = string(data)
	chunk.NextOffset = offset + int64(len(data))
	return chunk, nil
}

// Run executes a queued job with the matching handler and records the
// outcome. It is what the job's systemd unit runs.
func (s *JobStore) Run(id string, handlers map[string]JobHandler) error {
	status, err := s.read(id)
	if err != nil {
		return err
	}
	if status.State != JobStateQueued {
		return fmt.Errorf("job %s is %s, not queued", id, status.State)
	}
	handler, ok := handlers[status.Kind]
	if !ok {
		return fmt.Errorf("no handler for job kind %q", status.Kind)
	}
	spec, err := s.Spec(id)
	if err != nil {
		return err
	}
	dir, _ := s.jobDir(id)
	logFile, err := os.OpenFile(filepath.Join(dir, "output.log"), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("open job log: %w", err)
	}
	defer logFile.Close()

	status.State = JobStateRunning
	status.StartedAt = s.now().Unix()
	if err := s.write(status); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	job := &JobContext{ID: id, Spec: spec, Log: logFile, store: s}
	runErr := runJobHandler(ctx, handler, job)

	return s.update(id, func(final *JobStatus) {
		final.FinishedAt = s.now().Unix()
		switch {
		case runErr == nil:
			final.State = JobStateSucceeded
			_, _ = fmt.Fprintf(logFile, "\n==> Finished\n")
		case ctx.Err() != nil:
			final.State = JobStateCancelled
			final.Error = "cancelled"
			_, _ = fmt.Fprintf(logFile, "\n==> Cancelled\n")
		default:
			final.State = JobStateFailed
			final.Error = runErr.Error()
			_, _ = fmt.Fprintf(logFile, "\n==> Failed: %v\n", runErr)
		}
	})
}

// runJobHandler turns a handler panic into an error so the job never stays
// "running" after its process is gone.
func runJobHandler(ctx context.Context, handler JobHandler, job *JobContext) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("internal error: %v", recovered)
		}
	}()
	return handler(ctx, job)
}

// MarkCancelled records a job as cancelled after its unit was stopped before
// it could do so itself.
func (s *JobStore) MarkCancelled(id string) error {
	return s.update(id, func(status *JobStatus) {
		if status.Active() {
			status.State = JobStateCancelled
			status.Error = "cancelled"
			status.FinishedAt = s.now().Unix()
		}
	})
}

// MarkFailed records that a job could not be started.
func (s *JobStore) MarkFailed(id string, cause error) error {
	if cause == nil {
		cause = errors.New("unknown error")
	}
	return s.update(id, func(status *JobStatus) {
		status.State = JobStateFailed
		status.Error = cause.Error()
		status.FinishedAt = s.now().Unix()
	})
}

func writeFileAtomic(path string, data []byte) error {
	temp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tempName := temp.Name()
	if _, err := temp.Write(data); err != nil {
		_ = temp.Close()
		_ = os.Remove(tempName)
		return fmt.Errorf("write %s: %w", filepath.Base(path), err)
	}
	if err := temp.Chmod(0o600); err != nil {
		_ = temp.Close()
		_ = os.Remove(tempName)
		return fmt.Errorf("chmod %s: %w", filepath.Base(path), err)
	}
	if err := temp.Close(); err != nil {
		_ = os.Remove(tempName)
		return fmt.Errorf("close %s: %w", filepath.Base(path), err)
	}
	if err := os.Rename(tempName, path); err != nil {
		_ = os.Remove(tempName)
		return fmt.Errorf("save %s: %w", filepath.Base(path), err)
	}
	return nil
}
