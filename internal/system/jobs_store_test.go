package system

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func newTestJobStore(t *testing.T) *JobStore {
	t.Helper()
	return &JobStore{Dir: t.TempDir()}
}

func TestJobStoreCreateAllowsOneActiveJob(t *testing.T) {
	store := newTestJobStore(t)
	first, err := store.Create(JobStartRequest{Kind: JobKindApplyUpdates, StartedBy: "admin", Spec: map[string]any{"mode": "security"}})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if first.State != JobStateQueued || first.Cancellable || first.StartedBy != "admin" {
		t.Fatalf("unexpected status: %+v", first)
	}
	if _, err := store.Create(JobStartRequest{Kind: JobKindMigration}); err == nil || !strings.Contains(err.Error(), "still running") {
		t.Fatalf("a second job must be refused while one is active, got %v", err)
	}
	if err := store.MarkFailed(first.ID, errors.New("boom")); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Create(JobStartRequest{Kind: JobKindMigration}); err != nil {
		t.Fatalf("a new job must start once the old one finished: %v", err)
	}
}

func TestJobStoreRejectsUnknownKindAndBadIDs(t *testing.T) {
	store := newTestJobStore(t)
	if _, err := store.Create(JobStartRequest{Kind: "shell.anything"}); err == nil {
		t.Fatal("unknown kinds must be refused")
	}
	for _, id := range []string{"", "../etc", "20261213-091500-zzzzzzzz", "20261213-091500-1a2b3c4d/../x"} {
		if _, err := store.Get(id); err == nil {
			t.Fatalf("id %q must be refused", id)
		}
	}
}

func TestJobStoreRunRecordsOutcome(t *testing.T) {
	cases := map[string]struct {
		handler JobHandler
		state   string
		errText string
	}{
		"success": {handler: func(_ context.Context, job *JobContext) error {
			var spec struct {
				Mode string `json:"mode"`
			}
			if err := json.Unmarshal(job.Spec, &spec); err != nil {
				return err
			}
			job.Step("Upgrading")
			job.Logf("mode=%s", spec.Mode)
			return nil
		}, state: JobStateSucceeded},
		"failure": {handler: func(_ context.Context, job *JobContext) error {
			return errors.New("apt failed")
		}, state: JobStateFailed, errText: "apt failed"},
		"panic": {handler: func(_ context.Context, job *JobContext) error {
			panic("nil map")
		}, state: JobStateFailed, errText: "internal error"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			store := newTestJobStore(t)
			job, err := store.Create(JobStartRequest{Kind: JobKindApplyUpdates, Spec: map[string]any{"mode": "security"}})
			if err != nil {
				t.Fatal(err)
			}
			if err := store.Run(job.ID, map[string]JobHandler{JobKindApplyUpdates: tc.handler}); err != nil {
				t.Fatalf("run: %v", err)
			}
			chunk, err := store.ReadLog(job.ID, 0)
			if err != nil {
				t.Fatal(err)
			}
			if chunk.Status.State != tc.state || !strings.Contains(chunk.Status.Error, tc.errText) {
				t.Fatalf("got %+v", chunk.Status)
			}
			if chunk.Status.StartedAt == 0 || chunk.Status.FinishedAt == 0 {
				t.Fatalf("times not recorded: %+v", chunk.Status)
			}
			if name == "success" && (!strings.Contains(chunk.Output, "==> Upgrading") || !strings.Contains(chunk.Output, "mode=security") || chunk.Status.Step != "Upgrading") {
				t.Fatalf("log or step missing: %q %+v", chunk.Output, chunk.Status)
			}
			if err := store.Run(job.ID, map[string]JobHandler{JobKindApplyUpdates: tc.handler}); err == nil {
				t.Fatal("a finished job must not run twice")
			}
		})
	}
}

func TestJobStoreReadLogOffsets(t *testing.T) {
	store := newTestJobStore(t)
	job, _ := store.Create(JobStartRequest{Kind: JobKindMigration})
	big := strings.Repeat("x", MaxJobLogChunk+10)
	_ = store.Run(job.ID, map[string]JobHandler{JobKindMigration: func(_ context.Context, c *JobContext) error {
		c.Logf("%s", big)
		return nil
	}})
	first, err := store.ReadLog(job.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !first.Truncated || len(first.Output) != MaxJobLogChunk {
		t.Fatalf("expected a truncated chunk of %d bytes, got %d truncated=%v", MaxJobLogChunk, len(first.Output), first.Truncated)
	}
	next, err := store.ReadLog(job.ID, first.NextOffset)
	if err != nil || next.Output != "" || next.NextOffset != first.NextOffset {
		t.Fatalf("reading at the end must return nothing new: %+v %v", next, err)
	}
	if again, _ := store.ReadLog(job.ID, first.NextOffset+999); again.NextOffset != first.NextOffset {
		t.Fatalf("an offset past the end restarts from the beginning: %+v", again.NextOffset)
	}
}

func TestJobStoreMarksVanishedJobsInterrupted(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	store := newTestJobStore(t)
	store.Now = func() time.Time { return now }
	alive := true
	store.UnitActive = func(string) bool { return alive }
	job, _ := store.Create(JobStartRequest{Kind: JobKindApplyUpdates})

	now = now.Add(time.Minute)
	if got, _ := store.Get(job.ID); got.State != JobStateQueued {
		t.Fatalf("a job with a live unit stays as it is: %+v", got)
	}
	alive = false
	got, _ := store.Get(job.ID)
	if got.State != JobStateFailed || !strings.Contains(got.Error, "stopped unexpectedly") {
		t.Fatalf("a job without a unit must be marked failed: %+v", got)
	}
	if again, _ := store.Get(job.ID); again.State != JobStateFailed {
		t.Fatalf("the failed state must be saved: %+v", again)
	}
}

func TestJobStoreQueuedGracePeriod(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	store := newTestJobStore(t)
	store.Now = func() time.Time { return now }
	store.UnitActive = func(string) bool { return false }
	job, _ := store.Create(JobStartRequest{Kind: JobKindApplyUpdates})
	if got, _ := store.Get(job.ID); got.State != JobStateQueued {
		t.Fatalf("a just-queued job may not have a unit yet: %+v", got)
	}
}
