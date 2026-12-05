package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/machines"
)

// suspendFailureDirectory holds one record per suspend command whose helper
// answered with a typed cause that leaves the intent retained (CKP-105
// follow-up, slice S1 of docs/design/checkpoint-post-pause-recovery.md). It is
// separate from the checkpoint journal on purpose: the journal's records and
// their strict decoding stay byte-identical, so an older node agent that
// never reads this directory sees exactly the journal it wrote.
const suspendFailureDirectory = "checkpoint-suspend-failures"

// suspendFailureRecordLimit bounds the directory. A record exists only for a
// suspend the helper keeps retained, which also holds a checkpoint journal
// record, and the journal holds at most 16 regular records.
const suspendFailureRecordLimit = 64

// suspendFailureReportTimeout bounds one best-effort CP report.
const suspendFailureReportTimeout = 5 * time.Second

var suspendFailureRecordName = regexp.MustCompile(`^[0-9a-f]{64}\.json$`)

// suspendFailureRecord is the durable fact that this suspend command can no
// longer succeed: the helper refused it with cause. Reported is the settled
// outcome of the CP report ("recorded", "unsupported" or "refused"), or
// empty while a transient failure leaves it to retry.
type suspendFailureRecord struct {
	Version       int                      `json:"version"`
	CheckpointID  string                   `json:"checkpoint_id"`
	CommandSHA256 string                   `json:"command_sha256"`
	Cause         hostruntime.FailureCause `json:"cause"`
	Reported      string                   `json:"reported,omitempty"`
}

func (r suspendFailureRecord) valid() bool {
	switch r.Reported {
	case "", "recorded", "unsupported", "refused":
	default:
		return false
	}
	return r.Version == 1 && commandIDPattern.MatchString(r.CheckpointID) && resumeDigestPattern.MatchString(r.CommandSHA256) && hostruntime.SuspendFailureCauseRetained(r.Cause)
}

var (
	commandIDPattern    = regexp.MustCompile(`^[0-9a-f]{32}$`)
	resumeDigestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func (c *Client) suspendFailurePath(sha string) string {
	return filepath.Join(c.cfg.StateDirectory, suspendFailureDirectory, sha+".json")
}

// readSuspendFailure returns the retained-suspend record of this suspend
// state, if any. A record that does not decode strictly or names another
// checkpoint is an error: the delivery stops rather than guess.
func (c *Client) readSuspendFailure(s checkpointState) (*suspendFailureRecord, error) {
	dir := filepath.Join(c.cfg.StateDirectory, suspendFailureDirectory)
	if e := commandDirectorySafe(dir); os.IsNotExist(e) {
		return nil, nil
	} else if e != nil {
		return nil, e
	}
	raw, e := readCommandFile(c.suspendFailurePath(s.SHA256))
	if os.IsNotExist(e) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	var r suspendFailureRecord
	if decodeCommandFile(raw, &r) != nil || !r.valid() || r.CheckpointID != s.CheckpointID || r.CommandSHA256 != s.SHA256 {
		return nil, errors.New("invalid checkpoint suspend failure record")
	}
	return &r, nil
}

// saveSuspendFailure writes r durably (temporary file, fsync, rename,
// directory fsync), bounded by suspendFailureRecordLimit.
func (c *Client) saveSuspendFailure(r suspendFailureRecord) error {
	if !r.valid() {
		return errors.New("invalid checkpoint suspend failure record")
	}
	dir := filepath.Join(c.cfg.StateDirectory, suspendFailureDirectory)
	if e := c.ensureCommandInbox(dir); e != nil {
		return e
	}
	entries, e := os.ReadDir(dir)
	if e != nil {
		return e
	}
	count := 0
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".pending-") || entry.Name() == r.CommandSHA256+".json" {
			continue
		}
		if !suspendFailureRecordName.MatchString(entry.Name()) || !entry.Type().IsRegular() {
			return errors.New("invalid checkpoint suspend failure inventory")
		}
		count++
	}
	if count >= suspendFailureRecordLimit {
		return errors.New("checkpoint suspend failure record bound")
	}
	raw, e := json.Marshal(r)
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(dir, ".pending-")
	if e != nil {
		return e
	}
	name := f.Name()
	defer os.Remove(name)
	defer f.Close()
	if e = f.Chmod(0600); e != nil {
		return e
	}
	if _, e = f.Write(raw); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if e = os.Rename(name, c.suspendFailurePath(r.CommandSHA256)); e != nil {
		return e
	}
	return syncQualificationDir(dir)
}

// pruneSuspendFailures removes the records whose suspend has no checkpoint
// journal record any more (keys lists the live journal keys), so the
// directory never outlives the work it describes.
func (c *Client) pruneSuspendFailures(keys map[string]checkpointState) error {
	dir := filepath.Join(c.cfg.StateDirectory, suspendFailureDirectory)
	if e := commandDirectorySafe(dir); os.IsNotExist(e) {
		return nil
	} else if e != nil {
		return e
	}
	entries, e := os.ReadDir(dir)
	if e != nil {
		return e
	}
	changed := false
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".pending-") {
			continue
		}
		if !suspendFailureRecordName.MatchString(name) {
			return errors.New("invalid checkpoint suspend failure inventory")
		}
		if _, live := keys["suspend-"+strings.TrimSuffix(name, ".json")]; live {
			continue
		}
		if e = os.Remove(filepath.Join(dir, name)); e != nil {
			return e
		}
		changed = true
	}
	if changed {
		return syncQualificationDir(dir)
	}
	return nil
}

// noteCheckpointSuspendFailure journals the helper's cause of a failed
// suspend call and reports whether it leaves the intent retained. A retained
// cause is saved durably first, then reported to the CP; every later
// delivery of this suspend makes no authorize request and no helper call
// (settleRetainedSuspend). Any other failure (no cause, a refusal before the
// intent, a lost response) changes nothing: the delivery retries as before.
func (c *Client) noteCheckpointSuspendFailure(ctx context.Context, s checkpointState, err error) (bool, error) {
	cause, ok := hostruntime.FailureCauseOf(err)
	attrs := []any{"checkpoint_id", s.CheckpointID, "operation_id", s.Suspend.Source.SuspendOperationID, "command_sha256", s.SHA256}
	if !ok {
		slog.Info("checkpoint_suspend_failure_cause", append(attrs, "cause", "unavailable")...)
		return false, nil
	}
	attrs = append(attrs, "cause", "helper", "stage", cause.Stage, "class", cause.Class)
	if cause.Errno != 0 {
		attrs = append(attrs, "errno", cause.Errno, "errno_name", cause.ErrnoName)
	}
	if cause.Message != "" {
		attrs = append(attrs, "message", cause.Message)
	}
	retained := hostruntime.SuspendFailureCauseRetained(cause)
	slog.Info("checkpoint_suspend_failure_cause", append(attrs, "retained", retained)...)
	if !retained {
		return false, nil
	}
	old, e := c.readSuspendFailure(s)
	if e != nil {
		return true, e
	}
	if old == nil {
		old = &suspendFailureRecord{Version: 1, CheckpointID: s.CheckpointID, CommandSHA256: s.SHA256, Cause: cause}
		if e = c.saveSuspendFailure(*old); e != nil {
			return true, e
		}
	}
	return true, c.reportSuspendFailure(ctx, s, *old)
}

// settleRetainedSuspend is the whole delivery of a suspend with a retained
// record: it only retries an unsettled CP report and returns nil. It makes
// no authorize request and no helper call, so a suspend that cannot succeed
// no longer loops every two seconds (W3″).
func (c *Client) settleRetainedSuspend(ctx context.Context, s checkpointState, r suspendFailureRecord) error {
	if r.Reported == "recorded" {
		// CKP-105 follow-up S2: the CP holds the failure; the read-only
		// probe lets it classify the residue.
		return c.probeSuspendRecovery(ctx, s)
	}
	if r.Reported != "" {
		return nil
	}
	return c.reportSuspendFailure(ctx, s, r)
}

// reportSuspendFailure sends r to the CP once and saves the settled outcome.
// A CP without the route (REV_S3/S4: 404, or 403 from the browser router)
// is "unsupported" and the report is dropped; a refusal (400, 403, 409) is
// "refused"; anything else stays unsettled for a later delivery. The
// outcome never changes what the node does with the suspend.
func (c *Client) reportSuspendFailure(ctx context.Context, s checkpointState, r suspendFailureRecord) error {
	report := machines.SuspendFailureReport{Version: 1, CheckpointID: r.CheckpointID, OperationID: s.Suspend.Source.SuspendOperationID, CommandSHA256: r.CommandSHA256, Cause: r.Cause}
	if !report.Valid() {
		return errors.New("invalid checkpoint suspend failure report")
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), suspendFailureReportTimeout)
	defer cancel()
	var reply struct {
		Recorded bool `json:"recorded"`
	}
	outcome, status := "", 0
	if e := c.post(ctx, "/v1/nodes/checkpoints/suspend-failure", report, &reply, true); e != nil {
		var refused *RequestError
		if errors.As(e, &refused) {
			status = refused.Status
			switch status {
			case 404, 403:
				// A control plane without the route answers 404, or 403
				// from its browser router (invalid_origin, REV_S3). A 403
				// refusal of the node's identity settles it the same way.
				outcome = "unsupported"
			case 400, 409:
				outcome = "refused"
			}
		}
	} else if reply.Recorded {
		outcome = "recorded"
	}
	if status != 0 {
		slog.Info("checkpoint_suspend_failure_report", "operation_id", report.OperationID, "outcome", nonEmpty(outcome, "not_recorded"), "status", status)
	} else {
		slog.Info("checkpoint_suspend_failure_report", "operation_id", report.OperationID, "outcome", nonEmpty(outcome, "not_recorded"))
	}
	if outcome == "" {
		return nil
	}
	r.Reported = outcome
	return c.saveSuspendFailure(r)
}

func nonEmpty(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}
