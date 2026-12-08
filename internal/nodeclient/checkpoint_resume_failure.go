package nodeclient

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

// resumeFailureReportTimeout bounds the best-effort CP report of a failed
// resume, so a slow CP never delays the delivery's own error path.
const resumeFailureReportTimeout = 5 * time.Second

// reportCheckpointResumeFailure carries the helper's typed cause of a failed
// ordinary resume (CKP-12) into the node journal and the CP record. It never
// changes the delivery's outcome: the caller returns the original error
// either way, and nothing here retries, recovers or acknowledges anything.
//
// The journal event has fixed fields only (opaque IDs, digest, the cause's
// enums, errno and host-only message); a helper that sent no cause (REV_S3)
// logs cause=unavailable. Only a valid cause is sent to the CP; a CP without
// the route (REV_S3) refuses it (403 invalid_origin) and the report is
// dropped.
func (c *Client) reportCheckpointResumeFailure(ctx context.Context, command machines.Command, err error) {
	if command.CheckpointResume == nil {
		return
	}
	resume := command.CheckpointResume
	c.reportResumeFailure(ctx, machines.CheckpointResumeFailureReport{Version: 1, CheckpointID: resume.Manifest.CheckpointID, OperationID: command.OperationID, CommandSHA256: resume.SHA256()}, err)
}

// reportTransitionResumeFailure is the transition counterpart (CKP-12): a
// failed transition preparation ("prepare") or launch ("launch") journals
// the same event with attempt_kind=transition and phase, and reports it with
// the optional attempt_kind and phase fields. The caller returns the
// original error either way; the transition journal and its recovery rules
// are untouched.
func (c *Client) reportTransitionResumeFailure(ctx context.Context, command machines.Command, phase string, err error) {
	if command.CheckpointTransition == nil {
		return
	}
	q := command.CheckpointTransition
	c.reportResumeFailure(ctx, machines.CheckpointResumeFailureReport{Version: 1, CheckpointID: q.Manifest.CheckpointID, OperationID: command.OperationID, CommandSHA256: q.SHA256(), AttemptKind: machines.ResumeAttemptTransition, Phase: phase}, err)
}

// reportResumeFailure journals and reports report (its Cause still unset)
// with the cause carried by err.
func (c *Client) reportResumeFailure(ctx context.Context, report machines.CheckpointResumeFailureReport, err error) {
	cause, ok := hostruntime.FailureCauseOf(err)
	attrs := []any{"checkpoint_id", report.CheckpointID, "operation_id", report.OperationID, "command_sha256", report.CommandSHA256}
	if report.AttemptKind != "" {
		attrs = append(attrs, "attempt_kind", report.AttemptKind, "phase", report.Phase)
	}
	if !ok {
		slog.Info("checkpoint_resume_failure_cause", append(attrs, "cause", "unavailable")...)
		return
	}
	attrs = append(attrs, "cause", "helper", "stage", cause.Stage, "class", cause.Class)
	if cause.Probe != "" {
		attrs = append(attrs, "probe", cause.Probe)
	}
	if cause.Errno != 0 {
		attrs = append(attrs, "errno", cause.Errno, "errno_name", cause.ErrnoName)
	}
	if cause.Message != "" {
		attrs = append(attrs, "message", cause.Message)
	}
	slog.Info("checkpoint_resume_failure_cause", attrs...)
	report.Cause = cause
	if !report.Valid() {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), resumeFailureReportTimeout)
	defer cancel()
	var reply struct {
		Recorded bool `json:"recorded"`
	}
	outcome, status := "recorded", 0
	if e := c.post(ctx, "/v1/nodes/checkpoints/resume-failure", report, &reply, true); e != nil {
		outcome = "not_recorded"
		var refused *RequestError
		if errors.As(e, &refused) {
			status = refused.Status
			if status == 404 {
				outcome = "unsupported"
			}
		}
	} else if !reply.Recorded {
		outcome = "not_recorded"
	}
	// A REV_S3 control plane does not route the path: its browser router
	// answers 403 invalid_origin (a node request carries no Origin), logged
	// as not_recorded with status 403. The status tells it apart from a
	// refusal of this route (403 unauthorized, 409 conflict). A #663 control
	// plane refuses a transition report's unknown fields with 400.
	if status != 0 {
		slog.Info("checkpoint_resume_failure_report", "operation_id", report.OperationID, "outcome", outcome, "status", status)
		return
	}
	slog.Info("checkpoint_resume_failure_report", "operation_id", report.OperationID, "outcome", outcome)
}
