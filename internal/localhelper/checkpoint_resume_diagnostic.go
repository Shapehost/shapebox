package localhelper

import (
	"encoding/json"
	"log"
	"net/http"
	"time"

	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

// FailureCauseHeader carries the typed hostruntime.FailureCause of a refused
// helper call (CKP-12) as compact JSON. It is optional: REV_S3 helpers never
// send it and REV_S3 node agents ignore it, and the response status and body
// stay exactly as before.
const FailureCauseHeader = "X-Agents-Cloud-Failure-Cause"

// maxFailureCauseHeader bounds the header a client accepts; a valid cause
// encodes to well under 400 bytes.
const maxFailureCauseHeader = 512

// Existing service stderr is captured by systemd's journal. This event adds no
// protected ownership files and is not a receipt or authority to retry a launch.
// Version 1 keeps its original fields and meaning; errno, errno_name and
// message are optional additions from the same host-only FailureCause.
func logCheckpointResumeFailure(c hostruntime.ResumeCommand, cause hostruntime.FailureCause) {
	event := struct {
		Version       int    `json:"version"`
		Event         string `json:"event"`
		CheckpointID  string `json:"checkpoint_id"`
		OperationID   string `json:"operation_id"`
		CommandSHA256 string `json:"command_sha256"`
		Stage         string `json:"stage"`
		Class         string `json:"class"`
		Probe         string `json:"probe,omitempty"`
		Errno         int    `json:"errno,omitempty"`
		ErrnoName     string `json:"errno_name,omitempty"`
		Message       string `json:"message,omitempty"`
	}{1, "checkpoint_resume_failure", c.Manifest.CheckpointID, c.Identity.OperationID, c.SHA256(), cause.Stage, cause.Class, cause.Probe, cause.Errno, cause.ErrnoName, cause.Message}
	raw, _ := json.Marshal(event)
	log.Printf("%s", raw)
}

// logTransitionResumeFailure is the transition counterpart of
// logCheckpointResumeFailure (CKP-12): a separate event name, so the v1
// checkpoint_resume_failure event and its lab parser keep their exact stage
// set. phase is "prepare" or "launch"; every other field comes from the
// validated command or the host-only cause. Like the ordinary event it is
// diagnostic only and authorizes nothing.
func logTransitionResumeFailure(phase string, c hostruntime.TransitionResumeCommand, cause hostruntime.FailureCause) {
	if !cause.Valid() {
		cause = hostruntime.FailureCause{Version: hostruntime.FailureCauseVersion, Stage: "unknown", Class: "unknown"}
	}
	event := struct {
		Version       int    `json:"version"`
		Event         string `json:"event"`
		Phase         string `json:"phase"`
		CheckpointID  string `json:"checkpoint_id"`
		OperationID   string `json:"operation_id"`
		CommandSHA256 string `json:"command_sha256"`
		Stage         string `json:"stage"`
		Class         string `json:"class"`
		Probe         string `json:"probe,omitempty"`
		Errno         int    `json:"errno,omitempty"`
		ErrnoName     string `json:"errno_name,omitempty"`
		Message       string `json:"message,omitempty"`
	}{1, "checkpoint_transition_resume_failure", phase, c.Manifest.CheckpointID, c.Identity.OperationID, c.SHA256(), cause.Stage, cause.Class, cause.Probe, cause.Errno, cause.ErrnoName, cause.Message}
	raw, _ := json.Marshal(event)
	log.Printf("%s", raw)
}

// logCheckpointSuspendFailure records why the helper refused or failed a
// checkpoint suspend. Before it the helper journal held no line at all for a
// failed suspend (W3″, 27 November: 33 node-side failures, no helper reason).
// Like the resume event it is diagnostic only and authorizes nothing; every
// field comes from the validated command or the host-only cause. stage is an
// optional addition (CKP-105 follow-up S1): a suspend step after the intent,
// or "unknown" before it; the refusal of a retained intent has class
// "intent_retained".
func logCheckpointSuspendFailure(c hostruntime.SuspendCommand, cause hostruntime.FailureCause) {
	if !cause.Valid() {
		cause = hostruntime.FailureCause{Version: hostruntime.FailureCauseVersion, Stage: "unknown", Class: "unknown"}
	}
	event := struct {
		Version       int    `json:"version"`
		Event         string `json:"event"`
		CheckpointID  string `json:"checkpoint_id"`
		OperationID   string `json:"operation_id"`
		CommandSHA256 string `json:"command_sha256"`
		Stage         string `json:"stage"`
		Class         string `json:"class"`
		Errno         int    `json:"errno,omitempty"`
		ErrnoName     string `json:"errno_name,omitempty"`
		Message       string `json:"message,omitempty"`
	}{1, "checkpoint_suspend_failure", c.CheckpointID, c.Source.SuspendOperationID, c.SHA256(), cause.Stage, cause.Class, cause.Errno, cause.ErrnoName, cause.Message}
	raw, _ := json.Marshal(event)
	log.Printf("%s", raw)
}

// maxSuspendTimingMillis bounds every logged duration (one hour). A suspend
// runs under a grant of at most 30 s, so a larger value is a clock fault.
const maxSuspendTimingMillis = int64(time.Hour / time.Millisecond)

// logCheckpointSuspendTiming records where one checkpoint suspend spent its
// grant (C5 of the M5 exit-gate audit, CKP-105): the grant budget left when
// it began, and the wall time of each stage it entered, snapshot_create
// included. The last stage of a failed suspend is the one it failed in.
// delivered is false when the helper refuses the result, which then counts
// as failed. Like the failure events it is diagnostic only and authorizes
// nothing; it carries IDs from the validated command, fixed stage names and
// integers. A suspend the manager never reached (fleet admission) has no
// timing and logs nothing.
func logCheckpointSuspendTiming(c hostruntime.SuspendCommand, t hostruntime.SuspendTiming, delivered bool) {
	if t.Version != hostruntime.SuspendTimingVersion {
		return
	}
	outcome := t.Outcome
	if !delivered {
		outcome = hostruntime.SuspendOutcomeFailed
	}
	millis := func(d time.Duration) int64 {
		v := d.Milliseconds()
		if v < 0 {
			return 0
		}
		if v > maxSuspendTimingMillis {
			return maxSuspendTimingMillis
		}
		return v
	}
	stages := make(map[string]int64, len(t.Stages))
	for _, s := range t.Stages {
		stages[s.Name] = millis(s.Duration)
	}
	event := struct {
		Version       int              `json:"version"`
		Event         string           `json:"event"`
		CheckpointID  string           `json:"checkpoint_id"`
		OperationID   string           `json:"operation_id"`
		CommandSHA256 string           `json:"command_sha256"`
		Outcome       string           `json:"outcome"`
		Stage         string           `json:"stage"`
		GrantBudgetMS *int64           `json:"grant_budget_ms,omitempty"`
		TotalMS       int64            `json:"total_ms"`
		StagesMS      map[string]int64 `json:"stages_ms"`
	}{Version: 1, Event: "checkpoint_suspend_timing", CheckpointID: c.CheckpointID, OperationID: c.Source.SuspendOperationID, CommandSHA256: c.SHA256(), Outcome: outcome, Stage: t.Stage, TotalMS: millis(t.Total), StagesMS: stages}
	if t.HasDeadline {
		budget := millis(t.GrantBudget)
		event.GrantBudgetMS = &budget
	}
	raw, _ := json.Marshal(event)
	log.Printf("%s", raw)
}

// setFailureCause adds the cause header to a refusal that is about to be
// written. An invalid cause is never sent.
func setFailureCause(w http.ResponseWriter, cause hostruntime.FailureCause) {
	if !cause.Valid() {
		return
	}
	raw, err := json.Marshal(cause)
	if err != nil || len(raw) > maxFailureCauseHeader {
		return
	}
	w.Header().Set(FailureCauseHeader, string(raw))
}
