package hostruntime

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// refusalFixture returns a valid retirement command, a preparation request
// for it and a refusal stamped under that request (CKP-103).
func refusalFixture(t *testing.T) (CheckpointResumeRetirementCommand, CheckpointResumeRetirementPreparationRequest, CheckpointResumeRetirementRefusal) {
	t.Helper()
	_, m, resume := checkpointCommandFixture()
	exit := checkpoint.ExitProof{Runtime: checkpointRuntimeFixture(m.Source.StartOperationID, m.Source.StartCommandSHA256, m.Compatibility.HostBootID), ReceiptSHA256: strings.Repeat("b", 64), ExitedAt: m.CreatedAt.Add(time.Second)}
	c, _ := retirementFixture(resume, exit)
	q := CheckpointResumeRetirementPreparationRequest{Version: 1, Command: c, IssuedAt: c.IssuedAt.Add(time.Second), ExpiresAt: c.IssuedAt.Add(5 * time.Minute)}
	r := CheckpointResumeRetirementRefusal{Version: 1, Command: c, RequestSHA256: q.SHA256(), Reason: ResumeRetirementRefusedOwnership, RefusedAt: q.IssuedAt.Add(time.Second)}
	if !c.Valid() || !q.Valid() || !r.ValidFor(c) || !r.StampedUnder(q) || r.SHA256() == "" {
		t.Fatal("refusal fixture")
	}
	return c, q, r
}

func TestResumeRetirementRefusalBindsCommandRequestAndReason(t *testing.T) {
	c, q, r := refusalFixture(t)
	for _, reason := range []string{ResumeRetirementRefusedPolicy, ResumeRetirementRefusedProvenance, ResumeRetirementRefusedOwnership, ResumeRetirementRefusedSession} {
		v := r
		v.Reason = reason
		if !v.ValidFor(c) || !v.StampedUnder(q) {
			t.Fatal("typed reason refused", reason)
		}
	}
	other := c
	other.OperationID = strings.Repeat("7", 32)
	otherQ := q
	otherQ.Command = other
	for name, mutate := range map[string]func(*CheckpointResumeRetirementRefusal){
		"version":         func(v *CheckpointResumeRetirementRefusal) { v.Version = 2 },
		"untyped reason":  func(v *CheckpointResumeRetirementRefusal) { v.Reason = "deadline" },
		"empty reason":    func(v *CheckpointResumeRetirementRefusal) { v.Reason = "" },
		"request digest":  func(v *CheckpointResumeRetirementRefusal) { v.RequestSHA256 = "x" },
		"before command":  func(v *CheckpointResumeRetirementRefusal) { v.RefusedAt = c.IssuedAt.Add(-time.Nanosecond) },
		"zero time":       func(v *CheckpointResumeRetirementRefusal) { v.RefusedAt = time.Time{} },
		"other command":   func(v *CheckpointResumeRetirementRefusal) { v.Command = other },
		"invalid command": func(v *CheckpointResumeRetirementRefusal) { v.Command.Version = 2 },
	} {
		v := r
		mutate(&v)
		if v.ValidFor(c) || v.StampedUnder(q) {
			t.Fatal("accepted", name)
		}
	}
	// StampedUnder additionally binds the request and its window.
	for name, mutate := range map[string]func(*CheckpointResumeRetirementRefusal){
		"earlier request":  func(v *CheckpointResumeRetirementRefusal) { v.RequestSHA256 = strings.Repeat("4", 64) },
		"before request":   func(v *CheckpointResumeRetirementRefusal) { v.RefusedAt = q.IssuedAt.Add(-time.Nanosecond) },
		"at request end":   func(v *CheckpointResumeRetirementRefusal) { v.RefusedAt = q.ExpiresAt },
		"after request":    func(v *CheckpointResumeRetirementRefusal) { v.RefusedAt = q.ExpiresAt.Add(time.Second) },
		"request of other": func(v *CheckpointResumeRetirementRefusal) { v.RequestSHA256 = otherQ.SHA256() },
	} {
		v := r
		mutate(&v)
		if !v.ValidFor(c) || v.StampedUnder(q) {
			t.Fatal("window not bound", name)
		}
	}
	if (CheckpointResumeRetirementRefusal{}).SHA256() != "" {
		t.Fatal("invalid refusal hashed")
	}
	changed := r
	changed.Reason = ResumeRetirementRefusedPolicy
	if changed.SHA256() == r.SHA256() {
		t.Fatal("reason not hashed")
	}
}

// The replay marker is in-process only: the refusal's JSON never names it,
// and it is Replayed only when it names exactly the returned refusal.
func TestResumeRetirementRefusalMarkerNeverEncoded(t *testing.T) {
	_, _, r := refusalFixture(t)
	raw, e := json.Marshal(r)
	if e != nil || strings.Contains(string(raw), "existing") {
		t.Fatal("marker encoded", string(raw))
	}
	if freshReceipt(r).Replayed() || !replayedReceipt(r).Replayed() {
		t.Fatal("marker")
	}
	other := r
	other.RefusedAt = r.RefusedAt.Add(time.Second)
	marked := replayedReceipt(other)
	marked.Result = r
	if marked.Replayed() {
		t.Fatal("marker of another refusal accepted")
	}
	err := &CheckpointResumeRetirementRefusedError{Refusal: freshReceipt(r)}
	if !strings.Contains(err.Error(), r.Reason) {
		t.Fatal("error text")
	}
}
