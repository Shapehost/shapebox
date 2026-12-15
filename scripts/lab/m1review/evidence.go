package m1review

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"io"
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/scripts/lab/internal/recoveryreview"
)

// Metadata is collected independently of the polling process. At is the
// monotonic completion time of the metadata read, in nanoseconds.
type Metadata struct {
	At       time.Duration
	Target   Target
	Marker   Marker
	Recovery RecoveryObservation `json:",omitzero"`
}

type PollStream struct {
	BootID string
	Reads  []ShowRead
}

type Phase struct {
	PollStream
	After     Metadata
	Journal   []byte
	JournalRC int
}

// Evidence combines the two read-only poll streams with separate private
// receipts. No action may be inferred from merely observing a service exit.
type Evidence struct {
	Approval      Approval
	Plan          serviceinstall.Plan
	Recovery      *recoveryreview.Pins `json:",omitempty"`
	Watch         Phase
	Before        Metadata
	Helper        ShowRead
	StartAttempts int
	StartRC       int
	Start         Phase
}

func (phase Phase) review(watch bool, priorPID int) (Exit, NodeSnapshot, bool) {
	e, n, err := ReviewHistory(phase.Reads, watch, priorPID)
	if err != nil {
		return Exit{}, NodeSnapshot{}, false
	}
	last := phase.Reads[len(phase.Reads)-1].At
	if phase.BootID != phase.After.Target.BootID || phase.After.At < last {
		return Exit{}, NodeSnapshot{}, false
	}
	e.Marker = phase.After.Marker
	e.Journal, err = ParseProcessJournal(phase.Journal, phase.JournalRC, phase.After.Target.BootID, phase.Reads[0].At, last, n)
	return e, n, err == nil
}

func (r Evidence) valid() bool {
	w, wn, ok := r.Watch.review(true, 0)
	if !ok || r.Watch.After.Target != r.Before.Target || r.Start.After.Target != r.Before.Target ||
		r.StartAttempts != 1 || r.StartRC != 0 || r.Helper.At > r.Before.At {
		return false
	}
	s, sn, ok := r.Start.review(false, w.ExecPID)
	// R4 step 5 must fit between settlement and the start observer. A
	// sufficient interval cannot prove either controller read happened.
	settled := r.Watch.Reads[len(r.Watch.Reads)-1].At
	if !ok || r.Start.Reads[0].At <= r.Watch.After.At || r.Start.Reads[0].At-settled < 120*time.Second {
		return false
	}
	// A retained baseline must describe the watched process. Once it
	// was collected, a populated baseline cannot legitimately reappear.
	first, _ := ParseNodeShow(r.Start.Reads[0].Raw, r.Start.Reads[0].RC, r.Start.Reads[0].At)
	if first.ExecPID != 0 && (w.Settle[len(w.Settle)-1].ExecPID == 0 ||
		first.StartedAt != wn.StartedAt || first.ExitedAt != wn.ExitedAt) {
		return false
	}
	var before Sample
	for _, read := range r.Start.Reads {
		if read.At >= sn.StartedAt {
			break
		}
		// ReviewHistory has already checked each baseline and its order.
		n, _ := ParseNodeShow(read.Raw, read.RC, read.At)
		before = n.Sample
	}
	// Marker and helper must both have been checked during the pre-start
	// polling window. Do not treat a later helper read as a precondition.
	for _, at := range []time.Duration{r.Before.At, r.Helper.At} {
		if at < r.Start.Reads[0].At || at >= sn.StartedAt || sn.StartedAt-at > time.Second {
			return false
		}
	}
	o := Observation{Target: r.Before.Target, Watch: w, Start: s, Before: before, BeforeMarker: r.Before.Marker,
		HelperRunning: HelperRunning(r.Helper.Raw, r.Helper.RC, r.Helper.At), SingleStartSucceeded: true,
		StartedAt: sn.StartedAt, ExitedAt: sn.ExitedAt, WatchRecovery: r.Watch.After.Recovery,
		BeforeRecovery: r.Before.Recovery, StartRecovery: r.Start.After.Recovery}
	if r.Recovery != nil {
		return ReviewWithRecovery(r.Approval, r.Plan, o, *r.Recovery) == nil
	}
	return Review(r.Approval, r.Plan, o) == nil
}

// ReviewEvidence rejects missing zero-valued fields, aliases, duplicate
// keys, unknowns and noncanonical binary encodings. Never return raw input.
func ReviewEvidence(src io.Reader) bool {
	const limit = 16 << 20
	raw, err := io.ReadAll(io.LimitReader(src, limit+1))
	if err != nil || len(raw) > limit {
		return false
	}
	var r Evidence
	input := jsontext.Value(raw)
	order := jsontext.ReorderRawObjects(true)
	if input.Format(order) != nil || json.Unmarshal(input, &r) != nil {
		return false
	}
	encoded, err := json.Marshal(r)
	expected := jsontext.Value(encoded)
	return err == nil && expected.Format(order) == nil && bytes.Equal(input, expected) && r.valid()
}
