package localhelper

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

// HelperRejection is a non-200 helper answer. Error() keeps the historical
// fixed text "helper probe rejected", so existing callers, logs and lab
// tooling see no change; the status and the optional typed cause
// (FailureCauseHeader, CKP-12) are available through errors.As or
// hostruntime.FailureCauseOf. The response body is read into it only for the
// resume retirement preparation route's typed refusal (CKP-103), bounded and
// only as JSON; RetirementRefusal decodes it strictly.
type HelperRejection struct {
	Status  int
	cause   *hostruntime.FailureCause
	vmmExit string
	body    []byte
	// refusal is the fixed plain-text 409 answer of the suspend abort
	// route (CKP-105 S3) and of the R4 residue disposal route (S5b),
	// bounded; SuspendAbortRefusal reads it.
	refusal string
}

// suspendAbortRefusalLimit bounds the suspend abort route's 409 text.
const suspendAbortRefusalLimit = 128

// SuspendAbortRefusal returns the suspend abort or residue disposal route's
// typed 409 answer, or "" for every other rejection.
func (e *HelperRejection) SuspendAbortRefusal() string {
	if e == nil {
		return ""
	}
	return e.refusal
}

// VMMExitClass implements hostruntime.VMMExitCauser (INS-04): the typed
// class of an owned VMM the helper found exited, from VMMExitHeader.
func (e *HelperRejection) VMMExitClass() (string, bool) {
	if e == nil || e.vmmExit == "" {
		return "", false
	}
	return e.vmmExit, true
}

func (e *HelperRejection) Error() string { return "helper probe rejected" }

// OwnershipUncertain reports the helper's 409 answer: it could not prove the
// runtime's state (for a lookup, "runtime ownership uncertain").
func (e *HelperRejection) OwnershipUncertain() bool {
	return e != nil && e.Status == http.StatusConflict
}

// FailureCause implements hostruntime.FailureCauser.
func (e *HelperRejection) FailureCause() (hostruntime.FailureCause, bool) {
	if e == nil || e.cause == nil {
		return hostruntime.FailureCause{}, false
	}
	return *e.cause, true
}

func newHelperRejection(response *http.Response) error {
	return newHelperRejectionFor(response, "")
}

// newHelperRejectionFor is newHelperRejection that also keeps the bounded JSON
// body of a 409 on the resume retirement preparation route, the one route
// whose refusal carries a typed receipt (CKP-103).
func newHelperRejectionFor(response *http.Response, path string) error {
	rejection := &HelperRejection{Status: response.StatusCode}
	if cause, ok := decodeFailureCause(response.Header.Values(FailureCauseHeader)); ok {
		rejection.cause = &cause
	}
	if response.StatusCode == http.StatusConflict {
		rejection.vmmExit = decodeVMMExit(response.Header.Values(VMMExitHeader))
	}
	if path == checkpointPrefix+"resume-retirement-prepare" && response.StatusCode == http.StatusConflict {
		if media, _, e := mime.ParseMediaType(response.Header.Get("Content-Type")); e == nil && media == "application/json" {
			b, e := io.ReadAll(io.LimitReader(response.Body, resumeRetirementRefusalLimit+1))
			if e == nil && len(b) <= resumeRetirementRefusalLimit {
				rejection.body = b
			}
		}
	}
	if (path == checkpointPrefix+"suspend-abort" || path == checkpointPrefix+"suspend-residue-dispose") && response.StatusCode == http.StatusConflict {
		b, e := io.ReadAll(io.LimitReader(response.Body, suspendAbortRefusalLimit+1))
		if e == nil && len(b) <= suspendAbortRefusalLimit {
			rejection.refusal = strings.TrimSuffix(string(b), "\n")
		}
	}
	return rejection
}

// resumeRetirementRefusalLimit bounds the refusal response: a refusal is one
// bounded retirement command plus fixed fields.
const resumeRetirementRefusalLimit = 128 << 10

// resumeRetirementRefusalResponse is the 409 body of a typed refusal. It
// never carries the helper's replay marker.
type resumeRetirementRefusalResponse struct {
	Version int                                           `json:"version"`
	Refusal hostruntime.CheckpointResumeRetirementRefusal `json:"refusal"`
}

// RetirementRefusal strictly decodes the typed refusal a preparation
// rejection carries. ok is false for every other rejection, including a REV_S3
// helper's plain-text 409.
func (e *HelperRejection) RetirementRefusal() (hostruntime.CheckpointResumeRetirementRefusal, bool) {
	var out resumeRetirementRefusalResponse
	if e == nil || len(e.body) == 0 || decodeHelperResponse(e.body, &out) != nil || out.Version != 1 {
		return hostruntime.CheckpointResumeRetirementRefusal{}, false
	}
	return out.Refusal, true
}

// decodeFailureCause accepts exactly one bounded, strictly decoded, valid
// cause and ignores anything else.
func decodeFailureCause(values []string) (hostruntime.FailureCause, bool) {
	var cause hostruntime.FailureCause
	if len(values) != 1 || len(values[0]) == 0 || len(values[0]) > maxFailureCauseHeader {
		return cause, false
	}
	decoder := json.NewDecoder(bytes.NewReader([]byte(values[0])))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&cause) != nil || decoder.Decode(&struct{}{}) != io.EOF || !cause.Valid() {
		return hostruntime.FailureCause{}, false
	}
	return cause, true
}
