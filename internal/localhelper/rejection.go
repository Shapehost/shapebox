package localhelper

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"

	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

// HelperRejection is a non-200 helper answer. Error() keeps the historical
// fixed text "helper probe rejected", so existing callers, logs and lab
// tooling see no change; the status and the optional typed cause
// (FailureCauseHeader, CKP-12) are available through errors.As or
// hostruntime.FailureCauseOf. The response body is never read into it.
type HelperRejection struct {
	Status int
	cause  *hostruntime.FailureCause
}

func (e *HelperRejection) Error() string { return "helper probe rejected" }

// FailureCause implements hostruntime.FailureCauser.
func (e *HelperRejection) FailureCause() (hostruntime.FailureCause, bool) {
	if e == nil || e.cause == nil {
		return hostruntime.FailureCause{}, false
	}
	return *e.cause, true
}

func newHelperRejection(response *http.Response) error {
	rejection := &HelperRejection{Status: response.StatusCode}
	if cause, ok := decodeFailureCause(response.Header.Values(FailureCauseHeader)); ok {
		rejection.cause = &cause
	}
	return rejection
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
