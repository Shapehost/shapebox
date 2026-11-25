package nodeclient

import "errors"

// errLookupDiffersFromExecution refuses a looked-up receipt that is not the
// receipt of the execution this delivery just sent.
var errLookupDiffersFromExecution = errors.New("helper receipt lookup differs from the execution sent")

// lookupAfterLostResponse settles a refused, late or lost helper execute
// response by its durable receipt (CKP-18). The helper serializes lookup after
// execution, so exactly one lookup in the same delivery returns the receipt if
// the execution committed. A receipt is accepted only when accept matches the
// full identity of the execution sent. Otherwise the execute error stands: the
// caller keeps its execution intent uncertain and executes nothing more in
// this delivery.
func lookupAfterLostResponse[R any](executeErr error, lookup func() (R, bool, error), accept func(R) bool) (R, error) {
	var zero R
	result, found, err := lookup()
	if err != nil {
		return zero, errors.Join(executeErr, err)
	}
	if !found {
		return zero, executeErr
	}
	if !accept(result) {
		return zero, errors.Join(executeErr, errLookupDiffersFromExecution)
	}
	return result, nil
}
