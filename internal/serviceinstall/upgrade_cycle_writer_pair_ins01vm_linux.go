//go:build linux && integration && ins01vm && ins01cycle && !ins01eligible

package serviceinstall

const (
	// INS01EligiblePair is false for the original state-writing pair.
	INS01EligiblePair   = false
	ins01RollbackReview = ""
	ins01SourceFloor    = ins01R1
	ins01R1             = "v0.0.0-ci.3"
	ins01R2             = "v0.0.0-ci.4"

	// Independently reviewed reproducible source and executable. Still
	// require the operator to identify this pair on each invocation.
	ins01CycleSource = "ccb432f35e7c42c5e101374680b88f927dd4a5a8"
	ins01CycleAgent  = "47950c65dea7380492229640e07ff6e204caf0240c22bf70134e3290da4a1cc0"
)
