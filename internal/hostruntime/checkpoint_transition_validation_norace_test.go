//go:build !race

package hostruntime

// transitionRaceSubset is false without the race detector: the differential
// test runs every input. See checkpoint_transition_validation_race_test.go.
const transitionRaceSubset = false
