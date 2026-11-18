//go:build race

package hostruntime

// transitionRaceSubset makes TestTransitionValidationMatchesLegacyValidators
// run a deterministic, stratified subset of its differential inputs under the
// race detector, and only there.
//
// The full set is about 24,000 inputs, each validated by the current and the
// legacy validators, and every validation JSON-hashes the embedded resume
// command several times. That is CPU-bound work on values each subtest owns,
// so the detector slows it about twentyfold (548 s single-threaded on a
// 6-CPU Docker VM, against 24 s without -race) while it has no shared memory
// to check. The subset keeps every plain mutant, so every field at every
// nesting level of every receipt family still sees every mutation kind, plus
// a seeded, stratified sample of the resealed variants (see
// transitionMutantSelection). TestTransitionRaceSubsetCoversEveryMutation
// proves that coverage in every build. The non-race build runs every input.
const transitionRaceSubset = true
