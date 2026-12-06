// Package securityepoch holds the release security epoch that every binary of this
// source tree carries (docs/design/release-anti-rollback.md §3.1, REL-05).
//
// The epoch is an integer from 0 to MaxEpoch. It rises by one only when a release fixes
// a flaw that makes every older release unsafe to run. A fix backported to an older
// release line carries the same epoch, which is why it is not a version. A release
// built with a compatibility record declares the same epoch in its signed compat.json
// (version 2), and release-build refuses a declaration that differs from Current in
// the source it builds.
//
// Keep Current a single decimal constant: release-build reads it from the source
// file, not from its own binary.
package securityepoch

// Current is this source tree's security epoch. It must equal the last History entry.
const Current = 0

// MaxEpoch is the largest epoch a compatibility record may declare.
const MaxEpoch = 65535

// Bump is one entry of the tracked epoch history.
type Bump struct {
	// Epoch is the epoch this entry introduces.
	Epoch int
	// FirstRelease is the first release that carries Epoch. It is empty only for the
	// baseline epoch 0, which every release before the mechanism also has.
	FirstRelease string
	// Advisory references the flaw that made older releases unsafe. It is empty only
	// for the baseline.
	Advisory string
}

// History is the tracked epoch history. It starts at the baseline epoch 0, every later
// entry raises the epoch by exactly one, and it ends at Current. Entries are only ever
// appended. Who may append one is an open decision (design §6 Q1); the source test
// checks only the form.
var History = []Bump{
	{Epoch: 0},
}
