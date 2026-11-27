package main

// M5 G9 helper-pair build marker
// (docs/runbooks/m5-lab02-installed-transition.md, B.1 and the G9 gap row).
//
// release-build compiles with -trimpath -buildvcs=false -ldflags=-buildid= and
// embeds no version, so two releases of one commit ship byte-identical
// node-agent binaries. The installed-transition proof needs a target helper
// (REV_T, helper B) whose bytes differ from the source helper (REV_S, helper
// A) while behaving identically. This file is the whole difference: it adds
// no flag, behaviour, log line or wire change.
//
// The marker is a package variable, not a constant, so the compiler cannot
// fold the read below, and the read happens in package initialization, which
// the runtime runs in every node-agent process before main. The linker
// therefore keeps the variable and its bytes. A constant, an unreferenced
// variable or a read on an unreachable path would be dropped as dead code
// and leave HELPER_B = HELPER_A; build_marker_test.go fails in that case.
var helperBuildMarker = "agents-cloud m5-g9 helper-pair target marker; parent REV_S 188b31a03ad5dff4b2e92017af84e300a2f1895c"

func init() {
	// Never true for a release build; the read is what links the marker.
	if len(helperBuildMarker) == 0 {
		panic("node-agent: helper build marker missing")
	}
}
