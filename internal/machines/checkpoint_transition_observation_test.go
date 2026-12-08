package machines

import (
	"github.com/shapehost/shapebox/internal/transitiontest"
	"testing"
)

func TestTransitionObservationRequiresExactManifestProfile(t *testing.T) {
	collect, _ := transitiontest.Collect()
	q := collect.Resume.Command
	c := Command{Version: 7, CheckpointTransition: &q} // Historical template may omit profile fields.
	status := collect.Resume.Status
	if !commandRuntimeProfileMatches(c, status) {
		t.Fatal("explicit transition profile lost through legacy template")
	}
	changed := status
	changed.ProfileSHA256 = ""
	if commandRuntimeProfileMatches(c, changed) {
		t.Fatal("wrong target profile accepted")
	}
	changed = status
	changed.RuntimeProfile = nil
	if commandRuntimeProfileMatches(c, changed) {
		t.Fatal("omitted transition runtime shape accepted")
	}
	changed = status
	shape := *status.RuntimeProfile
	shape.MemoryMiB++
	changed.RuntimeProfile = &shape
	if commandRuntimeProfileMatches(c, changed) {
		t.Fatal("wrong manifest shape accepted")
	}
	changed = status
	changed.RuntimeProfileSHA256 = ""
	if commandRuntimeProfileMatches(c, changed) {
		t.Fatal("unbound shape accepted")
	}
}
