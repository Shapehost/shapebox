//go:build linux

package nodeclient

// SEC-82: the node agent's journal readers under an ancestor or root
// exchange race (hostpathtest.RunAncestorRaces). SEC-80 closes the state
// directory swap before commandDirectorySafe and stateDirectoryCurrent check
// it; this race exchanges the directories between that check and the open of
// the record below them, which SEC-86 closes.

import (
	"testing"

	"github.com/ccycv/agents-cloud/internal/hostpath/hostpathtest"
)

// No node journal is a known loser (SEC-86): each is opened by descriptor
// beneath the pinned state directory and read relative to it.
func TestSEC82AncestorAndRootRacesAgainstNodeJournals(t *testing.T) {
	hostpathtest.RunAncestorRaces(t, sec65NodeReaders(), nil)
}
