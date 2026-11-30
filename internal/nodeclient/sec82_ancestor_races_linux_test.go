//go:build linux

package nodeclient

// SEC-82: the node agent's journal readers under an ancestor or root
// exchange race (hostpathtest.RunAncestorRaces). SEC-80 closes the state
// directory swap before commandDirectorySafe and stateDirectoryCurrent check
// it; this race exchanges the directories between that check and the open of
// the record below them.

import (
	"testing"

	"github.com/ccycv/agents-cloud/internal/hostpath/hostpathtest"
)

var sec82AncestorRaceDefects = map[string]string{
	"checkpoint":            "SEC-86: checks the directory, then opens the record below it by path",
	"stop":                  "SEC-86: checks the directory, then opens the record below it by path",
	"deletion":              "SEC-86: checks the directory, then opens the record below it by path",
	"guest-exec":            "SEC-86: checks the directory, then opens the record below it by path",
	"guest-file":            "SEC-86: checks the directory, then opens the record below it by path",
	"qualification-history": "SEC-86: checks the directory, then opens the record below it by path",
}

func TestSEC82AncestorAndRootRacesAgainstNodeJournals(t *testing.T) {
	hostpathtest.RunAncestorRaces(t, sec65NodeReaders(), sec82AncestorRaceDefects)
}
