//go:build linux

package serviceinstall

// SEC-82: the forwarding drain's readers under an ancestor or root exchange
// race (hostpathtest.RunAncestorRaces).

import (
	"testing"

	"github.com/ccycv/agents-cloud/internal/hostpath/hostpathtest"
)

var sec82AncestorRaceDefects = map[string]string{
	"guest-file-intent": "SEC-86: checks the directory, then opens the record below it by path",
	"guest-file-result": "SEC-86: checks the directory, then opens the record below it by path",
	"stopped-status":    "SEC-86: checks the directory, then opens the record below it by path",
}

func TestSEC82AncestorAndRootRacesAgainstForwardingDrain(t *testing.T) {
	hostpathtest.RunAncestorRaces(t, sec65DrainReaders(), sec82AncestorRaceDefects)
}
