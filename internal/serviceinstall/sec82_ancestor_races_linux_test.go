//go:build linux

package serviceinstall

// SEC-82: the forwarding drain's readers under an ancestor or root exchange
// race (hostpathtest.RunAncestorRaces).

import (
	"testing"

	"github.com/shapehost/shapebox/internal/hostpath/hostpathtest"
)

// No drain reader is a known loser (SEC-86): the drain walks the workspace by
// descriptor beneath the pinned workspace and reads records relative to it.
func TestSEC82AncestorAndRootRacesAgainstForwardingDrain(t *testing.T) {
	hostpathtest.RunAncestorRaces(t, sec65DrainReaders(), nil)
}
