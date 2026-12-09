package httpapi

import (
	"testing"

	"github.com/shapehost/shapebox/internal/previewrelay"
	"github.com/shapehost/shapebox/internal/streamlimit"
)

// Node relay data connections are taken before they can be attributed to a
// project, so their project share is enforced by the browser pool feeding
// them: for every valid stream_shares setting, the desktop and file-stream
// browser pools never let one project hold more data connections than its
// share of the data pool. The preview gateway, whose pool is larger than the
// data pool, is capped in previewgateway.newSlots.
func TestBrowserPoolsBoundRelayDataShares(t *testing.T) {
	if previewrelay.DataCapacity != relayDataCapacity {
		t.Fatal("preview data pool differs from the other relay data pools")
	}
	for project := 1; project <= 100; project++ {
		for user := 1; user <= project; user++ {
			s := streamlimit.Shares{UserPercent: user, ProjectPercent: project}
			data := max(1, relayDataCapacity*project/100)
			for name, total := range map[string]int{"desktop": desktopStreamCapacity, "file stream": fileStreamCapacity} {
				if _, _, p := streamlimit.New(total, s).Limits(); p > data {
					t.Fatalf("%s project ceiling %d exceeds data share %d at %+v", name, p, data, s)
				}
			}
		}
	}
}
