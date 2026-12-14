//go:build linux

// Command teardown-baseline reports only markers which would prevent a
// new T3 plan on the fixed lab02 layout. It cannot grant an installation.
package main

import (
	"encoding/json"
	"os"

	"github.com/shapehost/shapebox/internal/nodeteardown"
)

func main() {
	if len(os.Args) != 1 || os.Geteuid() != 0 {
		os.Exit(2)
	}
	markers, err := nodeteardown.ObserveRetainedMarkers("/var/lib/agents-cloud")
	if err != nil || json.NewEncoder(os.Stdout).Encode(markers) != nil {
		os.Exit(2)
	}
	if markers != (nodeteardown.RetainedMarkers{}) {
		os.Exit(1)
	}
}
