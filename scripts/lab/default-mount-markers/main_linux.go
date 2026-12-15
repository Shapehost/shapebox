//go:build linux

// Command default-mount-markers emits the private marker portion of a
// replacement-host baseline. It has no installation or cleanup mode.
package main

import (
	"os"

	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/nodeteardown"
)

func main() {
	os.Exit(collect(os.Args[1:], os.Geteuid(), os.Stdout, probes{installer.Observe, os.Lstat, nodeteardown.ObserveRetainedMarkers}))
}
