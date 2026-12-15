//go:build linux

// Command default-mount-markers emits the private marker or storage portion of a
// replacement-host baseline. It has no installation or cleanup mode.
package main

import (
	"os"

	"golang.org/x/sys/unix"

	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/nodeteardown"
)

func main() {
	os.Exit(collect(os.Args[1:], os.Geteuid(), os.Stdout, probes{
		observe: installer.Observe, lstat: os.Lstat, markers: nodeteardown.ObserveRetainedMarkers,
		storage: storageProbe{open: openStorageDir, close: unix.Close, capacity: readCapacity},
	}))
}
