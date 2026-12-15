package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"syscall"

	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/nodeteardown"
)

const (
	data     = "/var/lib/shapebox"
	legacy   = "/var/lib/agents-cloud"
	staged   = "/opt/shapebox-input/node-agent"
	zeroUUID = "00000000-0000-0000-0000-000000000000"
)

type probes struct {
	storage storageProbe
	observe func(context.Context, installer.Config) (installer.Snapshot, error)
	lstat   func(string) (os.FileInfo, error)
	markers func(string) (nodeteardown.RetainedMarkers, error)
}

type target struct {
	MachineIDHash  string `json:"machine_id_hash"`
	BootID         string `json:"boot_id"`
	FilesystemUUID string `json:"filesystem_uuid"`
	MountID        string `json:"mount_id"`
	DataDevice     uint64 `json:"data_device"`
	DataInode      uint64 `json:"data_inode"`
}

type observation struct {
	Version          int                          `json:"version"`
	DataDir          string                       `json:"data_dir"`
	Target           target                       `json:"target"`
	LegacyRootAbsent bool                         `json:"legacy_root_absent"`
	Counts           nodeteardown.RetainedMarkers `json:"counts"`
}

var digest = regexp.MustCompile(`^[0-9a-f]{64}$`)
var mountID = regexp.MustCompile(`^[1-9][0-9]*$`)

func (p probes) identity(pin string) (installer.DataIdentity, bool) {
	// Only observe identity here. Full resource admission is a separate review.
	cfg := installer.Config{DataDir: data, MinDiskBytes: 1, MinMemoryBytes: 1,
		Artifacts: []installer.Artifact{{Kind: "node-agent", Path: staged, SHA256: pin}}}
	snapshot, err := p.observe(context.Background(), cfg)
	id := snapshot.DataIdentity()
	if err != nil || snapshot.Status != "PreflightPassed" || snapshot.Architecture != "amd64" ||
		snapshot.DataDir != data || snapshot.Filesystem != "xfs" || len(snapshot.Artifacts) != 1 ||
		installer.CompareDataIdentity(id, id) != "" || id.DataDevice == 0 || !mountID.MatchString(id.MountID) ||
		id.BootID == zeroUUID || id.FilesystemUUID == zeroUUID {
		return installer.DataIdentity{}, false
	}
	a := snapshot.Artifacts[0]
	return id, a.Kind == "node-agent" && a.Path == staged && a.SHA256 == pin && a.SizeBytes > 0
}

func (p probes) legacyAbsent() bool {
	// Never follow a dangling link or treat a failed lookup as an empty root.
	_, err := p.lstat(legacy)
	return errors.Is(err, syscall.ENOENT)
}

func collect(args []string, uid int, out io.Writer, p probes) int {
	storageOnly := len(args) == 2 && args[0] == "--storage-only"
	if storageOnly {
		args = args[1:]
	}
	if uid != 0 || len(args) != 1 || !digest.MatchString(args[0]) || !p.legacyAbsent() {
		return 2
	}
	before, ok := p.identity(args[0])
	if !ok {
		return 2
	}
	var result any
	rc := 0
	if storageOnly {
		free, ok := p.storage.measure(before)
		if !ok {
			return 2
		}
		result = storageObservation{DataDir: data, Target: target(before), Protected: true, FreeBytes: free}
		if free < 64<<30 {
			rc = 1
		}
	} else {
		counts, err := p.markers(data)
		if err != nil {
			return 2
		}
		result = observation{Version: 3, DataDir: data, Target: target(before), LegacyRootAbsent: true, Counts: counts}
		if counts != (nodeteardown.RetainedMarkers{}) {
			rc = 1
		}
	}
	after, ok := p.identity(args[0])
	// This observation must belong to one boot and one mount, even when the
	// installer would otherwise recognize the same XFS volume after reboot.
	if !ok || before != after || !p.legacyAbsent() {
		return 2
	}
	if json.NewEncoder(out).Encode(result) != nil {
		return 2
	}
	return rc
}
