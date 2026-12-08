package hostruntime

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/guestprotocol"
)

func shutdownTestEvidence(s PersistentStatus) ShutdownEvidence {
	q := guestprotocol.ShutdownRequest{Version: 1, StopOperationID: strings.Repeat("d", 32), StartOperationID: s.OperationID, StartCommandSHA256: s.CommandSHA256, GuestBootID: s.GuestBootID, AgentEpoch: strings.Repeat("e", 32)}
	zero := 0
	return ShutdownEvidence{Version: 1, StopOperationID: q.StopOperationID, StartOperationID: q.StartOperationID, StartCommandSHA256: q.StartCommandSHA256, GuestBootID: q.GuestBootID, AgentEpoch: q.AgentEpoch, RequestSHA256: q.SHA256(), GuestAccepted: true, GuestDrained: true, GuestSynced: true, ProcessExited: true, ExitCode: &zero, Outcome: "guest_shutdown_observed"}
}
func TestShutdownProvenanceNeverInfersCleanFromAckExitOrCleanup(t *testing.T) {
	status := stoppedObservation(observationFixture())
	e := shutdownTestEvidence(status)
	status.Shutdown = &e
	if !status.ValidObservation() {
		t.Fatal("valid process shutdown evidence rejected")
	}
	if status.Shutdown.RootFilesystem != nil || status.Shutdown.DataFilesystem != nil {
		t.Fatal("filesystem proof inferred")
	}
	for _, change := range []func(*ShutdownEvidence){func(e *ShutdownEvidence) { e.ProcessExited = false }, func(e *ShutdownEvidence) { e.GuestAccepted = false }, func(e *ShutdownEvidence) { e.GuestDrained = false }, func(e *ShutdownEvidence) { e.Forced = true }, func(e *ShutdownEvidence) { v := 1; e.ExitCode = &v }, func(e *ShutdownEvidence) { e.RequestSHA256 = strings.Repeat("f", 64) }, func(e *ShutdownEvidence) { e.GuestBootID = "11234567-89ab-cdef-0123-456789abcdef" }, func(e *ShutdownEvidence) { e.RootFilesystem = &FilesystemCleanEvidence{} }} {
		bad := e
		change(&bad)
		status.Shutdown = &bad
		if status.ValidObservation() {
			t.Fatal("unsupported clean provenance accepted")
		}
	}
	forced := e
	forced.Forced = true
	forced.Outcome = "forced_termination"
	status.Shutdown = &forced
	if !status.ValidObservation() {
		t.Fatal("explicit forced provenance rejected")
	}
	unknown := e
	unknown.Outcome = "unconfirmed_exit"
	unknown.GuestAccepted = false
	unknown.GuestDrained = false
	unknown.GuestSynced = false
	status.Shutdown = &unknown
	if !status.ValidObservation() {
		t.Fatal("unconfirmed exit rejected")
	}
}
func TestHistoricalStatusOmitsShutdownEvidence(t *testing.T) {
	s := stoppedObservation(observationFixture())
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"shutdown"`) {
		t.Fatal("legacy receipt shape changed")
	}
	if !s.ValidObservation() {
		t.Fatal("legacy stopped receipt rejected")
	}
}

func TestShutdownOfflineFilesystemProofMustFitQualifiedDiskBudget(t *testing.T) {
	status := stoppedObservation(observationFixture())
	e := shutdownTestEvidence(status)
	proof := FilesystemCleanEvidence{Version: 1, Scope: "ext4_superblock_clean_v1", UUID: strings.Repeat("a", 32), FilesystemBytes: 128 << 20, BlockSize: 4096, SuperblockSHA256: strings.Repeat("b", 64), CleanlyUnmounted: true, ChecksumVerified: true, OrphansAbsent: true, ErrorsAbsent: true}
	root, data := proof, proof
	e.RootFilesystem = &root
	e.DataFilesystem = &data
	status.Shutdown = &e
	if !status.ValidObservation() {
		t.Fatal("bounded paired proof rejected")
	}
	data.FilesystemBytes += 4096
	if status.ValidObservation() {
		t.Fatal("excessive aggregate disk geometry accepted")
	}
	data.FilesystemBytes -= 4096
	e.StopOperationID = e.StartOperationID
	if status.ValidObservation() {
		t.Fatal("start reused as stop identity")
	}
}
