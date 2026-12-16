package checkpointpublication

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

type importedMarkerFixture struct {
	e                  Evidence
	b                  ImportBinding
	obs                ImportObservation
	dcm, local, record []byte
	claimed, running   checkpoint.Ownership
	expected           ConsumptionMarker
	until              time.Time
}

func importedMarkerCase(t *testing.T) importedMarkerFixture {
	t.Helper()
	e, b, obs, dcm, local := importFixture(t)
	record, err := json.Marshal(importRecord{1, b, e.Local.CreatedAt.Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	obs.ClaimOperationID = strings.Repeat("6", 32)
	obs.ClaimCommandSHA256 = classFixtureHash("claim")
	claimed := checkpoint.Ownership{
		Version: importFixtureOwnershipVersion, CheckpointID: b.CheckpointID, ManifestSHA256: b.LocalManifestSHA256, Phase: "resume_claimed", Revision: 2,
		Resume: &checkpoint.ResumeIdentity{OperationID: obs.ClaimOperationID, CommandSHA256: obs.ClaimCommandSHA256, MachineGeneration: b.MachineGeneration, AssignmentID: b.AssignmentID, AssignmentEpoch: b.AssignmentEpoch, NodeGenerationSHA256: b.NodeGenerationSHA256},
	}
	running := claimed
	running.Revision, running.Phase = 3, "resume_running"
	running.Runtime = &checkpoint.RuntimeIdentity{OperationID: obs.ClaimOperationID, CommandSHA256: obs.ClaimCommandSHA256, HostBootID: b.HostBootID, PID: 42, StartTicks: 1, CgroupDevice: 2, CgroupInode: 3}

	now := time.Now().UTC().Truncate(time.Second)
	until := now.Add(48 * time.Hour)
	expected := ConsumptionMarker{
		CheckpointID: b.CheckpointID, DurableManifestSHA256: b.DurableManifestSHA256, Time: now,
		Consumer: MarkerConsumer{MachineID: b.SuccessorID, NodeID: b.NodeID, Kind: "cross_host", TransferAttemptID: b.AttemptID},
	}
	return importedMarkerFixture{e, b, obs, dcm, local, record, claimed, running, expected, until}
}

func (f importedMarkerFixture) replay(ctx context.Context, s markerReader, pin MarkerReceipt, owner checkpoint.Ownership) error {
	return checkImportedClaimMarker(ctx, s, f.until, pin, f.e, f.b, f.dcm, f.local, f.record, f.obs, owner)
}

func TestImportedClaimMarker(t *testing.T) {
	f := importedMarkerCase(t)
	expected, until, claimed, running := f.expected, f.until, f.claimed, f.running
	key := markerKey(f.b.ProjectID, f.b.CheckpointID)
	stage := func(t *testing.T, s *markerStore, m ConsumptionMarker) MarkerReceipt {
		t.Helper()
		pin, err := CheckMarker(t.Context(), s, f.b.ProjectID, m, until)
		if err != nil {
			t.Fatal(err)
		}
		return pin
	}
	verify := func(t *testing.T, s *markerStore, pin MarkerReceipt, owner checkpoint.Ownership, want error) {
		t.Helper()
		puts := s.puts
		if got := f.replay(t.Context(), s, pin, owner); got != want || s.puts != puts {
			t.Fatalf("got %v want %v, additional writes %d", got, want, s.puts-puts)
		}
	}
	t.Run("oldest protected marker survives a conflicting replacement", func(t *testing.T) {
		s := newMarkerStore()
		s.fault = "lost acknowledgement"
		pin := stage(t, s, expected)
		s.fault = ""
		s.append(key, true)
		other := expected
		other.Consumer.TransferAttemptID = strings.Repeat("7", 32)
		raw, _ := other.canonical()
		if err := s.PutMarkerIfAbsent(t.Context(), key, raw, until); err != nil {
			t.Fatal(err)
		}
		verify(t, s, pin, claimed, nil)
		verify(t, s, pin, running, nil)
		replacement := MarkerReceipt{s.history.Versions[0].ID, sumBytes(raw)}
		verify(t, s, replacement, claimed, ErrMarkerUnavailable)
		// Even the same exact consumer bytes cannot be reissued at a new version.
		s.append(key, true)
		raw, _ = expected.canonical()
		if err := s.PutMarkerIfAbsent(t.Context(), key, raw, until); err != nil {
			t.Fatal(err)
		}
		s.history.Versions = s.history.Versions[:1]
		verify(t, s, pin, claimed, ErrMarkerUnavailable)
	})
	for name, change := range map[string]func(*ConsumptionMarker){
		"local resume":  func(m *ConsumptionMarker) { m.Consumer.Kind = "local_resume"; m.Consumer.TransferAttemptID = "" },
		"other machine": func(m *ConsumptionMarker) { m.Consumer.MachineID = strings.Repeat("8", 32) },
		"other node":    func(m *ConsumptionMarker) { m.Consumer.NodeID = f.e.Local.Source.NodeID },
		"other attempt": func(m *ConsumptionMarker) { m.Consumer.TransferAttemptID = strings.Repeat("9", 32) },
	} {
		t.Run(name, func(t *testing.T) {
			s := newMarkerStore()
			m := expected
			change(&m)
			pin := stage(t, s, m)
			verify(t, s, pin, running, ErrConsumedRemote)
		})
	}
	t.Run("changed marker bytes under same version", func(t *testing.T) {
		s := newMarkerStore()
		pin := stage(t, s, expected)
		obj := s.objects[pin.VersionID]
		changed := expected
		changed.Time = expected.Time.Add(time.Second)
		obj.Body, _ = changed.canonical()
		s.objects[pin.VersionID] = obj
		verify(t, s, pin, claimed, ErrMarkerUnavailable)
	})
	t.Run("other publication", func(t *testing.T) {
		s := newMarkerStore()
		m := expected
		m.DurableManifestSHA256 = classFixtureHash("other publication")
		pin := stage(t, s, m)
		verify(t, s, pin, claimed, ErrMarkerUnavailable)
	})
	t.Run("short retention", func(t *testing.T) {
		s := newMarkerStore()
		pin := stage(t, s, expected)
		obj := s.objects[pin.VersionID]
		obj.RetainUntil = until.Add(-time.Second)
		s.objects[pin.VersionID] = obj
		verify(t, s, pin, running, ErrBucketUnprotected)
	})
	t.Run("history lost", func(t *testing.T) {
		s := newMarkerStore()
		pin := stage(t, s, expected)
		verify(t, newMarkerStore(), pin, running, ErrMarkerUnavailable)
		s.history.Complete = false
		verify(t, s, pin, running, ErrMarkerUnavailable)
	})
	t.Run("invalid claim before any read", func(t *testing.T) {
		s := newMarkerStore()
		pin := stage(t, s, expected)
		s.fault = "protection"
		stale := claimed
		stale.Phase = "imported"
		verify(t, s, pin, stale, ErrImportIdentity)
		stale = claimed
		stale.Revision++
		verify(t, s, pin, stale, ErrImportIdentity)
		verify(t, s, MarkerReceipt{}, claimed, ErrMarkerUnavailable)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if got := f.replay(ctx, s, pin, claimed); got != context.Canceled {
			t.Fatal(got)
		}
	})
	for fault, want := range map[string]error{"list": ErrMarkerUnavailable, "read": ErrMarkerUnavailable, "lock changed": ErrBucketUnprotected, "protection": ErrMarkerUnavailable} {
		t.Run(fault, func(t *testing.T) {
			s := newMarkerStore()
			pin := stage(t, s, expected)
			s.fault = fault
			verify(t, s, pin, claimed, want)
		})
	}
}
