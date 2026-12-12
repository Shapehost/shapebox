//go:build linux

package hostruntime

// SEC-90 slice 5f: the snapshot restore as a durable sequence of the M5-05
// journal fault matrices, opt-in (hjOptInSequences: it runs only when
// SHAPEBOX_HJ_SEQUENCES names it, so the CI lanes keep their partition).
// snapshot-restore is a new restore of a ready paired snapshot: the fleet's
// route read, the owner's route, the owner workspace (created below the
// fleet directory), the reference journal and the reference, restore.json,
// the clone, and restore-prepared.json. The clone's disks and jail are
// created with system calls the durable hook does not see (unchanged by the
// slice), so the model leaves them out. The builder uses only functions the base already had (with the
// slice's first commit, which reports the two mkdirs to the durable hook
// and adds the fixture seams), so the same sequence runs on the base (path
// form) and on the slice (descriptor form) and their counts compare. It also
// runs in the process death matrix (hjDeathKinds,
// TestSnapshotRestoreCrashChild).
//
// A restore interrupted after its route and before restore.json, or with
// one of its records torn by a death between its create and its write,
// rolls forward on the same restore's replay (SNP-58); on the base the
// replay was refused (ErrProfileConflict, ErrRecoveryRequired) and the
// sequence counted it as failing closed. Every replay now completes
// (TestSnapshotRestoreInterruptedReplayCompletesAtEveryDeath).

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func init() {
	hjOptInSequences = append(hjOptInSequences, hjSequence{"snapshot-restore", func(t *testing.T) *hjFixture { fx, _ := hjSnapshotRestore(t); return fx }})
	hjDeathKinds = append(hjDeathKinds, hjDeathKind{"snapshot-restore", func(t *testing.T) hjDeathCase {
		fx, in := hjSnapshotRestore(t)
		return hjDeathCase{in, "SHAPEBOX_SNAPSHOT_RESTORE_CRASH", "TestSnapshotRestoreCrashChild", t.TempDir(), fx}
	}})
}

// snapshotRestoreCrashInput is a death child's restore: the fleet and the
// restore it runs.
type snapshotRestoreCrashInput struct {
	Base      Profile
	Directory string
	Limits    FleetLimits
	Spec      SnapshotRestoreSpec
}

func (in snapshotRestoreCrashInput) fleet() *PersistentFleet {
	return &PersistentFleet{ctx: context.Background(), p: in.Base, dir: in.Directory, limits: in.Limits, managers: map[string]*PersistentManager{}, qualification: sec90FleetLane(in.Base)}
}

// hjSnapshotRestoreLaunch is the restore's launch in the matrices: the
// fleet has no runtime.
func hjSnapshotRestoreLaunch(s SnapshotRestoreSpec) func(*PersistentManager) (PersistentStatus, error) {
	return func(*PersistentManager) (PersistentStatus, error) {
		return PersistentStatus{OperationID: s.OperationID, CommandSHA256: s.CommandSHA256, State: "restored"}, nil
	}
}

// TestSnapshotRestoreCrashChild runs one snapshot restore and dies at the
// durable operation the death matrix names.
func TestSnapshotRestoreCrashChild(t *testing.T) {
	path := os.Getenv("SHAPEBOX_SNAPSHOT_RESTORE_CRASH")
	if path == "" {
		t.Skip("subprocess-only child")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var in snapshotRestoreCrashInput
	if err = json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	fleetManagerHook = sec90FleetManager
	f := in.fleet()
	armJournalDeath(t)
	_, err = f.restoreSnapshot(context.Background(), in.Spec, hjSnapshotRestoreLaunch(in.Spec))
	t.Logf("boundary not reached: %v", err)
}

func hjSnapshotRestore(t *testing.T) (*hjFixture, snapshotRestoreCrashInput) {
	t.Helper()
	x := newSEC90Fleet(t, sec90FleetNone, false)
	want := snapshotHash(snapshotRestoreRecord{Spec: x.s, Manifest: x.r.record.Manifest})
	in := snapshotRestoreCrashInput{Base: x.f.p, Directory: x.f.dir, Limits: x.f.limits, Spec: x.s}
	return &hjFixture{
		roots: []string{x.net},
		// The clone's jail and disks are created, fsynced and checked with
		// system calls the durable hook does not see (unchanged by the
		// slice), as the publication import's pair (slice 5e).
		exclude: []string{filepath.Join(x.ws, "persistent-disks")},
		attempt: func(bool) (string, error) {
			// A fresh fleet for each attempt, as a restarted helper has: no
			// manager built yet.
			f := in.fleet()
			_, err := f.restoreSnapshot(context.Background(), x.s, hjSnapshotRestoreLaunch(x.s))
			if f.runtimeLock != nil {
				f.runtimeLock.Close()
			}
			if err != nil {
				return "", err
			}
			return want, nil
		},
		// The control plane's retry of a restore is the restore itself; its
		// result is durable once restore-prepared.json is (read durably, as
		// every lookup of the matrices reads).
		lookup: func() (string, bool, error) {
			raw, err := readJournalMode(filepath.Join(x.ws, restorePreparedMarkerName), true)
			if os.IsNotExist(err) {
				return "", false, nil
			}
			if err != nil {
				return "", false, err
			}
			var r snapshotRestoreRecord
			if decode(raw, &r) != nil {
				return "", false, ErrRecoveryRequired
			}
			return snapshotHash(r), true, nil
		},
		refused: func(err error) bool { return errors.Is(err, ErrRecoveryRequired) || errors.Is(err, ErrProfileConflict) },
	}, in
}
