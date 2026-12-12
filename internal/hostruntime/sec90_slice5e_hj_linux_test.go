//go:build linux

package hostruntime

// SEC-90 slice 5e: the publication import as durable sequences of the M5-05
// journal fault matrices, opt-in (hjOptInSequences: they run only when
// SHAPEBOX_HJ_SEQUENCES names them, so the CI lanes keep their partition).
// publication-allocation is Begin's replay of an import whose pair was linked
// but whose seals and complete record were not written (the allocation
// journal's read, the seals and the complete record), publication-seal the
// seal (the prepared markers), and publication-abort the abort of a routed
// owner that holds no import (the owner's reads, the abort journal's
// creation, the closing record and the receipt). The pair's own jail and
// disks are created, linked and removed with system calls the durable hook
// does not see (unchanged by the slice), so no sequence creates or removes
// them. The builders use only functions the base already had, so the same
// sequences run on the base (path form, with the slice's first commit, which
// reports the import's record writes to the durable hook) and on the slice
// (descriptor form) and their counts compare. Each also runs in the process
// death matrix (hjDeathKinds, TestPublicationImportCrashChild).

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func init() {
	hjOptInSequences = append(hjOptInSequences,
		hjSequence{"publication-allocation", func(t *testing.T) *hjFixture { fx, _ := hjPublicationAllocation(t); return fx }},
		hjSequence{"publication-seal", func(t *testing.T) *hjFixture { fx, _ := hjPublicationSeal(t); return fx }},
		hjSequence{"publication-abort", func(t *testing.T) *hjFixture { fx, _ := hjPublicationAbort(t); return fx }},
	)
	for _, k := range []struct {
		name  string
		build func(t *testing.T) (*hjFixture, publicationImportCrashInput)
	}{{"publication-allocation", hjPublicationAllocation}, {"publication-seal", hjPublicationSeal}, {"publication-abort", hjPublicationAbort}} {
		build := k.build
		hjDeathKinds = append(hjDeathKinds, hjDeathKind{k.name, func(t *testing.T) hjDeathCase {
			fx, in := build(t)
			return hjDeathCase{in, "SHAPEBOX_PUBLICATION_IMPORT_CRASH", "TestPublicationImportCrashChild", t.TempDir(), fx}
		}})
	}
}

// publicationImportCrashInput is a death child's import: the fleet, the
// owner, and the operation it runs.
type publicationImportCrashInput struct {
	Base, Owner Profile
	Directory   string
	Limits      FleetLimits
	Spec        PublicationRestoreSpec
	Abort       PublicationImportAbort
	Operation   string
}

func (in publicationImportCrashInput) fleet() *PersistentFleet {
	return &PersistentFleet{ctx: context.Background(), p: in.Base, dir: in.Directory, limits: in.Limits, managers: map[string]*PersistentManager{in.Spec.Restore.OperationID: {p: in.Owner}}}
}

func hjPublicationInput(r *inventoryRestore, op string) publicationImportCrashInput {
	return publicationImportCrashInput{Base: r.fleet.p, Owner: r.mp, Directory: r.fleet.dir, Limits: r.fleet.limits, Spec: r.spec, Operation: op}
}

// TestPublicationImportCrashChild runs one publication import operation and
// dies at the durable operation the death matrix names.
func TestPublicationImportCrashChild(t *testing.T) {
	path := os.Getenv("SHAPEBOX_PUBLICATION_IMPORT_CRASH")
	if path == "" {
		t.Skip("subprocess-only child")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var in publicationImportCrashInput
	if err = json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	f := in.fleet()
	armJournalDeath(t)
	switch in.Operation {
	case "begin":
		_, err = f.BeginPublicationRestore(context.Background(), in.Spec)
	case "seal":
		_, err = f.SealPublicationRestore(context.Background(), in.Spec)
	case "abort":
		_, err = f.AbortPublicationRestore(context.Background(), in.Abort)
	}
	t.Logf("boundary not reached: %v", err)
}

// hjPublicationLookup is the control plane's durable lookup of the import.
func hjPublicationLookup(r *inventoryRestore) func() (string, bool, error) {
	return func() (string, bool, error) {
		st, found, err := r.fleet.LookupPublicationRestore(context.Background(), r.spec)
		return snapshotHash(st), found, err
	}
}

func hjPublicationAllocation(t *testing.T) (*hjFixture, publicationImportCrashInput) {
	t.Helper()
	r := newInventoryRestore(t)
	r.importBegin(t, "")
	alloc := filepath.Join(r.mp.Workspace, "publication-import-allocation")
	for _, name := range []string{filepath.Join(r.mp.Workspace, "publication-import-disks.json"), filepath.Join(alloc, "01.complete.json")} {
		if err := os.Remove(name); err != nil {
			t.Fatal(err)
		}
	}
	if err := syncDir(r.mp.Workspace); err != nil {
		t.Fatal(err)
	}
	if err := syncDir(alloc); err != nil {
		t.Fatal(err)
	}
	lookup := hjPublicationLookup(r)
	return &hjFixture{
		roots: []string{r.root},
		attempt: func(bool) (string, error) {
			st, err := r.fleet.BeginPublicationRestore(context.Background(), r.spec)
			return snapshotHash(st), err
		},
		// The control plane's retry of an allocation is Begin itself; its
		// result is durable once the complete record is (read durably here,
		// as every lookup of the matrices reads).
		lookup: func() (string, bool, error) {
			if _, err := readJournalMode(filepath.Join(alloc, "01.complete.json"), true); os.IsNotExist(err) {
				return "", false, nil
			} else if err != nil {
				return "", false, err
			}
			return lookup()
		},
		refused: hjRefusedRecovery,
	}, hjPublicationInput(r, "begin")
}

func hjPublicationSeal(t *testing.T) (*hjFixture, publicationImportCrashInput) {
	t.Helper()
	r := newInventoryRestore(t)
	r.importBegin(t, "")
	r.started(t)
	return &hjFixture{
		roots: []string{r.root},
		attempt: func(bool) (string, error) {
			st, err := r.fleet.SealPublicationRestore(context.Background(), r.spec)
			return snapshotHash(st), err
		},
		lookup:  hjPublicationLookup(r),
		refused: hjRefusedRecovery,
	}, hjPublicationInput(r, "seal")
}

func hjPublicationAbort(t *testing.T) (*hjFixture, publicationImportCrashInput) {
	t.Helper()
	r := newInventoryRestore(t)
	r.route(t)
	a := PublicationImportAbort{Spec: r.spec, AbortOperationID: strings.Repeat("7", 32), RequestedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	in := hjPublicationInput(r, "abort")
	in.Abort = a
	return &hjFixture{
		roots: []string{r.root},
		attempt: func(bool) (string, error) {
			receipt, err := r.fleet.AbortPublicationRestore(context.Background(), a)
			return snapshotHash(receipt), err
		},
		lookup: func() (string, bool, error) {
			receipt, found, err := r.fleet.LookupPublicationRestoreAbort(context.Background(), a)
			return snapshotHash(receipt), found, err
		},
		refused: hjRefusedRecovery,
	}, in
}
