//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Run only in the isolated lab with its helper stopped: NewPersistentFleet
// intentionally acquires the real global identity lease. The supplied protected
// profile supplies pinned artifacts, never its workspace or running guests.
func admissionFleetFixture(t *testing.T) (Profile, PublicationRestoreSpec, FleetLimits) {
	t.Helper()
	path := os.Getenv("AGENTS_CLOUD_ADMISSION_TEST_PROFILE")
	if path == "" {
		t.Skip("requires protected lab profile and stopped helper")
	}
	p, e := LoadProfile(path)
	if e != nil {
		t.Fatal(e)
	}
	if p.Initrd == nil {
		t.Fatal("initrd profile required")
	}
	p.Workspace = allocationCrashTemp(t)
	p.PersistentNetworkMode = "isolated_no_nic"
	p.RestrictedNetwork = false
	p.networkWorkspace = ""
	s := publicationTestSpec()
	c := &s.Source.Snapshot.Command
	c.InitrdSHA256 = profileInitrdHash(p)
	c.KernelSHA256 = p.Kernel.SHA256
	c.RootFSSHA256 = p.RootFS.SHA256
	c.DataDiskSHA256 = p.DataDisk.SHA256
	c.RuntimeProfile = cloneRuntimeProfile(p.RuntimeProfile)
	c.RuntimeProfileSHA256 = profileRuntimeHash(p.RuntimeProfile)
	s.Restore.RuntimeProfile = cloneRuntimeProfile(p.RuntimeProfile)
	s.Restore.ManifestSHA256 = s.Source.Snapshot.SHA256()
	shape := p.RuntimeShape()
	limits := FleetLimits{UIDBase: 710000, GIDBase: 720000, VCPUs: 2 * shape.VCPUs, MemoryMiB: 2 * shape.MemoryBudgetMiB(), DiskMiB: 2 * shape.DiskBudgetMiB()}
	if !s.Valid() || !limits.Valid() {
		t.Fatal("invalid admission fixture")
	}
	return p, s, limits
}
func admissionOpenFleet(t *testing.T, p Profile, l FleetLimits) *PersistentFleet {
	t.Helper()
	f, e := NewPersistentFleet(context.Background(), p, l)
	if e != nil {
		t.Fatal(e)
	}
	return f
}
func admissionPeer(s PublicationRestoreSpec) PublicationRestoreSpec {
	s.Restore.OperationID = strings.Repeat("9", 32)
	s.Restore.CommandSHA256 = strings.Repeat("8", 64)
	s.Restore.Identity.OperationID = s.Restore.OperationID
	s.Restore.Identity.MachineID = s.Restore.OperationID
	return s
}
func admissionAssertReservation(t *testing.T, f *PersistentFleet, s PublicationRestoreSpec, count int) fleetEntry {
	t.Helper()
	entries, e := f.entries()
	if e != nil || len(entries) != count {
		t.Fatal("routing entries", len(entries), e)
	}
	v, ok := entries[s.Restore.OperationID]
	if !ok || v.Owner != s.Restore.OperationID || v.CommandSHA256 != s.Restore.CommandSHA256 || v.ProfileSHA256 != profileHash(f.p) || v.NetworkMode != s.Restore.NetworkMode || v.RestoreManifestSHA256 != s.Restore.ManifestSHA256 || v.RuntimeUID != f.limits.UIDBase || v.RuntimeGID != f.limits.GIDBase || !sameRuntimeProfile(v.RuntimeProfile, s.Restore.RuntimeProfile) {
		t.Fatal("reservation identity changed", v)
	}
	return v
}
func TestPublicationAdmissionBeginSIGKILLReopenResumeAndAbort(t *testing.T) {
	for _, boundary := range []string{"route-only", "workspace-noimport", "import-norestore", "restore-noallocation"} {
		for _, action := range []string{"resume", "abort"} {
			t.Run(boundary+"/"+action, func(t *testing.T) {
				p, s, l := admissionFleetFixture(t)
				admissionKillAt(t, admissionCrashInput{Profile: &p, Spec: s, Limits: l, Boundary: boundary})
				// Inspect the exact crash boundary before reopening creates recovery managers.
				work := filepath.Join(p.Workspace, "fleet", s.Restore.OperationID)
				for _, name := range []string{"publication-import.json", "restore.json", "publication-import-disks.json"} {
					_, e := os.Stat(filepath.Join(work, name))
					want := name == "publication-import.json" && (boundary == "import-norestore" || boundary == "restore-noallocation") || name == "restore.json" && boundary == "restore-noallocation"
					if want && e != nil || !want && !os.IsNotExist(e) {
						t.Fatalf("boundary %s file %s: %v", boundary, name, e)
					}
				}
				f := admissionOpenFleet(t, p, l)
				defer f.Close()
				original := admissionAssertReservation(t, f, s, 1)
				entries, e := f.entries()
				if e != nil {
					t.Fatal(e)
				}
				active, retained, e := f.usage(entries)
				if e != nil || active != 1 || retained != 1 {
					t.Fatal("interrupted admission freed capacity", active, retained, e)
				}
				if action == "resume" {
					status, e := f.BeginPublicationRestore(context.Background(), s)
					if e != nil || !status.ValidFor(s) || status.State != "receiving" {
						t.Fatal(status, e)
					}
					if _, e = f.BeginPublicationRestore(context.Background(), s); e != nil {
						t.Fatal("repeat Begin", e)
					}
				} else {
					abort := importTestAbort(s)
					receipt, e := f.AbortPublicationRestore(context.Background(), abort)
					if e != nil || !receipt.ValidFor(abort) {
						t.Fatal(receipt, e)
					}
					if _, e = f.BeginPublicationRestore(context.Background(), s); e == nil {
						t.Fatal("aborted admission reopened")
					}
				}
				if got := admissionAssertReservation(t, f, s, 1); got.RuntimeUID != original.RuntimeUID || got.RuntimeGID != original.RuntimeGID {
					t.Fatal("identity replaced")
				}
				peer := admissionPeer(s)
				if _, e = f.BeginPublicationRestore(context.Background(), peer); e != nil {
					t.Fatal("peer admission", e)
				}
				entries, e = f.entries()
				if e != nil || len(entries) != 2 {
					t.Fatal(entries, e)
				}
				pv := entries[peer.Restore.OperationID]
				if pv.RuntimeUID != original.RuntimeUID+1 || pv.RuntimeGID != original.RuntimeGID+1 {
					t.Fatal("peer reused original identity", pv)
				}
				active, retained, e = f.usage(entries)
				want := int64(2)
				if action == "abort" {
					want = 1
				}
				if e != nil || active != want || retained != want {
					t.Fatal("accounting mismatch", active, retained, e)
				}
				if action == "resume" {
					third := s
					third.Restore.OperationID = strings.Repeat("7", 32)
					third.Restore.CommandSHA256 = strings.Repeat("6", 64)
					third.Restore.Identity.OperationID = third.Restore.OperationID
					third.Restore.Identity.MachineID = third.Restore.OperationID
					if _, err := f.BeginPublicationRestore(context.Background(), third); !errors.Is(err, ErrBusy) {
						t.Fatal("third admission exceeded capacity", err)
					}
					after, err := f.entries()
					if err != nil || len(after) != 2 || after[s.Restore.OperationID].RuntimeUID != original.RuntimeUID || after[peer.Restore.OperationID].RuntimeUID != pv.RuntimeUID {
						t.Fatal("rejected admission changed reservations", after, err)
					}
					if _, err = os.Stat(filepath.Join(f.dir, third.Restore.OperationID)); !os.IsNotExist(err) {
						t.Fatal("rejected admission created owner workspace", err)
					}
					a, r, err := f.usage(after)
					if err != nil || a != 2 || r != 2 {
						t.Fatal("capacity rejection changed accounting", a, r, err)
					}
				}
			})
		}
	}
}
func TestPublicationAdmissionLegacyReplayAndMalformedRetention(t *testing.T) {
	for _, kind := range []string{"legacy-valid", "bad-import", "bad-restore", "bad-route"} {
		t.Run(kind, func(t *testing.T) {
			p, s, l := admissionFleetFixture(t)
			admissionKillAt(t, admissionCrashInput{Profile: &p, Spec: s, Limits: l, Boundary: "restore-noallocation"})
			work := filepath.Join(p.Workspace, "fleet", s.Restore.OperationID)
			paths := map[string]string{"bad-import": filepath.Join(work, "publication-import.json"), "bad-restore": filepath.Join(work, "restore.json"), "bad-route": filepath.Join(p.Workspace, "fleet", s.Restore.OperationID+".json")}
			if kind == "legacy-valid" {
				values := map[string]any{"publication-import.json": PublicationImportStatus{Version: 1, Spec: s, CommandSHA256: s.Restore.CommandSHA256, State: "receiving"}, "restore.json": snapshotRestoreRecord{Spec: s.Restore, Manifest: s.Source.Snapshot}}
				for name, value := range values {
					if e := os.Remove(filepath.Join(work, name)); e != nil {
						t.Fatal(e)
					}
					if e := snapshotWrite(work, name, value); e != nil {
						t.Fatal(e)
					}
				}
			} else {
				if e := os.WriteFile(paths[kind], []byte(`{"version":`), 0600); e != nil {
					t.Fatal(e)
				}
			}
			f, e := NewPersistentFleet(context.Background(), p, l)
			if kind == "bad-route" {
				if e == nil {
					f.Close()
					t.Fatal("malformed route reopened")
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			defer f.Close()
			_, e = f.BeginPublicationRestore(context.Background(), s)
			if kind == "legacy-valid" {
				if e != nil {
					t.Fatal("legacy replay rejected", e)
				}
				admissionAssertReservation(t, f, s, 1)
				return
			}
			if e == nil {
				t.Fatal("malformed admission adopted")
			}
			entries, err := f.entries()
			if err != nil {
				t.Fatal(err)
			}
			a, r, err := f.usage(entries)
			if err != nil || a != 1 || r != 1 {
				t.Fatal("malformed intent freed reservation", a, r, err)
			}
			if kind == "bad-import" {
				if _, err = f.AbortPublicationRestore(context.Background(), importTestAbort(s)); err == nil {
					t.Fatal("malformed import intent released")
				}
			}
			if kind == "bad-restore" {
				abort := importTestAbort(s)
				receipt, err := f.AbortPublicationRestore(context.Background(), abort)
				if err != nil || !receipt.ValidFor(abort) {
					t.Fatal("valid import and empty allocation abort rejected", receipt, err)
				}
				replay, err := f.AbortPublicationRestore(context.Background(), abort)
				if err != nil || snapshotHash(replay) != snapshotHash(receipt) {
					t.Fatal("abort replay changed", replay, err)
				}
				if _, err = f.BeginPublicationRestore(context.Background(), s); err == nil {
					t.Fatal("aborted malformed restore reopened")
				}
				entries, err := f.entries()
				if err != nil || len(entries) != 1 {
					t.Fatal("abort removed immutable routing", err)
				}
				a, r, err := f.usage(entries)
				if err != nil || a != 0 || r != 0 {
					t.Fatal("empty abort did not release reservation", a, r, err)
				}
			}
			raw, err := os.ReadFile(paths[kind])
			if err != nil || string(raw) != `{"version":` {
				t.Fatal("malformed evidence changed", err)
			}
		})
	}
}
