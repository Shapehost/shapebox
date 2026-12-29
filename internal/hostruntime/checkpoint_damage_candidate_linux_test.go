//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
)

func TestCheckpointDamageCandidate(t *testing.T) {
	for _, kind := range []string{"checkpoint", "legacy", "owner_incident", "claim", "claim_missing_manifest", "launch", "launch_missing_manifest", "launch_staged", "launch_staged_missing_manifest", "launch_boot", "launch_boot_stop", "launch_boot_stop_disk", "launch_boot_stop_disk_commit", "launch_boot_stop_cleanup", "launch_boot_stop_intent", "launch_boot_stop_dirsync", "launch_boot_stop_revoked", "launch_boot_stop_missing_fallback", "launch_boot_stop_missing_manifest", "launch_boot_missing_manifest", "launch_boot_error", "launch_boot_invalid", "launch_boot_sync", "launch_boot_alloc", "launch_boot_executable", "launch_boot_containment", "launch_boot_dirsync", "launch_boot_afterstamp", "launch_boot_source_sync", "launch_boot_source_dirsync", "launch_boot_source_replaced", "launch_boot_source_binding", "launch_boot_source_disk", "launch_boot_bound_sync", "launch_boot_missing_started", "launch_boot_replaced_started", "launch_file", "launch_directory", "launch_replaced", "after_claim", "after_workspace", "replace_claim", "fake_route"} {
		t.Run(kind, func(t *testing.T) {
			ctx := t.Context()
			f := newDamageFenceFixture(t, false)
			source := checkpoint.DamageSourceCheckpointDisks
			disk := filepath.Join(f.dir(), checkpoint.DataFileName)
			if kind == "owner_incident" {
				source = checkpoint.DamageSourceOwnerDisks
				id := f.resume.Manifest.Source.StartOperationID
				workspace := filepath.Join(f.root, "fleet", f.owner)
				jail := filepath.Join(workspace, filepath.Join(coldDiskComponents(id)...))
				disk = filepath.Join(jail, checkpoint.DataFileName)
				// Preserve both sealed inodes. The inventory fixture normally has
				// short retained files and a publication containing zero-filled disks.
				resizeInventoryDisks(t, f.q, f.owner, id, f.resume.Manifest.Artifacts.Root.Bytes)
				for _, name := range []string{checkpoint.RootFileName, checkpoint.DataFileName} {
					bytes, err := os.ReadFile(filepath.Join(f.dir(), name))
					if err != nil {
						t.Fatal(err)
					}
					if err = os.WriteFile(filepath.Join(jail, name), bytes, 0600); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.WriteFile(f.dir()+".provenance.json", []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			} else if strings.HasSuffix(kind, "missing_manifest") {
				if err := os.Remove(filepath.Join(f.dir(), "manifest.json")); err != nil {
					t.Fatal(err)
				}
			} else if kind == "legacy" {
				if err := os.Remove(f.dir() + ".provenance.json"); err != nil {
					t.Fatal(err)
				}
			} else {
				changeIntegrityByte(t, filepath.Join(f.dir(), checkpoint.StateFileName))
			}
			cmd := f.fenceCommand(t)
			receipt, err := f.fleet.fenceCheckpointDamageReceipt(ctx, cmd, f.sameBoot, nil)
			if err != nil {
				t.Fatal("fence", err)
			}
			next := f.resume.Identity
			next.MachineGeneration++
			next.AssignmentID = strings.Repeat("ab", 16)
			next.OperationID = strings.Repeat("cd", 16)
			c := CheckpointDamageCandidate{Version: 1, Fence: receipt.Result, FenceSHA256: receipt.Result.SHA256(), Identity: next, Source: source, IssuedAt: receipt.Result.CompletedAt, ProcessLossAcknowledged: true, DiskConsistency: CheckpointColdDiskConsistency}
			if !c.Valid() {
				t.Fatal("candidate", cmd.Observation.Diagnosis.Class, checkpoint.DamageRecoverySource(cmd.Observation.Diagnosis))
			}
			before := strictDamageTree(t, f.root)
			if err = f.fleet.verifyDamageCandidate(ctx, c, f.sameBoot, nil); err != nil {
				t.Fatal("verification", err)
			}
			key, err := executiongrant.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			signer, err := executiongrant.NewSigner(key)
			if err != nil {
				t.Fatal(err)
			}
			recovery := CheckpointDamageRecoveryCommand{Version: 1, MachineCommandSHA256: strings.Repeat("a", 64), Candidate: c}
			t.Run("successor", func(t *testing.T) { checkDamageSuccessor(t, f.fleet, recovery) })
			trust := func() damageGrantTrust {
				return damageGrantTrust{signer.PublicKey(), f.resume.Manifest.Source.NodeID, next.NodeGenerationSHA256}
			}
			issue := func(scope string, at time.Time) damageGrantRequest {
				return func(call context.Context, id, hash string) (executiongrant.Grant, error) {
					if _, ok := call.Deadline(); !ok || id != next.OperationID || hash != recovery.SHA256() {
						t.Error("unbound grant request")
						return executiongrant.Grant{}, ErrInvalid
					}
					return signer.SignCheckpoint(scope, hash, trust().node, trust().generation, id, at, at.Add(executiongrant.CheckpointMaxLifetime))
				}
			}
			grant := func(call context.Context, id, hash string) (executiongrant.Grant, error) {
				return issue(executiongrant.CheckpointDamageRecoveryScope, time.Now().UTC())(call, id, hash)
			}
			switch kind {
			case "after_claim", "after_workspace", "replace_claim", "fake_route":
				checkDamageInterruption(t, f, recovery, trust, grant, kind)
				return
			}
			if kind == "claim" || kind == "claim_missing_manifest" || strings.HasPrefix(kind, "launch") {
				checkDamageClaim(t, f, recovery, trust, grant, kind)
				return
			}
			dest := t.TempDir()
			used := false
			if err = f.fleet.withAuthorizedDamagePair(ctx, recovery, f.sameBoot, trust, grant, func(call context.Context, dir int, pins [2]coldDiskPin, verify damageAuthority) error {
				authorized := func() error { return verify(nil) }
				if _, ok := call.Deadline(); !ok {
					t.Fatal("missing action deadline")
				}
				used = true
				return cloneDamageFixture(call, dir, pins, dest, recovery, authorized)
			}); err != nil || !used {
				t.Fatal("pinned fixture clone", err)
			}
			t.Run("prepared_restart", func(t *testing.T) { checkDamagePreparedRestart(t, dest, recovery, kind) })
			if kind == "checkpoint" {
				err = f.fleet.withAuthorizedDamagePair(ctx, recovery, f.sameBoot, trust, grant, func(call context.Context, dir int, pins [2]coldDiskPin, verify damageAuthority) error {
					authorized := func() error { return verify(nil) }
					return interruptedDamageAllocation(t, call, dir, pins, recovery, authorized)
				})
				if err != nil {
					t.Fatal("interrupted target", err)
				}
			}
			after := strictDamageTree(t, f.root)
			if len(after) != len(before) {
				t.Fatal("candidate changed the workspace")
			}
			for i := range before {
				if before[i] != after[i] && !strings.HasSuffix(before[i].path, ".lock") {
					t.Fatal("changed", before[i].path)
				}
			}
			for name, change := range map[string]func(*CheckpointDamageCandidate){
				"ack":        func(x *CheckpointDamageCandidate) { x.ProcessLossAcknowledged = false },
				"generation": func(x *CheckpointDamageCandidate) { x.Identity.MachineGeneration-- },
				"assignment": func(x *CheckpointDamageCandidate) { x.Identity.AssignmentID = f.resume.Identity.AssignmentID },
				"fence":      func(x *CheckpointDamageCandidate) { x.Identity.OperationID = cmd.OperationID },
				"receipt":    func(x *CheckpointDamageCandidate) { x.FenceSHA256 = "" },
				"time":       func(x *CheckpointDamageCandidate) { x.IssuedAt = x.IssuedAt.Add(-time.Nanosecond) },
				"source": func(x *CheckpointDamageCandidate) {
					x.Source = checkpoint.DamageSourceOwnerDisks
					if source == x.Source {
						x.Source = checkpoint.DamageSourceCheckpointDisks
					}
				},
			} {
				other := c
				change(&other)
				if other.Valid() {
					t.Fatal("accepted", name)
				}
			}
			other := c
			other.Fence.CompletedAt = other.Fence.CompletedAt.Add(time.Nanosecond)
			other.IssuedAt = other.Fence.CompletedAt
			other.FenceSHA256 = other.Fence.SHA256()
			if !other.Valid() || !errors.Is(f.fleet.verifyDamageCandidate(ctx, other, f.sameBoot, nil), ErrRecoveryRequired) {
				t.Fatal("substituted receipt")
			}
			reboot := func(context.Context, Profile) (checkpoint.Compatibility, error) {
				host := f.resume.Manifest.Compatibility
				host.HostBootID = "fedcba98-7654-3210-fedc-ba9876543210"
				return host, nil
			}
			if !errors.Is(f.fleet.verifyDamageCandidate(ctx, c, reboot, nil), ErrRecoveryRequired) {
				t.Fatal("other host boot")
			}
			refuse := func(name string, call context.Context, request damageGrantRequest) {
				t.Helper()
				requested, consumed := false, false
				err := f.fleet.withAuthorizedDamagePair(call, recovery, f.sameBoot, trust, func(wait context.Context, id, hash string) (executiongrant.Grant, error) {
					requested = true
					return request(wait, id, hash)
				}, func(context.Context, int, [2]coldDiskPin, damageAuthority) error { consumed = true; return nil })
				if err == nil || !requested || consumed {
					t.Fatal(name, requested, consumed, err)
				}
			}
			refuse("wrong scope", ctx, issue(executiongrant.CheckpointColdRecoveryScope, time.Now().UTC()))
			refuse("stale grant", ctx, issue(executiongrant.CheckpointDamageRecoveryScope, time.Now().UTC().Add(-time.Minute)))
			cancelled, cancel := context.WithCancel(ctx)
			defer cancel()
			refuse("cancel during grant", cancelled, func(call context.Context, id, hash string) (executiongrant.Grant, error) {
				g, e := grant(call, id, hash)
				cancel()
				return g, e
			})
			func() {
				live := filepath.Dir(disk)
				held := live + ".held"
				moved := false
				defer func() {
					if moved {
						if e := os.Rename(held, live); e != nil {
							t.Fatal(e)
						}
					}
				}()
				refuse("source moved during grant", ctx, func(call context.Context, id, hash string) (executiongrant.Grant, error) {
					if e := os.Rename(live, held); e != nil {
						t.Fatal(e)
					}
					moved = true
					return grant(call, id, hash)
				})
			}()
			if kind == "legacy" {
				refuse("journal changed during grant", ctx, func(call context.Context, id, hash string) (executiongrant.Grant, error) {
					changeIntegrityByte(t, f.dir()+".ownership.json")
					return grant(call, id, hash)
				})
			} else {
				changeIntegrityByte(t, disk)
			}
			if err = f.fleet.verifyDamageCandidate(ctx, c, f.sameBoot, nil); err == nil {
				t.Fatal("changed disk or ownership journal")
			}
			if f.fleet.checkpointActivities[f.owner] != nil {
				t.Fatal("leaked owner activity")
			}
			t.Run("retired_successor", func(t *testing.T) {
				entries, err := f.fleet.entries()
				if err != nil {
					t.Fatal(err)
				}
				if _, err = f.fleet.planDamageSuccessor(nil, entries, recovery); err != nil {
					t.Fatal("fresh successor", err)
				}
				priorAlias := entries[f.resume.Identity.OperationID]
				id := next.OperationID
				priorAlias.OperationID = id
				retired := fleetRetiredRoutePath(f.fleet.dir, priorAlias.Owner, id)
				if err = os.MkdirAll(filepath.Dir(retired), 0700); err != nil {
					t.Fatal(err)
				}
				if err = writeExclusive(filepath.Dir(retired), filepath.Base(retired), priorAlias); err != nil {
					t.Fatal(err)
				}
				if _, err = f.fleet.planDamageSuccessor(nil, entries, recovery); !errors.Is(err, ErrProfileConflict) {
					t.Fatal("retired successor", err)
				}
			})
		})
	}
}

// Only independent allocator fixtures use a synthetic claim identity.
// Fleet trials must read the real identity from the source journal.
func fixtureDamagePin() damageRecordPin {
	return damageRecordPin{Object: ObjectIdentity{Device: 1, Inode: 2}, SHA256: strings.Repeat("c", 64)}
}

// The trial workspace is independent of the source fleet. This does
// not register a new machine or publish a launch receipt.
func cloneDamageFixture(ctx context.Context, dir int, pins [2]coldDiskPin, dest string, cmd CheckpointDamageRecoveryCommand, authorized func() error) error {
	id := cmd.Candidate.Identity.OperationID
	shape := cmd.Candidate.Fence.Command.Resume().Manifest.Resources
	p := Profile{Workspace: filepath.Join(dest, id), UID: 61011, GID: 61012, RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256()}
	if err := os.Mkdir(p.Workspace, 0700); err != nil {
		return err
	}
	ws, err := os.Open(p.Workspace)
	if err != nil {
		return err
	}
	defer ws.Close()
	disks, err := allocateDamageDisks(ctx, p, ws, cmd, dir, pins, fixtureDamagePin(), authorized)
	if err != nil {
		return err
	}
	if _, err = allocateDamageDisks(ctx, p, ws, cmd, dir, pins, fixtureDamagePin(), authorized); !errors.Is(err, ErrRecoveryRequired) {
		return ErrInvalid
	}
	journal, err := openPrivateJournalBeneath(ws, damageAllocationJournal)
	if err != nil {
		return err
	}
	defer journal.Close()
	raw, err := readJournalAt(journal, "intent.json", true)
	var intent damageAllocationIntent
	if err != nil || decode(raw, &intent) != nil || intent.CommandSHA256 != cmd.SHA256() || intent.OperationID != id || intent.ProfileSHA256 != profileHash(p) {
		return ErrRecoveryRequired
	}
	for held, want := range map[*os.File]ObjectIdentity{ws: intent.Workspace, journal: intent.Journal} {
		got, _, e := ownershipObjectFD(int(held.Fd()))
		if e != nil || got != want {
			return ErrRecoveryRequired
		}
	}
	raw, err = readJournalAt(journal, "directories.json", true)
	var alloc checkpointColdDirectoryAllocation
	if err != nil || decode(raw, &alloc) != nil || alloc.CommandSHA256 != cmd.SHA256() || alloc.ProfileSHA256 != profileHash(p) || len(alloc.Directories) != len(coldDiskComponents(id)) {
		return ErrRecoveryRequired
	}
	fds, err := coldOpenDirectories(p, id)
	if err != nil {
		return err
	}
	defer coldCloseDirectories(fds)
	for i, fd := range fds[1:] {
		got, _, e := ownershipObjectFD(fd)
		if e != nil || got != alloc.Directories[i] {
			return ErrRecoveryRequired
		}
	}
	for i, seal := range []retainedDiskSeal{disks.Root, disks.Data} {
		name := checkpoint.DamageObjectNames[i]
		var create, created checkpointColdFileAllocation
		raw, err = readJournalAt(journal, name+".create.json", true)
		if err != nil || decode(raw, &create) != nil || create.Object != (ObjectIdentity{}) || create.Name != name || create.CommandSHA256 != cmd.SHA256() {
			return ErrRecoveryRequired
		}
		raw, err = readJournalAt(journal, name+".created.json", true)
		if err != nil || decode(raw, &created) != nil || created.Object.Device != seal.Device || created.Object.Inode != seal.Inode || seal.SHA256 != pins[i].seal.SHA256 || seal.Bytes != pins[i].seal.Bytes {
			return ErrRecoveryRequired
		}
		created.Object = ObjectIdentity{}
		if created != create {
			return ErrRecoveryRequired
		}
	}
	return nil
}

// Preserve the old receipt while substituting identical bytes on another
// inode during the final authority check before the first clone.
func interruptedDamageAllocation(t *testing.T, ctx context.Context, dir int, pins [2]coldDiskPin, cmd CheckpointDamageRecoveryCommand, authorized func() error) error {
	t.Helper()
	id := cmd.Candidate.Identity.OperationID
	shape := cmd.Candidate.Fence.Command.Resume().Manifest.Resources
	p := Profile{Workspace: filepath.Join(t.TempDir(), id), UID: 61011, GID: 61012, RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256()}
	if err := os.Mkdir(p.Workspace, 0700); err != nil {
		return err
	}
	ws, err := os.Open(p.Workspace)
	if err != nil {
		return err
	}
	defer ws.Close()
	moved := false
	receipt := filepath.Join(p.Workspace, damageAllocationJournal, checkpoint.RootFileName+".created.json")
	disks, err := allocateDamageDisks(ctx, p, ws, cmd, dir, pins, fixtureDamagePin(), func() error {
		if err := authorized(); err != nil {
			return err
		}
		raw, e := os.ReadFile(receipt)
		if os.IsNotExist(e) || moved {
			return nil
		}
		if e != nil {
			return e
		}
		if e = os.Rename(receipt, filepath.Join(p.Workspace, "saved")); e != nil {
			return e
		}
		if e = os.WriteFile(receipt, raw, 0600); e != nil {
			return e
		}
		moved = true
		return nil
	})
	if !moved || !errors.Is(err, ErrRecoveryRequired) || disks != (checkpointColdDisks{}) {
		t.Fatal("accepted changed receipt", err)
	}
	jail := filepath.Join(p.Workspace, filepath.Join(coldDiskComponents(id)...))
	st, e := os.Stat(filepath.Join(jail, checkpoint.RootFileName))
	if e != nil || st.Size() != 0 {
		t.Fatal("wrote root after receipt change", e)
	}
	if _, e = os.Lstat(filepath.Join(jail, checkpoint.DataFileName)); !os.IsNotExist(e) {
		t.Fatal("allocated DATA after refusal", e)
	}
	if e = verifyPreparedDamageTarget(ctx, p, cmd, cmd.Candidate.Fence.Command.Resume().Manifest.Compatibility, fixtureDamagePin()); e == nil {
		t.Fatal("interrupted target verified")
	}
	if _, e = allocateDamageDisks(ctx, p, ws, cmd, dir, pins, fixtureDamagePin(), authorized); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("adopted interrupted target", e)
	}
	return nil
}

// Reopen after every descriptor used by the allocator has been closed.
func checkDamagePreparedRestart(t *testing.T, dest string, cmd CheckpointDamageRecoveryCommand, kind string) {
	t.Helper()
	id := cmd.Candidate.Identity.OperationID
	m := cmd.Candidate.Fence.Command.Resume().Manifest
	shape := m.Resources
	p := Profile{Workspace: filepath.Join(dest, id), UID: 61011, GID: 61012, RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256()}
	check := func(want bool) {
		t.Helper()
		if err := verifyPreparedDamageTarget(t.Context(), p, cmd, m.Compatibility, fixtureDamagePin()); (err == nil) != want {
			t.Fatal("prepared target", want, err)
		}
	}
	check(true)
	checkDamageChild(t, p.Workspace, cmd, true)
	other := m.Compatibility
	other.HostBootID = "fedcba98-7654-3210-fedc-ba9876543210"
	if !other.Valid() || other.HostBootID == m.Compatibility.HostBootID || verifyPreparedDamageTarget(t.Context(), p, cmd, other, fixtureDamagePin()) == nil {
		t.Fatal("old boot")
	}
	changed := cmd
	changed.MachineCommandSHA256 = strings.Repeat("b", 64)
	if !changed.Valid() || verifyPreparedDamageTarget(t.Context(), p, changed, m.Compatibility, fixtureDamagePin()) == nil {
		t.Fatal("changed command")
	}
	changedProfile := p
	changedProfile.GID++
	if verifyPreparedDamageTarget(t.Context(), changedProfile, cmd, m.Compatibility, fixtureDamagePin()) == nil {
		t.Fatal("changed profile")
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := verifyPreparedDamageTarget(cancelled, p, cmd, m.Compatibility, fixtureDamagePin()); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled verification", err)
	}
	journal := filepath.Join(p.Workspace, damageAllocationJournal)
	jail := filepath.Join(p.Workspace, filepath.Join(coldDiskComponents(id)...))
	held := filepath.Join(dest, "held")
	move := func(from, to string) {
		t.Helper()
		if err := os.Rename(from, to); err != nil {
			t.Fatal(err)
		}
	}
	prepared := filepath.Join(journal, "prepared.json")
	move(prepared, held)
	check(false)
	checkDamageChild(t, p.Workspace, cmd, false)
	if _, err := os.Lstat(prepared); !os.IsNotExist(err) {
		t.Fatal("reconstructed missing marker", err)
	}
	move(held, prepared)
	for _, name := range []string{filepath.Join(journal, "launch.json"), filepath.Join(jail, "unexpected"), filepath.Join(p.Workspace, "foreign")} {
		if err := os.WriteFile(name, []byte("{}"), 0600); err != nil {
			t.Fatal(err)
		}
		check(false)
		if err := os.Remove(name); err != nil {
			t.Fatal(err)
		}
	}
	check(true)
	replaceFile := func(name string) {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		move(name, held)
		if err = os.WriteFile(name, raw, 0600); err != nil {
			t.Fatal(err)
		}
		if filepath.Dir(name) == jail {
			if err = os.Chown(name, int(p.UID), int(p.GID)); err != nil {
				t.Fatal(err)
			}
		}
		check(false)
		move(held, name)
	}
	replaceFile(filepath.Join(jail, checkpoint.DataFileName))
	check(true)
	switch kind {
	case "checkpoint":
		replaceFile(filepath.Join(journal, "directories.json"))
	case "legacy":
		replaceFile(filepath.Join(journal, "root.ext4.created.json"))
	case "owner_incident":
		changeIntegrityByte(t, filepath.Join(jail, checkpoint.RootFileName))
		check(false)
	default:
		t.Fatal("unknown recovery fixture")
	}
}

func checkDamageChild(t *testing.T, workspace string, cmd CheckpointDamageRecoveryCommand, want bool) {
	t.Helper()
	raw, err := json.Marshal(cmd)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestDamagePreparedReaderChild$", "-test.v")
	child.Env = append(os.Environ(), "SHAPEBOX_DAMAGE_READER_WORKSPACE="+workspace)
	child.Stdin = bytes.NewReader(raw)
	out, err := child.CombinedOutput()
	result := "damage-target-held"
	if want {
		result = "damage-target-verified"
	}
	if err != nil || !bytes.Contains(out, []byte(result)) {
		t.Fatalf("fresh reader: %v %s", err, out)
	}
}

// The child receives only the candidate command and the fixture directory.
// It cannot rely on any parent descriptors or the allocator's memory.
func TestDamagePreparedReaderChild(t *testing.T) {
	workspace := os.Getenv("SHAPEBOX_DAMAGE_READER_WORKSPACE")
	if workspace == "" {
		return
	}
	var cmd CheckpointDamageRecoveryCommand
	if err := json.NewDecoder(os.Stdin).Decode(&cmd); err != nil || !cmd.Valid() {
		t.Fatal("child command", err)
	}
	m := cmd.Candidate.Fence.Command.Resume().Manifest
	shape := m.Resources
	p := Profile{Workspace: workspace, UID: 61011, GID: 61012, RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256()}
	if err := verifyPreparedDamageTarget(t.Context(), p, cmd, m.Compatibility, fixtureDamagePin()); err != nil {
		if !errors.Is(err, ErrRecoveryRequired) {
			t.Fatal(err)
		}
		t.Log("damage-target-held")
		return
	}
	t.Log("damage-target-verified")
}

func checkDamageSuccessor(t *testing.T, f *PersistentFleet, cmd CheckpointDamageRecoveryCommand) {
	entries, err := f.entries()
	if err != nil {
		t.Fatal(err)
	}
	next, err := f.planDamageSuccessor(nil, entries, cmd)
	resume := cmd.Candidate.Fence.Command.Resume()
	start := resume.Manifest.Source.StartOperationID
	id := cmd.Candidate.Identity.OperationID
	if err != nil || !f.validRouteRecord(next, id) || next.Owner != id || next.CommandSHA256 != cmd.SHA256() ||
		next.RestoreManifestSHA256 != "" || next.RuntimeUID != entries[start].RuntimeUID+1 ||
		next.NetworkMode != resume.Manifest.Source.NetworkMode || next.RuntimeProfile == nil || *next.RuntimeProfile != resume.Manifest.Resources {
		t.Fatal("incorrect successor", err)
	}
	refuse := func() {
		t.Helper()
		if _, err := f.planDamageSuccessor(nil, entries, cmd); err == nil {
			t.Fatal("accepted inconsistent fleet")
		}
	}
	entries[id] = next
	refuse()
	delete(entries, id)
	alias := entries[resume.Identity.OperationID]
	delete(entries, alias.OperationID)
	refuse()
	entries[alias.OperationID] = alias
	bad := alias
	bad.CommandSHA256 = cmd.SHA256()
	entries[alias.OperationID] = bad
	refuse()
	entries[alias.OperationID] = alias
	prior := entries[start]
	prior.CommandSHA256 = cmd.SHA256()
	entries[start] = prior
	entries[alias.OperationID] = warmResumeRoute(prior, resume)
	refuse()
	last := strings.Repeat("ed", 16)
	next.Owner = last
	next.OperationID = last
	next.RuntimeUID = f.limits.UIDBase + 1023
	next.RuntimeGID = f.limits.GIDBase + 1023
	fresh, err := f.entries()
	if err != nil {
		t.Fatal(err)
	}
	entries = fresh
	entries[last] = next
	refuse()
}

func checkDamageClaim(t *testing.T, f damageFenceFixture, cmd CheckpointDamageRecoveryCommand, trust func() damageGrantTrust, grant damageGrantRequest, kind string) {
	missing := strings.HasSuffix(kind, "missing_manifest")
	ctx := t.Context()
	entries, err := f.fleet.entries()
	if err != nil {
		t.Fatal(err)
	}
	p := f.fleet.ownerProfile(entries[f.resume.Manifest.Source.StartOperationID])
	read := func() (checkpointProjection, error) { return readCheckpointDamageProjection(ctx, p, f.resume) }
	before, err := read()
	if err != nil || before.damageClaim != nil {
		t.Fatal("before claim", err)
	}
	shape := f.resume.Manifest.Resources
	if missing && (before.damaged != f.resume.Manifest.Source.SuspendOperationID || before.diskMiB != 3*(shape.MemoryMiB+shape.DiskMiB+64)) {
		t.Fatal("missing capture hold", before.diskMiB)
	}
	if mode, e := f.fleet.damageDisposition(ctx, cmd); e != nil || mode != damagePrepare {
		t.Fatal("fresh disposition", mode, e)
	}
	perform := func(c CheckpointDamageRecoveryCommand, request damageGrantRequest) error {
		return f.fleet.claimDamageSuccessor(ctx, c, f.sameBoot, trust, request, nil)
	}
	t.Run("fleet_slots", func(t *testing.T) {
		if !damageFleetRoom(2046) || damageFleetRoom(2047) || damageFleetRoom(2048) {
			t.Fatal("workspace and route need two slots")
		}
	})
	t.Run("busy_fleet", func(t *testing.T) {
		f.fleet.mu.Lock()
		defer f.fleet.mu.Unlock()
		if err := f.fleet.withDamageFleetLock(func() error { t.Fatal("entered busy fleet"); return nil }); !errors.Is(err, ErrBusy) {
			t.Fatal("contention", err)
		}
	})
	// A route-only peer already consumes a slot. Allocate it after the
	// source without caching a manager for the held source.
	peer := strings.Repeat("da", 16)
	f.fleet.managers[f.owner] = &PersistentManager{ctx: ctx, p: p}
	fleetTestRoute(t, f.fleet, peer, peer)
	delete(f.fleet.managers, f.owner)
	entries, err = f.fleet.entries()
	if err != nil {
		t.Fatal(err)
	}
	t.Run("unrelated_journal", func(t *testing.T) {
		if err := os.Chmod(f.journal(), 0755); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if e := os.Chmod(f.journal(), 0700); e != nil {
				t.Fatal(e)
			}
		}()
		routes, e := f.fleet.entries()
		if e != nil || routes[peer].Owner != peer {
			t.Fatal("peer lookup", e)
		}
		if _, e = f.fleet.routeIdentityAt(nil, routes, peer); e == nil {
			t.Fatal("writer ignored damaged journal")
		}
		if _, e = f.fleet.damageDisposition(ctx, cmd); e == nil {
			t.Fatal("dispatcher ignored damaged journal")
		}
	})
	checkDamageCapacity(t, f, peer, missing, func(call context.Context) error {
		return f.fleet.claimDamageSuccessor(call, cmd, f.sameBoot, trust, grant, nil)
	}, read)
	// Reopen without any in-memory claim state or live successor route.
	if mode, e := f.fleet.damageDisposition(ctx, cmd); e != nil || mode != damageInspectClaim {
		t.Fatal("sealed reservation", mode, e)
	}
	substitute := cmd
	substitute.MachineCommandSHA256 = strings.Repeat("b", 64)
	if _, e := f.fleet.damageDisposition(ctx, substitute); e == nil {
		t.Fatal("substituted claim accepted")
	}
	after, err := read()
	if err != nil || after.damageClaim == nil || !after.active || after.damageClaim.Command.SHA256() != cmd.SHA256() ||
		after.diskMiB != before.diskMiB+shape.DiskBudgetMiB() || after.damaged != before.damaged {
		t.Fatal("claim accounting", err, after.diskMiB)
	}
	t.Run("fleet_accounting", func(t *testing.T) {
		f.fleet.managers[f.owner] = &PersistentManager{ctx: t.Context(), p: p}
		defer delete(f.fleet.managers, f.owner)
		active, retained, usage, e := f.fleet.resourceUsage(entries)
		want := fleetResources{2, 1536, 3456}
		if missing {
			want = fleetResources{3, 2304, 4032}
		}
		if e != nil || active != want.VCPUs || retained != 3 || usage != want {
			t.Fatal("held accounting", active, retained, usage, want, e)
		}
		if _, ok := f.fleet.managers[after.damageClaim.Target.Owner]; ok {
			t.Fatal("created target manager")
		}
		// An unresolved reservation cannot coexist with a live identity.
		target := after.damageClaim.Target
		entries[target.Owner] = target
		defer delete(entries, target.Owner)
		var reservations damageReservationsUsage
		if !errors.Is(reservations.add(entries, target), ErrRecoveryRequired) {
			t.Fatal("target collision")
		}
	})
	t.Run("startup_result", func(t *testing.T) { checkDamageStartupResult(t, f.fleet, *after.damageClaim) })
	t.Run("reopened_fleet", func(t *testing.T) {
		fresh := &PersistentFleet{p: f.fleet.p, limits: f.fleet.limits, dir: f.fleet.dir, ctx: t.Context(), managers: map[string]*PersistentManager{}}
		target := after.damageClaim.Target
		if _, e := fresh.StartProfile(t.Context(), target.OperationID, target.CommandSHA256, target.NetworkMode, target.RuntimeProfile); !errors.Is(e, ErrProfileConflict) {
			t.Fatal("ordinary start adopted reservation", e)
		}
		fresh.mu.Lock()
		defer fresh.mu.Unlock()
		dir, e := fresh.pinFleet()
		if e != nil {
			t.Fatal(e)
		}
		defer dir.Close()
		live, e := fresh.entriesAt(dir)
		if e != nil {
			t.Fatal(e)
		}
		if _, ok := live[target.OperationID]; ok {
			t.Fatal("published as a live route")
		}
		another := strings.Repeat("ec", 16)
		uid, e := fresh.routeIdentityAt(dir, live, another)
		if e != nil || uid != target.RuntimeUID+1 {
			t.Fatal("reserved UID reused", uid, e)
		}
		clash := target
		clash.Owner = another
		clash.OperationID = another
		live[another] = clash
		if _, e = fresh.routeIdentityAt(dir, live, another); !errors.Is(e, ErrRecoveryRequired) {
			t.Fatal("UID conflict", e)
		}
		delete(live, another)
		clash = target
		clash.RuntimeUID++
		clash.RuntimeGID++
		live[target.OperationID] = clash
		if _, e = fresh.routeIdentityAt(dir, live, another); !errors.Is(e, ErrRecoveryRequired) {
			t.Fatal("operation conflict", e)
		}
	})
	if _, err = readCheckpointProjection(ctx, p); err == nil {
		t.Fatal("legacy projection admitted a claim")
	}
	strict, err := readCheckpointAccountingProjection(ctx, p)
	if missing && err == nil || !missing && (err != nil || strict.diskMiB != after.diskMiB || !strict.active) {
		t.Fatal("strict accounting", err)
	}
	other := cmd
	other.Candidate.Identity.OperationID = strings.Repeat("ec", 16)
	if !other.Valid() {
		t.Fatal("invalid alternate fixture")
	}
	for _, attempt := range []CheckpointDamageRecoveryCommand{cmd, other} {
		requested := false
		err = perform(attempt, func(context.Context, string, string) (executiongrant.Grant, error) {
			requested = true
			return executiongrant.Grant{}, ErrInvalid
		})
		if err == nil || requested {
			t.Fatal("duplicate claim reached signer", err)
		}
	}
	id := f.resume.Identity.OperationID
	t.Run("prepared_fleet", func(t *testing.T) {
		journal, err := os.Open(f.journal())
		if err != nil {
			t.Fatal(err)
		}
		defer journal.Close()
		_, pin, err := readDamageRecord(journal, id+damageClaimSuffix)
		if err != nil {
			t.Fatal(err)
		}
		if err := verifyPreparedDamageTarget(t.Context(), f.fleet.ownerProfile(after.damageClaim.Target), cmd, f.resume.Manifest.Compatibility, pin); err != nil {
			t.Fatal("prepared fleet target", err)
		}
	})
	if strings.HasPrefix(kind, "launch") {
		checkDamageHandoff(t, f, peer, cmd, trust, grant, f.fleet.ownerProfile(after.damageClaim.Target), kind)
		now, e := read()
		if e != nil || !now.active || now.diskMiB != after.diskMiB || now.damageClaim == nil || snapshotHash(*now.damageClaim) != snapshotHash(*after.damageClaim) {
			t.Fatal("launch released hold", e)
		}
		return
	}
	t.Run("prepared_handoff", func(t *testing.T) {
		checkDamageHandoff(t, f, peer, cmd, trust, grant, f.fleet.ownerProfile(after.damageClaim.Target), "")
	})
	// Only mutate disposable fixture records after proving the intact hold.
	claimPath := filepath.Join(f.journal(), id+damageClaimSuffix)
	saved, err := os.ReadFile(claimPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("restart_lookup", func(t *testing.T) {
		ctx := t.Context()
		fresh := func() *PersistentFleet {
			return &PersistentFleet{p: f.fleet.p, limits: f.fleet.limits, dir: f.fleet.dir, ctx: ctx, managers: map[string]*PersistentManager{}}
		}
		before := strictDamageTree(t, f.root)
		if e := fresh().lookupPreparedDamage(ctx, cmd, f.sameBoot); e != nil {
			t.Fatal("lookup", e)
		}
		other := cmd
		other.MachineCommandSHA256 = strings.Repeat("b", 64)
		if !other.Valid() || fresh().lookupPreparedDamage(ctx, other, f.sameBoot) == nil {
			t.Fatal("different command")
		}
		if e := fresh().lookupPreparedDamage(ctx, cmd, func(context.Context, Profile) (checkpoint.Compatibility, error) {
			c := f.resume.Manifest.Compatibility
			c.HostBootID = "fedcba98-7654-3210-fedc-ba9876543210"
			return c, nil
		}); !errors.Is(e, ErrRecoveryRequired) {
			t.Fatal("different boot", e)
		}
		stop, cancel := context.WithCancel(ctx)
		cancel()
		if e := fresh().lookupPreparedDamage(stop, cmd, f.sameBoot); !errors.Is(e, context.Canceled) {
			t.Fatal("canceled", e)
		}
		after := strictDamageTree(t, f.root)
		if len(before) != len(after) {
			t.Fatal("lookup changed file count")
		}
		for i := range before {
			if before[i] != after[i] && !strings.HasSuffix(before[i].path, ".lock") {
				t.Fatal("lookup changed", before[i].path)
			}
		}
		changed := false
		e := fresh().lookupPreparedDamage(ctx, cmd, func(call context.Context, p Profile) (checkpoint.Compatibility, error) {
			if e := os.WriteFile(claimPath+".new", saved, 0600); e != nil {
				t.Fatal(e)
			}
			if e := os.Rename(claimPath+".new", claimPath); e != nil {
				t.Fatal(e)
			}
			changed = true
			return f.sameBoot(call, p)
		})
		if !changed || !errors.Is(e, ErrRecoveryRequired) {
			t.Fatal("claim changed during verification", e)
		}
		if e = fresh().lookupPreparedDamage(ctx, cmd, f.sameBoot); !errors.Is(e, ErrRecoveryRequired) {
			t.Fatal("accepted replaced claim after restart", e)
		}
	})
	refuseIdentity := func() {
		t.Helper()
		f.fleet.mu.Lock()
		defer f.fleet.mu.Unlock()
		if _, e := f.fleet.routeIdentityAt(nil, entries, strings.Repeat("ec", 16)); !errors.Is(e, ErrRecoveryRequired) {
			t.Fatal("invalid reservation admitted", e)
		}
	}
	writeFixture := func(v any) {
		t.Helper()
		raw, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(claimPath, raw, 0600); e != nil {
			t.Fatal(e)
		}
		if _, e = read(); e == nil {
			t.Fatal("accepted substituted claim")
		}
		refuseIdentity()
	}
	changed := *after.damageClaim
	changed.Target.RuntimeGID++
	writeFixture(changed)
	changed = *after.damageClaim
	candidate := &changed.Command.Candidate
	candidate.Fence.CompletedAt = candidate.Fence.CompletedAt.Add(time.Nanosecond)
	candidate.IssuedAt = candidate.Fence.CompletedAt
	candidate.FenceSHA256 = candidate.Fence.SHA256()
	changed.Target.CommandSHA256 = changed.Command.SHA256()
	changed.TargetSHA256 = snapshotHash(changed.Target)
	if !changed.valid() {
		t.Fatal("invalid alternate fence fixture")
	}
	writeFixture(changed)
	if err = os.WriteFile(claimPath, saved, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = read(); err != nil {
		t.Fatal("restored claim", err)
	}
	if err = os.Remove(filepath.Join(f.journal(), id+checkpointDamageFenceSuffix)); err != nil {
		t.Fatal(err)
	}
	if _, err = read(); err == nil || checkpointResumeFence(f.journal(), id) == nil {
		t.Fatal("orphaned claim allowed resume")
	}
	refuseIdentity()
}

// Exact fixture totals: the reserved peer, retained source and successor
// each cost 768 MiB disk. A checkpoint unit is 576 MiB. Missing metadata
// holds a third unit and the source compute slot as well.
func checkDamageCapacity(t *testing.T, f damageFenceFixture, peer string, missing bool, attempt func(context.Context) error, read func() (checkpointProjection, error)) {
	fleet := f.fleet
	exact := fleet.limits
	exact.VCPUs, exact.MemoryMiB, exact.DiskMiB = 2, 1536, 3456
	if missing {
		exact.VCPUs, exact.MemoryMiB, exact.DiskMiB = 3, 2304, 4032
	}
	fleet.limits = exact
	calls := 0
	var hostErr error
	var cancelAtHost context.CancelFunc
	fleet.qualification = &qualificationLane{
		done: make(chan struct{}), reserve: QualificationReserve{VCPUs: 1, MemoryMiB: 768, DiskMiB: 768},
		capacity: func(workspace string, memory, disk int64) error {
			calls++
			if workspace != f.root || memory != (exact.MemoryMiB+768)/768 || disk != (exact.DiskMiB+768+767)/768 {
				t.Errorf("wrong host demand %d %d", memory, disk)
			}
			if cancelAtHost != nil {
				cancelAtHost()
			}
			return hostErr
		},
	}
	t.Run("capacity", func(t *testing.T) {
		call := t.Context()
		refuse := func(label string, want error) {
			t.Helper()
			if err := attempt(call); !errors.Is(err, want) {
				t.Fatal(label, err)
			}
			if g, err := read(); err != nil || g.damageClaim != nil {
				t.Fatal("claim after refusal", label, err)
			}
		}
		// A surviving source record also blocks a new allocation if
		// the old target and claim are both missing.
		witness := filepath.Join(filepath.Dir(f.journal()), damageWitnessName)
		if e := os.WriteFile(witness, nil, 0600); e != nil {
			t.Fatal(e)
		}
		refuse("orphaned startup witness", ErrRecoveryRequired)
		entries, e := fleet.entries()
		if e != nil {
			t.Fatal(e)
		}
		if _, e = fleet.routeIdentityAt(nil, entries, strings.Repeat("a", 32)); !errors.Is(e, ErrRecoveryRequired) {
			t.Fatal("released missing claim", e)
		}
		if e = os.Remove(witness); e != nil {
			t.Fatal(e)
		}
		fleet.checkpointActivities[peer] = &fleetCheckpointActivity{}
		refuse("busy peer", ErrBusy)
		delete(fleet.checkpointActivities, peer)
		for label, field := range map[string]*int64{"cpu": &fleet.limits.VCPUs, "memory": &fleet.limits.MemoryMiB, "disk": &fleet.limits.DiskMiB} {
			*field--
			if !fleet.limits.Valid() {
				t.Fatal("invalid limit", label)
			}
			refuse(label, ErrBusy)
			*field++
		}
		fleet.ancestorMemory = func() (ancestorMemory, error) {
			return ancestorMemory{Persistent: (uint64(exact.MemoryMiB) << 20) - 1, Smoke: 1 << 40, Helper: 1 << 40, System: 1 << 40}, nil
		}
		refuse("ancestor", ErrAncestorCapacity)
		fleet.ancestorMemory = nil
		if calls != 0 {
			t.Fatal("host checked before fleet or ancestor refusal")
		}
		hostErr = ErrBusy
		refuse("host", ErrBusy)
		if calls != 1 {
			t.Fatal("host refusal missing")
		}
		hostErr = nil
		canceled, cancel := context.WithCancel(call)
		defer cancel()
		call = canceled
		cancelAtHost = cancel
		refuse("canceled at host", context.Canceled)
		cancelAtHost = nil
		if calls != 2 {
			t.Fatal("cancellation missed capacity check")
		}
	})
	if t.Failed() {
		t.FailNow()
	}
	// The parent must create the claim even when only a later child is selected.
	calls = 0
	if err := attempt(t.Context()); err != nil || calls != 1 {
		t.Fatal("exact capacity", err, calls)
	}
}

func checkDamageInterruption(t *testing.T, f damageFenceFixture, cmd CheckpointDamageRecoveryCommand, trust func() damageGrantTrust, grant damageGrantRequest, kind string) {
	ctx := t.Context()
	fleet := f.fleet
	fleet.qualification = &qualificationLane{done: make(chan struct{}), reserve: QualificationReserve{VCPUs: 1, MemoryMiB: 768, DiskMiB: 768}, capacity: func(string, int64, int64) error { return nil }}
	id := cmd.Candidate.Identity.OperationID
	target := filepath.Join(fleet.dir, id)
	claimPath := filepath.Join(f.journal(), f.resume.Identity.OperationID+damageClaimSuffix)
	interrupted := errors.New("fixture interruption")
	requests := 0
	sign := func(call context.Context, id, hash string) (executiongrant.Grant, error) {
		requests++
		return grant(call, id, hash)
	}
	reached := false
	err := fleet.claimDamageSuccessor(ctx, cmd, f.sameBoot, trust, sign, func(stage string) error {
		if kind == "after_claim" && stage == "claim" {
			reached = true
			return interrupted
		}
		if stage != "workspace" {
			return nil
		}
		reached = true
		if kind == "replace_claim" {
			raw, e := os.ReadFile(claimPath)
			if e != nil {
				return e
			}
			if e = os.WriteFile(claimPath+".new", raw, 0600); e != nil {
				return e
			}
			return os.Rename(claimPath+".new", claimPath)
		}
		return interrupted
	})
	want := interrupted
	if kind == "replace_claim" {
		want = ErrRecoveryRequired
	}
	if !reached || !errors.Is(err, want) || requests != 1 {
		t.Fatal("interruption", err, reached, requests)
	}
	if kind == "after_claim" {
		if _, e := os.Lstat(target); !os.IsNotExist(e) {
			t.Fatal("workspace before handoff", e)
		}
	} else if files, e := os.ReadDir(target); e != nil || len(files) != 0 {
		t.Fatal("adopted or cloned partial workspace", e)
	}
	raw, err := os.ReadFile(claimPath)
	var claim damageRecoveryClaim
	if err != nil || decode(raw, &claim) != nil || !claim.valid() {
		t.Fatal("lost claim", err)
	}
	fresh := &PersistentFleet{p: fleet.p, limits: fleet.limits, dir: fleet.dir, ctx: ctx, managers: map[string]*PersistentManager{}}
	routes, err := fresh.entries()
	if err != nil {
		t.Fatal("read held fleet", err)
	}
	if _, ok := routes[id]; ok {
		t.Fatal("published held target")
	}
	snap := func() (string, string, string) { v := trust(); return v.public, v.node, v.generation }
	if mode, e := fresh.damageDisposition(ctx, cmd); e != nil || mode != damageInspectClaim {
		t.Fatal("lost partial reservation", mode, e)
	}
	if got, e := fresh.RecoverDamage(ctx, cmd, snap, sign, sign); e == nil || got.Version != 0 || requests != 1 {
		t.Fatal("interrupted dispatch requested grant", e, requests)
	}
	if e := fresh.lookupPreparedDamage(ctx, cmd, f.sameBoot); e == nil {
		t.Fatal("verified interrupted target")
	}
	if e := fresh.claimDamageSuccessor(ctx, cmd, f.sameBoot, trust, sign, nil); e == nil || requests != 1 {
		t.Fatal("retried held claim", e, requests)
	}
	if _, e := fresh.StartProfile(ctx, id, claim.Target.CommandSHA256, claim.Target.NetworkMode, claim.Target.RuntimeProfile); !errors.Is(e, ErrProfileConflict) {
		t.Fatal("ordinary adoption", e)
	}
	if kind == "fake_route" {
		if err = writeExclusive(fleet.dir, id+".json", claim.Target); err != nil {
			t.Fatal(err)
		}
		if _, e := fresh.StartProfile(ctx, id, claim.Target.CommandSHA256, claim.Target.NetworkMode, claim.Target.RuntimeProfile); !errors.Is(e, ErrRecoveryRequired) {
			t.Fatal("started colliding route", e)
		}
		fresh.mu.Lock()
		defer fresh.mu.Unlock()
		if _, _, e := fresh.lookup(id); !errors.Is(e, ErrRecoveryRequired) || fresh.managers[id] != nil {
			t.Fatal("built manager for empty held target", e)
		}
	} else if kind == "after_workspace" {
		if err = os.Mkdir(filepath.Join(target, "persistent"), 0700); err != nil {
			t.Fatal(err)
		}
		if _, e := fresh.entries(); !errors.Is(e, ErrRecoveryRequired) {
			t.Fatal("accepted unexpected family", e)
		}
	}
}

// This fixture reaches the final contained spawn guard with the actual
// disks, fleet reservations and grant. It never starts a process.
func checkStagedDamageHandoff(t *testing.T, action context.Context, f damageFenceFixture, cmd CheckpointDamageRecoveryCommand, p Profile, check func(context.Context) error) error {
	t.Helper()
	id := cmd.Candidate.Identity.OperationID
	stage, err := newDamageStage(p, id)
	if err != nil {
		t.Fatal(err)
	}
	defer stage.close()
	// The inventory profile uses a placeholder image path. Its original
	// work and jail files contain the exact bytes with the pinned digests.
	sourceID := f.resume.Manifest.Source.StartOperationID
	source := filepath.Join(f.root, "fleet", f.owner, "persistent-disks", sourceID)
	work := filepath.Join(p.Workspace, "persistent-disks", id)
	copyCtx := stage.copyContext(action)
	copyFile := func(a Artifact, src, dst string, mode os.FileMode, uid, gid uint32) {
		t.Helper()
		// Resolve the placeholder only in this test's input table. The
		// profile, destination and digest remain bound to the claim.
		stage.files[dst].artifact.Path = src
		a.Path = src
		if err := copyPinned(copyCtx, a, dst, mode, uid, gid); err != nil {
			t.Fatal("staging", dst, err)
		}
	}
	copyFile(p.Firecracker, filepath.Join(source, "firecracker"), filepath.Join(work, "firecracker"), 0555, 0, 0)
	copyFile(p.Jailer, filepath.Join(source, "jailer"), filepath.Join(work, "jailer"), 0555, 0, 0)
	for _, item := range bootArtifacts(p) {
		if item.name == "vmlinux" || item.name == "initrd" {
			src := filepath.Join(source, "jails", "firecracker", sourceID, "root", item.name)
			dst := filepath.Join(work, "jails", "firecracker", id, "root", item.name)
			copyFile(item.a, src, dst, 0600, p.UID, p.GID)
		}
	}

	_, o := ownershipFixture(t)
	o.CommandSHA256 = cmd.SHA256()
	o.BootID = f.resume.Manifest.Compatibility.HostBootID
	o.PreparedAtUTC = time.Now().UTC()
	session, c := damageStageSession(t, stage, o)
	var escaped context.Context
	called := false
	err = session.guardDamageSpawn(c, stage, func(ctx context.Context) error {
		called = true
		escaped = context.WithoutCancel(ctx)
		if err := check(action); err == nil {
			t.Fatal("ordinary check admitted a staged target")
		}
		if err := check(ctx); err != nil {
			t.Fatal("staged capacity", err)
		}
		f.fleet.limits.DiskMiB--
		err := check(ctx)
		f.fleet.limits.DiskMiB++
		if !errors.Is(err, ErrBusy) {
			t.Fatal("staged disk limit", err)
		}
		return check(ctx)
	})(action)
	if !called || err != nil || session.unspawned {
		t.Fatalf("staged guard called=%v unspawned=%v err=%v", called, session.unspawned, err)
	}
	if err := check(escaped); err == nil {
		t.Fatal("staged authorization escaped its callback")
	}
	return nil
}

func checkDamageHandoff(t *testing.T, f damageFenceFixture, peer string, cmd CheckpointDamageRecoveryCommand, trust func() damageGrantTrust, grant damageGrantRequest, target Profile, kind string) {
	ctx := t.Context()
	boot := strings.HasPrefix(kind, "launch_boot")
	staged := boot || strings.HasPrefix(kind, "launch_staged")
	fleet := f.fleet
	var child damageBootFixtureChild
	fault := errors.New("interrupted launch")
	if boot {
		fleet.ctx, fleet.cancel = context.WithCancel(ctx)
		defer fleet.cancel()
		// fleetTestRoute supplies a route-only peer without lifecycle
		// goroutines. Give it the same cancellation path as a real manager.
		for _, peer := range fleet.managers {
			if peer.cancel == nil {
				peer.ctx, peer.cancel = context.WithCancel(fleet.ctx)
				peer.done = make(chan struct{})
				go peer.closeOnCancel()
			}
		}
	}
	root, err := os.Open(target.Workspace)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	var calls, uses int
	revoked := false
	live := func() damageGrantTrust {
		v := trust()
		if revoked {
			v.generation = ""
		}
		return v
	}
	var during func()
	var borrowed *os.File
	launchPath := filepath.Join(target.Workspace, damageAllocationJournal, "launch.json")
	h := &preparedDamageHandoff{trust: live, request: func(call context.Context, id, hash string) (executiongrant.Grant, error) {
		calls++
		g, err := grant(call, id, hash)
		if err != nil {
			t.Fatal(err)
		}
		if during != nil {
			during()
		}
		return g, nil
	}, use: func(action context.Context, launch *damageLaunch) error {
		p, workspace, jail, pins, check := launch.p, launch.root, launch.jail, launch.pins, launch.check
		uses++
		borrowed = pins[0].file
		raw, e := os.ReadFile(launchPath)
		var intent damageLaunchIntent
		if e != nil || decode(raw, &intent) != nil || intent.Version != 1 || intent.OperationID != cmd.Candidate.Identity.OperationID || intent.CommandSHA256 != cmd.SHA256() || intent.ProfileSHA256 != profileHash(target) || intent.HostBootID != f.resume.Manifest.Compatibility.HostBootID || !intent.Prepared.valid() || !intent.ExpiresAt.After(intent.IssuedAt) {
			t.Fatal("unbound launch", e)
		}
		if kind == "launch" {
			if err := launch.intact(8); err != nil {
				t.Fatal("original launch records", err)
			}
			// A genuine pin for another file must not replace a required receipt.
			intentPin := launch.records["intent.json"]
			delete(launch.records, "intent.json")
			launch.records["prepared.json"] = launch.prepared
			if !errors.Is(launch.intact(8), ErrRecoveryRequired) {
				t.Fatal("accepted substituted launch receipt")
			}
			delete(launch.records, "prepared.json")
			launch.records["intent.json"] = intentPin
		}
		if kind == "launch_replaced" {
			if e = os.WriteFile(launchPath+".new", raw, 0600); e != nil {
				t.Fatal(e)
			}
			if e = os.Rename(launchPath+".new", launchPath); e != nil {
				t.Fatal(e)
			}
			return check(action)
		}
		if _, ok := action.Deadline(); !ok || profileHash(p) != profileHash(target) || !sameColdDirectory(int(workspace.Fd()), int(root.Fd())) || !pins[0].current(jail) || !pins[1].current(jail) {
			t.Fatal("unbound handoff")
		}
		if lock, e := persistentLockAt(root); !errors.Is(e, ErrBusy) {
			if lock != nil {
				lock.Close()
			}
			t.Fatal("unlocked target", e)
		}
		if err := check(action); err != nil {
			t.Fatal("live recheck", err)
		}
		revoked = true
		if check(action) == nil {
			t.Fatal("revocation ignored")
		}
		revoked = false
		if err := check(action); err != nil || !staged {
			return err
		}
		if boot {
			return checkDamageBoot(t, action, f, cmd, launch, &child, kind, fault)
		}
		return checkStagedDamageHandoff(t, action, f, cmd, p, check)
	}}
	run := func(call context.Context, change func(), want error, n int) {
		t.Helper()
		calls, uses, during = 0, 0, change
		e := fleet.inspectPreparedDamage(call, cmd, f.sameBoot, h)
		if !errors.Is(e, want) || calls != n || uses != 0 {
			t.Fatal("handoff refusal", e, want, calls, uses)
		}
	}
	if kind != "" {
		call, cancel := context.WithCancel(ctx)
		defer cancel()
		armed, completed, witnessed := false, false, false
		func() {
			prior := durableHook
			defer func() { durableHook = prior }()
			durableHook = func(op durableOp) error {
				if !op.Done || op.Err != nil {
					return nil
				}
				if op.Kind == "fsync" && op.Label == "exclusive:launch.json" {
					armed = true
					if kind == "launch_file" {
						return fault
					}
				}
				if armed && op.Kind == "fsync" && op.Label == "exclusive:completed.json" {
					completed = true
					switch kind {
					case "launch_boot_sync":
						return fault
					case "launch_boot_afterstamp":
						cancel()
					}
				}
				if completed && op.Kind == "fsync" && op.Label == "exclusive:bound.json" {
					switch kind {
					case "launch_boot_bound_sync":
						return fault
					case "launch_boot_missing_started", "launch_boot_replaced_started":
						path := filepath.Join(target.Workspace, persistentJournalName, cmd.Candidate.Identity.OperationID+".started.json")
						raw, e := os.ReadFile(path)
						if e != nil {
							t.Fatal(e)
						}
						if e = os.Rename(path, path+".old"); e != nil {
							t.Fatal(e)
						}
						if kind == "launch_boot_replaced_started" {
							if e = os.WriteFile(path, raw, 0600); e != nil {
								t.Fatal(e)
							}
						}
						if e = os.Remove(path + ".old"); e != nil {
							t.Fatal(e)
						}
					}
				}
				if completed && op.Kind == "fsync" && op.Label == "exclusive:"+damageWitnessName {
					witnessed = true
					switch kind {
					case "launch_boot_source_sync":
						return fault
					case "launch_boot_source_binding", "launch_boot_source_disk":
						path := filepath.Join(target.Workspace, damageAllocationJournal, "bound.json")
						if kind == "launch_boot_source_disk" {
							path = filepath.Join(target.Workspace, filepath.Join(coldDiskComponents(cmd.Candidate.Identity.OperationID)...), checkpoint.DataFileName)
						}
						if e := os.Rename(path, path+".held"); e != nil {
							t.Fatal(e)
						}
						if kind == "launch_boot_source_binding" {
							data, e := os.ReadFile(path + ".held")
							if e != nil {
								t.Fatal(e)
							}
							if e = os.WriteFile(path, data, 0600); e != nil {
								t.Fatal(e)
							}
							if e = os.Remove(path + ".held"); e != nil {
								t.Fatal(e)
							}
						}
					}
				}
				if witnessed && kind == "launch_boot_source_replaced" && op.Kind == "dirfsync" {
					path := filepath.Join(filepath.Dir(f.journal()), damageWitnessName)
					data, e := os.ReadFile(path)
					if e != nil {
						t.Fatal(e)
					}
					if e = os.WriteFile(path+".replacement", data, 0600); e != nil {
						t.Fatal(e)
					}
					if e = os.Rename(path+".replacement", path); e != nil {
						t.Fatal(e)
					}
				}
				if witnessed && kind == "launch_boot_source_dirsync" && op.Kind == "dirfsync" {
					return fault
				}
				if completed && kind == "launch_boot_dirsync" && op.Kind == "dirfsync" && op.Label == "dir:"+damageAllocationJournal {
					return fault
				}
				if armed && kind == "launch_directory" && op.Kind == "dirfsync" && op.Label == "dir:"+damageAllocationJournal {
					return fault
				}
				return nil
			}
			err = fleet.inspectPreparedDamage(call, cmd, f.sameBoot, h)
		}()
		if strings.HasPrefix(kind, "launch_boot_source_") && !witnessed {
			t.Fatal("missed source publication")
		}
		if kind == "launch_boot_afterstamp" && (!completed || !errors.Is(call.Err(), context.Canceled) || ctx.Err() != nil) {
			t.Fatal("completion barrier did not cancel just the active request")
		}
		wantUses := 1
		var want error
		switch kind {
		case "launch_file", "launch_directory":
			wantUses = 0
			want = fault
		case "launch_boot_source_replaced", "launch_boot_source_binding", "launch_boot_source_disk", "launch_boot_missing_started", "launch_boot_replaced_started", "launch_replaced", "launch_boot_invalid", "launch_boot_alloc", "launch_boot_executable", "launch_boot_containment":
			want = ErrRecoveryRequired
		case "launch_boot_source_sync", "launch_boot_source_dirsync", "launch_boot_bound_sync", "launch_boot_error", "launch_boot_sync", "launch_boot_dirsync":
			want = fault
		}
		if !armed || !errors.Is(err, want) || calls != 1 || uses != wantUses {
			t.Fatal("launch", kind, err, calls, uses, armed)
		}
		if borrowed != nil {
			if _, e := borrowed.Stat(); e == nil {
				t.Fatal("escaped pin")
			}
		}
		raw, e := os.ReadFile(launchPath)
		if e != nil || (len(raw) == 0) != (kind == "launch_file") {
			t.Fatal("lost launch boundary", e)
		}
		fresh := &PersistentFleet{p: fleet.p, limits: fleet.limits, dir: fleet.dir, ctx: ctx, managers: map[string]*PersistentManager{}, qualification: fleet.qualification}
		// Recreate the route-only peer for capacity accounting. The source
		// and recovery target must still be rediscovered from disk.
		if !staged {
			fresh.managers[peer] = &PersistentManager{ctx: ctx, p: fleet.managers[peer].p}
		}
		if e = fresh.lookupPreparedDamage(ctx, cmd, f.sameBoot); !errors.Is(e, ErrRecoveryRequired) {
			t.Fatal("lookup after intent", e)
		}
		if e = fresh.inspectPreparedDamage(ctx, cmd, f.sameBoot, h); !errors.Is(e, ErrRecoveryRequired) || calls != 1 || uses != wantUses {
			t.Fatal("retried launch", e, calls, uses)
		}
		routes, e := fresh.entries()
		if staged {
			if !errors.Is(e, ErrRecoveryRequired) || fresh.managers[cmd.Candidate.Identity.OperationID] != nil {
				t.Fatal("reopened staged target", e)
			}
		} else if e != nil {
			t.Fatal(e)
		}
		if _, ok := routes[cmd.Candidate.Identity.OperationID]; ok {
			t.Fatal("intent became a live route")
		}
		if now, e := os.ReadFile(launchPath); e != nil || !bytes.Equal(now, raw) {
			t.Fatal("changed launch evidence", e)
		}
		if boot {
			// The qualification lane in checkDamageCapacity is a synchronous
			// fixture, with no background worker to signal completion.
			close(fleet.qualification.done)
			checkHeldDamageReplay(t, f, cmd, kind, &child, fresh)
			checkDamageBootClose(t, fleet, root, &child)
		}
		return
	}
	lock, err := persistentLockAt(root)
	if err != nil {
		t.Fatal(err)
	}
	run(ctx, nil, ErrBusy, 0)
	lock.Close()
	witnessPath := filepath.Join(filepath.Dir(f.journal()), damageWitnessName)
	if e := os.WriteFile(witnessPath, nil, 0600); e != nil {
		t.Fatal(e)
	}
	run(ctx, nil, ErrRecoveryRequired, 0)
	if e := os.Remove(witnessPath); e != nil {
		t.Fatal(e)
	}
	run(ctx, func() { revoked = true }, executiongrant.ErrInvalid, 1)
	revoked = false
	canceled, cancel := context.WithCancel(ctx)
	defer cancel()
	run(canceled, cancel, context.Canceled, 1)
	run(ctx, func() { fleet.limits.DiskMiB-- }, ErrBusy, 1)
	fleet.limits.DiskMiB++
	// Even an unchanged disk inode and byte stream cannot hide a write
	// during the wait. Change only the timestamp on this fixture.
	jail := filepath.Join(target.Workspace, filepath.Join(coldDiskComponents(cmd.Candidate.Identity.OperationID)...))
	disk := filepath.Join(jail, checkpoint.DataFileName)
	st, err := os.Stat(disk)
	if err != nil {
		t.Fatal(err)
	}
	run(ctx, func() {
		later := st.ModTime().Add(time.Minute)
		if err := os.Chtimes(disk, later, later); err != nil {
			t.Fatal(err)
		}
	}, ErrRecoveryRequired, 1)
	marker := filepath.Join(target.Workspace, damageAllocationJournal, "prepared.json")
	raw, err := os.ReadFile(marker)
	if err != nil {
		t.Fatal(err)
	}
	run(ctx, func() {
		if err := os.WriteFile(marker+".new", raw, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(marker+".new", marker); err != nil {
			t.Fatal(err)
		}
	}, ErrRecoveryRequired, 1)
	if err = fleet.lookupPreparedDamage(ctx, cmd, f.sameBoot); err != nil {
		t.Fatal("fresh marker lookup", err)
	}
}

func TestDamageDispatchGrantPhase(t *testing.T) {
	for _, phase := range []string{"prepare", "boot"} {
		for _, signed := range []string{"", "prepare", "boot"} {
			g := executiongrant.Grant{}
			if signed != "" {
				g.Payload.DamageChallenge = signed + ":" + strings.Repeat("a", 32)
			}
			request := damagePhaseRequest(phase, func(context.Context, string, string) (executiongrant.Grant, error) { return g, nil })
			got, err := request(t.Context(), "op", "digest")
			if (err == nil) != (phase == signed) || err != nil && got != (executiongrant.Grant{}) {
				t.Fatal(phase, signed, err)
			}
		}
	}
}
