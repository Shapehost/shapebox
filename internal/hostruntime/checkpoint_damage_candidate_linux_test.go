//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
)

func TestCheckpointDamageCandidate(t *testing.T) {
	for _, kind := range []string{"checkpoint", "legacy", "owner_incident"} {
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
			trust := func() damageGrantTrust {
				return damageGrantTrust{signer.PublicKey(), f.resume.Manifest.Source.NodeID, next.NodeGenerationSHA256}
			}
			issue := func(scope string, at time.Time) damageGrantRequest {
				return func(call context.Context, id, hash string) (executiongrant.Grant, error) {
					if _, ok := call.Deadline(); !ok || id != next.OperationID || hash != recovery.SHA256() {
						t.Fatal("unbound grant request")
					}
					return signer.SignCheckpoint(scope, hash, trust().node, trust().generation, id, at, at.Add(executiongrant.CheckpointMaxLifetime))
				}
			}
			grant := func(call context.Context, id, hash string) (executiongrant.Grant, error) {
				return issue(executiongrant.CheckpointDamageRecoveryScope, time.Now().UTC())(call, id, hash)
			}
			dest := t.TempDir()
			used := false
			if err = f.fleet.withAuthorizedDamagePair(ctx, recovery, f.sameBoot, trust, grant, func(call context.Context, dir int, pins [2]coldDiskPin) error {
				if _, ok := call.Deadline(); !ok {
					t.Fatal("missing action deadline")
				}
				used = true
				return cloneDamageFixture(call, dir, pins, dest, c)
			}); err != nil || !used {
				t.Fatal("pinned fixture clone", err)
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
				}, func(context.Context, int, [2]coldDiskPin) error { consumed = true; return nil })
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
		})
	}
}

// Disposable files outside the owner tree. No command, journal, grant or
// production target workspace is fabricated by this test.
func cloneDamageFixture(ctx context.Context, dir int, pins [2]coldDiskPin, dest string, c CheckpointDamageCandidate) error {
	d, err := os.Open(dest)
	if err != nil {
		return err
	}
	defer d.Close()
	fd := int(d.Fd())
	target := Profile{UID: 61011, GID: 61012}
	m := c.Fence.Command.Resume().Manifest
	var copies [2]coldDiskPin
	for i, artifact := range []checkpoint.Artifact{m.Artifacts.Root, m.Artifacts.Data} {
		name := checkpoint.DamageObjectNames[i]
		file, e := os.OpenFile(filepath.Join(dest, name), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		if e != nil {
			return e
		}
		defer file.Close()
		obj, st, e := ownershipObjectFD(int(file.Fd()))
		if e != nil {
			return e
		}
		a := checkpointColdFileAllocation{Name: name, Artifact: artifact, Object: obj, UID: st.Uid, GID: st.Gid}
		copies[i], e = clonePinnedColdDisk(ctx, target, dir, pins[i], fd, file, a)
		if e != nil {
			return e
		}
		defer copies[i].file.Close()
	}
	if !copies[0].current(fd) || !copies[1].current(fd) {
		return ErrRecoveryRequired
	}
	return nil
}
