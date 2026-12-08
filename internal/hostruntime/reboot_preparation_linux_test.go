//go:build linux

package hostruntime

import (
	"context"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRebootPreparedInventoryHoldsActualLocksUntilCommit(t *testing.T) {
	for _, mode := range []string{"commit", "cancel", "registry-replaced", "second-boot", "payload-written", "owner-renamed", "new-file"} {
		t.Run(mode, func(t *testing.T) {
			fixture := rebootCrashFixture(t)
			in, p := fixture.Execution, fixture.Policy
			key, e := executiongrant.GenerateKey()
			if e != nil {
				t.Fatal(e)
			}
			signer, e := executiongrant.NewSigner(key)
			if e != nil {
				t.Fatal(e)
			}
			p.PublicKey = signer.PublicKey()
			now := time.Now().UTC()
			in.Grant, e = signer.SignRebootPreparation(in.Command.SHA256For(in.Graph), p.NodeID, fixture.Observation.SHA256, in.Command.OperationID, now, in.Command.Registration.ExpiresAt)
			if e != nil {
				t.Fatal(e)
			}
			observed := fixture.Observation
			m := NewRebootPreparationManager(context.Background(), p, func(context.Context) (GenerationObservation, error) { return observed, nil })
			defer m.Close()
			prepared, e := m.Prepare(context.Background(), in)
			if e != nil {
				t.Fatal(e)
			}
			entries, e := os.ReadDir(p.StateDirectory)
			if e != nil || len(entries) != 0 {
				t.Fatal("preparation wrote registry", e)
			}
			paths := []string{in.Graph.FleetProfile.Workspace, in.Graph.FleetDirectory.Path, in.Graph.Owners[0].Directory.Path}
			for _, path := range paths {
				lock, e := persistentLock(path)
				if e == nil {
					lock.Close()
					t.Fatal("inventory lock released before commit", path)
				}
			}
			if mode == "cancel" {
				m.Close()
			} else {
				if mode == "registry-replaced" {
					if e = os.Rename(p.StateDirectory, p.StateDirectory+"-old"); e != nil {
						t.Fatal(e)
					}
					if e = os.Mkdir(p.StateDirectory, 0700); e != nil {
						t.Fatal(e)
					}
				}
				if mode == "payload-written" {
					payload := filepath.Join(in.Graph.FleetProfile.Workspace, "fleet", in.Command.SelectedOwnerIDs[0], "persistent-disks", in.Command.SelectedOperationIDs[0], "jails/firecracker", in.Command.SelectedOperationIDs[0], "root/root.ext4")
					st, e := os.Stat(payload)
					if e != nil {
						t.Fatal(e)
					}
					if e = os.WriteFile(payload, []byte("Retained-disk"), 0600); e != nil {
						t.Fatal(e)
					}
					if e = os.Chtimes(payload, st.ModTime(), st.ModTime()); e != nil {
						t.Fatal(e)
					}
				}
				if mode == "owner-renamed" {
					owner := in.Graph.Owners[0].Directory.Path
					if e = os.Rename(owner, owner+"-moved"); e != nil {
						t.Fatal(e)
					}
				}
				if mode == "new-file" {
					if e = os.WriteFile(filepath.Join(in.Graph.FleetProfile.Workspace, "unexpected"), []byte("x"), 0600); e != nil {
						t.Fatal(e)
					}
				}
				if mode == "second-boot" {
					observed.Generation.BootID = "21234567-89ab-cdef-0123-456789abcdef"
					observed.SHA256 = observed.Generation.hash()
				}
				grant, e := signer.SignCheckpoint(executiongrant.RebootPreparedRetirementScope, prepared.SHA256(), p.NodeID, prepared.CurrentGenerationSHA256, in.Command.OperationID, time.Now().UTC(), prepared.ExpiresAt)
				if e != nil {
					t.Fatal(e)
				}
				result, e := m.Commit(context.Background(), RebootPreparedCommit{prepared, grant})
				if mode == "commit" {
					if e != nil || !result.ValidFor(in.Command, in.Graph) {
						t.Fatal("commit failed", e)
					}
				} else if e == nil {
					t.Fatal("changed authority accepted")
				}
			}
			if mode != "payload-written" && mode != "owner-renamed" && mode != "new-file" {
				after, e := InspectRecoveryInventory(context.Background(), recoveryInventoryFromCommand(in.Command, in.Graph))
				if e != nil || after.SHA256() != in.Graph.SHA256() {
					t.Fatal("retained graph changed", e)
				}
			}

			if mode != "commit" {
				for _, path := range []string{p.StateDirectory, p.StateDirectory + "-old"} {
					entries, e := os.ReadDir(path)
					if os.IsNotExist(e) {
						continue
					}
					if e != nil || len(entries) != 0 {
						t.Fatal("failed preparation wrote registry", path, e)
					}
				}
			}
			if mode == "commit" {
				if recoveryAdmissionFence(WithRecoveryState(in.Graph.FleetProfile, p.StateDirectory, p.StateDirectoryIdentity)) == nil {
					t.Fatal("ordinary admission reopened")
				}
			}
			if _, e = m.Commit(context.Background(), RebootPreparedCommit{Preparation: prepared}); e == nil {
				t.Fatal("consumed or canceled session reused")
			}
		})
	}
}

// This actual held-lock delay exceeds the mutation grant maximum. Only the
// read-only preparation scope may span it; commit receives fresh authority.
func TestRebootPreparedSlowInventoryBeyondMutationWindow(t *testing.T) {
	fixture := rebootCrashFixture(t)
	in, p := fixture.Execution, fixture.Policy
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	p.PublicKey = signer.PublicKey()
	now := time.Now().UTC()
	in.Grant, e = signer.SignRebootPreparation(in.Command.SHA256For(in.Graph), p.NodeID, fixture.Observation.SHA256, in.Command.OperationID, now, in.Command.Registration.ExpiresAt)
	if e != nil {
		t.Fatal(e)
	}
	calls := 0
	m := NewRebootPreparationManager(context.Background(), p, func(ctx context.Context) (GenerationObservation, error) {
		calls++
		if calls == 2 {
			// The executor invokes this observation under retained root/fleet/owner
			// locks after its full graph scan and before reporting readiness.
			timer := time.NewTimer(31 * time.Second)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return GenerationObservation{}, ctx.Err()
			case <-timer.C:
			}
		}
		return fixture.Observation, nil
	})
	defer m.Close()
	prepared, e := m.Prepare(context.Background(), in)
	if e != nil {
		t.Fatal(e)
	}
	if time.Since(now) <= executiongrant.CheckpointMaxLifetime {
		t.Fatal("slow inventory did not exceed mutation lifetime")
	}
	entries, e := os.ReadDir(p.StateDirectory)
	if e != nil || len(entries) != 0 {
		t.Fatal("slow preparation published a journal", e)
	}
	grant, e := signer.SignCheckpoint(executiongrant.RebootPreparedRetirementScope, prepared.SHA256(), p.NodeID, prepared.CurrentGenerationSHA256, in.Command.OperationID, time.Now().UTC(), prepared.ExpiresAt)
	if e != nil {
		t.Fatal(e)
	}
	result, e := m.Commit(context.Background(), RebootPreparedCommit{prepared, grant})
	if e != nil || !result.ValidFor(in.Command, in.Graph) {
		t.Fatal("fresh short commit after slow inventory", e)
	}
}
