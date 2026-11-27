//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func transitionAmbiguousFixture(t *testing.T) (*PersistentFleet, TransitionAmbiguousCommand, string) {
	t.Helper()
	f, terminal := transitionNeverFixture(t)
	m := f.managers[terminal.Resume.Manifest.Source.DiskOwnerOperationID]
	prepared, err := readPersistentPrepared(m.p.Workspace, terminal.Resume.Manifest.Source.StartOperationID)
	if err != nil {
		t.Fatal(err)
	}
	e := transitionPreparedExecutionFixture(terminal.Resume)
	prepared.OperationID = terminal.Resume.Identity.OperationID
	prepared.CommandSHA256 = terminal.Resume.SHA256()
	prepared.PreparedAtUTC = e.Preparation.PreparedAt.Add(time.Second)
	work := filepath.Join(m.p.Workspace, "persistent-disks", prepared.OperationID)
	jail := filepath.Join(work, "jails", "firecracker", prepared.OperationID, "root")
	for _, item := range []struct {
		path   string
		target *ObjectIdentity
	}{{work, &prepared.Work}, {jail, &prepared.Jail}, {filepath.Join(jail, "root.ext4"), &prepared.RootDisk}, {filepath.Join(jail, "data.ext4"), &prepared.DataDisk}} {
		var st unix.Stat_t
		if err = unix.Lstat(item.path, &st); err != nil {
			t.Fatal(err)
		}
		*item.target = ObjectIdentity{uint64(st.Dev), st.Ino}
	}
	if err = writePersistentPrepared(m.p.Workspace, prepared); err != nil {
		t.Fatal(err)
	}
	key, err := executiongrant.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := executiongrant.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := signer.SignCheckpoint(executiongrant.CheckpointTransitionResumeScope, e.SHA256(), terminal.Resume.Evidence.NodeID, terminal.Resume.Identity.NodeGenerationSHA256, prepared.OperationID, e.Preparation.PreparedAt, e.Preparation.PreparedAt.Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	a := TransitionExecutionAuthorization{Version: 1, Execution: e, Grant: grant}
	authorizationRaw, _ := json.Marshal(a)
	if err = os.WriteFile(filepath.Join(m.p.Workspace, "persistent-checkpoints", prepared.OperationID+".transition-execution.json"), authorizationRaw, 0600); err != nil {
		t.Fatal(err)
	}
	c := TransitionAmbiguousCommand{Version: 1, OperationID: strings.Repeat("e", 32), Execution: e, ExecutionGrantSHA256: a.GrantSHA256(), ExecutionGrantExpiresAt: grant.Payload.ExpiresAt, ExpectedOwnership: terminal.ExpectedOwnership, Prepared: prepared, IssuedAt: time.Now().UTC()}
	if !c.Valid() {
		t.Fatal("invalid actual ambiguous fixture")
	}
	return f, c, signer.PublicKey()
}
func prepareTransitionAmbiguousFixture(t *testing.T, f *PersistentFleet, c TransitionAmbiguousCommand, public string) TransitionAmbiguousExecution {
	t.Helper()
	e, err := prepareTransitionAmbiguousWith(f, c, public)
	if err != nil {
		t.Fatal("ambiguous prepare", err)
	}
	return e
}

// prepareTransitionAmbiguousWith is the fixture preparation for callers that
// must observe a refusal (the HJ fault matrices replay through it).
func prepareTransitionAmbiguousWith(f *PersistentFleet, c TransitionAmbiguousCommand, public string) (TransitionAmbiguousExecution, error) {
	now := time.Now().UTC()
	return prepareTransitionAmbiguousRequest(f, TransitionAmbiguousPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}, public)
}

// prepareTransitionAmbiguousRequest prepares one exact request (SEC-15 replays
// the identical request and an expired one).
func prepareTransitionAmbiguousRequest(f *PersistentFleet, q TransitionAmbiguousPreparationRequest, public string) (TransitionAmbiguousExecution, error) {
	c := q.Command
	audit := func(context.Context, TransitionResumeCommand) (transitionNeverExecutorEvidence, error) {
		path := filepath.Join(f.p.Workspace, "terminal-test-executor")
		var st unix.Stat_t
		if err := unix.Stat(path, &st); err != nil {
			return transitionNeverExecutorEvidence{}, err
		}
		return transitionNeverExecutorEvidence{path, ObjectIdentity{uint64(st.Dev), st.Ino}}, nil
	}
	observe := func(ctx context.Context, p Profile, command TransitionAmbiguousCommand, quarantined bool) (TransitionAmbiguousAbsence, error) {
		// Only process/cgroup/provenance observations are injected. Backing bytes,
		// original prepared inodes, signed authority and mutations remain real.
		release, err := pinCheckpointRecoveryBackingLocation(ctx, p, command.Prepared, command.Execution.Request.Command.Manifest, quarantined)
		if err != nil {
			return TransitionAmbiguousAbsence{}, err
		}
		release()
		pin, _ := command.Prepared.SHA256()
		return TransitionAmbiguousAbsence{Version: 1, CommandSHA256: command.SHA256(), PreparedSHA256: pin, Cgroup: command.Prepared.Cgroup, Helper: command.Prepared.Helper, HelperAbsent: true, CgroupSubtreeEmpty: true, OwnedProcessesAbsent: true, ProcessInventorySHA256: strings.Repeat("1", 64), ResourceInventorySHA256: snapshotHash(command.Prepared), ObservedAt: time.Now().UTC()}, nil
	}
	prep, err := f.prepareTransitionAmbiguous(context.Background(), q, audit, public, observe)
	if err != nil {
		return TransitionAmbiguousExecution{}, err
	}
	return TransitionAmbiguousExecution{Command: c, Preparation: prep}, nil
}
func TestTransitionAmbiguousQuarantineRepairsWithoutExit(t *testing.T) {
	for _, boundary := range []string{"none", "plan_published", "quarantine_renamed", "receipt_published", "ownership_committed"} {
		t.Run(boundary, func(t *testing.T) {
			f, c, public := transitionAmbiguousFixture(t)
			e := prepareTransitionAmbiguousFixture(t, f, c, public)
			result, err := f.executeTransitionAmbiguous(context.Background(), e, func(point string) error {
				if boundary == point {
					return ErrRecoveryRequired
				}
				return nil
			})
			if boundary != "none" {
				if err == nil {
					t.Fatal("boundary not interrupted")
				}
				e = prepareTransitionAmbiguousFixture(t, f, c, public)
				result, err = f.ExecuteTransitionAmbiguous(context.Background(), e)
			}
			if err != nil || !result.ValidFor(c) {
				t.Fatal("ambiguous quarantine", err)
			}
			m := f.managers[c.Execution.Request.Command.Manifest.Source.DiskOwnerOperationID]
			raw, err := os.ReadFile(filepath.Join(m.p.Workspace, "checkpoint-artifacts", c.Execution.Request.Command.Manifest.CheckpointID+".ownership.json"))
			if err != nil {
				t.Fatal(err)
			}
			var owner map[string]any
			if err = json.Unmarshal(raw, &owner); err != nil {
				t.Fatal(err)
			}
			if owner["phase"] != "transition_ambiguous_quarantined" || owner["runtime"] != nil || owner["resume_exit"] != nil || owner["unlaunched_retirement"] != nil {
				t.Fatal("fabricated terminal", owner["phase"])
			}
			replay := prepareTransitionAmbiguousFixture(t, f, c, public)
			again, err := f.ExecuteTransitionAmbiguous(context.Background(), replay)
			if err != nil || again.SHA256() != result.SHA256() {
				t.Fatal("exact ambiguous replay", err)
			}
		})
	}
}

func TestTransitionAmbiguousRevalidatesAuthorityBeforeMutation(t *testing.T) {
	for _, kind := range []string{"grant-signature", "prepared", "launched", "cancel"} {
		t.Run(kind, func(t *testing.T) {
			f, c, public := transitionAmbiguousFixture(t)
			e := prepareTransitionAmbiguousFixture(t, f, c, public)
			m := f.managers[c.Execution.Request.Command.Manifest.Source.DiskOwnerOperationID]
			id := c.Prepared.OperationID
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch kind {
			case "grant-signature":
				path := filepath.Join(m.p.Workspace, "persistent-checkpoints", id+".transition-execution.json")
				raw, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				var a TransitionExecutionAuthorization
				if err = json.Unmarshal(raw, &a); err != nil {
					t.Fatal(err)
				}
				a.Grant.Signature = "invalid"
				raw, _ = json.Marshal(a)
				if err = os.WriteFile(path, raw, 0600); err != nil {
					t.Fatal(err)
				}
			case "prepared":
				changed := c.Prepared
				changed.Helper.StartTicks++
				raw, _ := json.Marshal(changed)
				if err := os.WriteFile(filepath.Join(m.p.Workspace, "persistent-ownership", id+".prepared.json"), raw, 0600); err != nil {
					t.Fatal(err)
				}
			case "launched":
				if err := os.WriteFile(filepath.Join(m.p.Workspace, "persistent-ownership", id+".launched.json"), []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			case "cancel":
				cancel()
			}
			if _, err := f.ExecuteTransitionAmbiguous(ctx, e); err == nil {
				t.Fatal("unsafe mutation accepted")
			}
			if _, err := os.Stat(filepath.Join(m.p.Workspace, "checkpoint-transition-ambiguous-quarantine")); !os.IsNotExist(err) {
				t.Fatal("refusal wrote quarantine", err)
			}
			if _, err := os.Stat(filepath.Join(m.p.Workspace, "persistent-disks", id)); err != nil {
				t.Fatal("refusal moved original copy", err)
			}
		})
	}
}
