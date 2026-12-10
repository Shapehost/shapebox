//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func resumeDisposalFleetFixture(t *testing.T, empty bool) (*PersistentFleet, CheckpointResumeDisposalCommand) {
	t.Helper()
	f, c := claimedRetirementFleetFixture(t)
	if empty {
		path := filepath.Join(f.dir, c.Resume.Manifest.Source.DiskOwnerOperationID, "persistent-disks", c.Resume.Identity.OperationID)
		if err := os.RemoveAll(path); err != nil {
			t.Fatal(err)
		}
	}
	execution := prepareClaimedFixture(t, f, c)
	retired, err := f.RetireCheckpointResume(context.Background(), execution)
	if err != nil {
		t.Fatal(err)
	}
	disposal := CheckpointResumeDisposalCommand{Version: 1, OperationID: strings.Repeat("b", 32), Retirement: retired, IssuedAt: time.Now().UTC()}
	if !disposal.Valid() {
		t.Fatal("invalid disposal fixture")
	}
	return f, disposal
}
func prepareDisposalFixture(t *testing.T, f *PersistentFleet, c CheckpointResumeDisposalCommand) CheckpointResumeDisposalExecution {
	t.Helper()
	now := time.Now().UTC()
	q := CheckpointResumeDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(2 * time.Minute)}
	p, err := f.PrepareCheckpointResumeDisposal(context.Background(), q)
	if err != nil {
		t.Fatal("disposal prepare", err)
	}
	return CheckpointResumeDisposalExecution{Command: c, Preparation: p}
}
func TestResumeDisposalExactCopyAndReplayBoundaries(t *testing.T) {
	for _, boundary := range []string{"none", "intent_published", "before_unlink_partial-memory.bin", "after_unlink_partial-memory.bin", "before_unlink_.", "after_unlink_.", "objects_absent", "receipt_published"} {
		t.Run(boundary, func(t *testing.T) {
			f, c := resumeDisposalFleetFixture(t, false)
			root := filepath.Join(f.dir, c.Retirement.Command.Resume.Manifest.Source.DiskOwnerOperationID)
			sentinel := filepath.Join(root, "checkpoint-resume-quarantine", strings.Repeat("9", 32))
			if err := os.Mkdir(sentinel, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(sentinel, "untouched"), []byte("other allocation"), 0600); err != nil {
				t.Fatal(err)
			}
			before, err := readCheckpointProjection(context.Background(), f.managers[c.Retirement.Command.Resume.Manifest.Source.DiskOwnerOperationID].p)
			if err != nil {
				t.Fatal(err)
			}
			execution := prepareDisposalFixture(t, f, c)
			stop := errors.New("durable interruption")
			result, err := f.disposeCheckpointResume(context.Background(), execution, func(point string) error {
				if point == boundary {
					return stop
				}
				return nil
			})
			if boundary == "none" {
				if err != nil {
					t.Fatal(err)
				}
			} else if !errors.Is(err, stop) {
				t.Fatal("boundary not reached", err)
			}
			if err != nil {
				var found bool
				result, found, err = f.LookupCheckpointResumeDisposal(context.Background(), c)
				if err != nil {
					t.Fatal(err)
				}
				if !found {
					execution = prepareDisposalFixture(t, f, c)
					result, err = f.DisposeCheckpointResume(context.Background(), execution)
					if err != nil {
						t.Fatal("repair", err)
					}
				}
			}
			if !result.ValidFor(c) {
				t.Fatal("invalid disposal result")
			}
			replay, found, err := f.LookupCheckpointResumeDisposal(context.Background(), c)
			if err != nil || !found || replay.SHA256() != result.SHA256() {
				t.Fatal("replay", err)
			}
			raw, err := os.ReadFile(filepath.Join(sentinel, "untouched"))
			if err != nil || string(raw) != "other allocation" {
				t.Fatal("sibling altered", err)
			}
			store, err := checkpoint.OpenReader(filepath.Join(root, "checkpoint-artifacts"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err = store.Verify(context.Background(), c.Retirement.Command.Resume.Manifest.CheckpointID, c.Retirement.Command.Resume.ManifestSHA256); err != nil {
				t.Fatal("source checkpoint altered", err)
			}
			store.Close()
			after, err := readCheckpointProjection(context.Background(), f.managers[c.Retirement.Command.Resume.Manifest.Source.DiskOwnerOperationID].p)
			if err != nil || before.diskMiB-after.diskMiB != c.CopyBudgetMiB() {
				t.Fatal("incorrect released charge", before.diskMiB, after.diskMiB, err)
			}
		})
	}
}
func TestResumeDisposalAbsentOrForeignWithoutIntentRefused(t *testing.T) {
	for _, kind := range []string{"absent", "foreign", "hardlink", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			f, c := resumeDisposalFleetFixture(t, false)
			root := filepath.Join(f.dir, c.Retirement.Command.Resume.Manifest.Source.DiskOwnerOperationID)
			path := filepath.Join(root, "checkpoint-resume-quarantine", c.Retirement.Command.Resume.Identity.OperationID)
			switch kind {
			case "absent":
				if err := os.Rename(path, path+".preserved"); err != nil {
					t.Fatal(err)
				}
			case "foreign":
				if err := os.WriteFile(filepath.Join(path, "foreign"), []byte("never delete"), 0600); err != nil {
					t.Fatal(err)
				}
			case "hardlink":
				if err := os.Link(filepath.Join(path, "partial-memory.bin"), filepath.Join(path, "alias")); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Symlink("/", filepath.Join(path, "alias")); err != nil {
					t.Fatal(err)
				}
			}
			now := time.Now().UTC()
			if _, err := f.PrepareCheckpointResumeDisposal(context.Background(), CheckpointResumeDisposalPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}); err == nil {
				t.Fatal("unproven disposal admitted")
			}
			if _, err := os.Lstat(filepath.Join(root, "checkpoint-resume-disposals")); !os.IsNotExist(err) {
				t.Fatal("preparation mutated disposal journal", err)
			}
		})
	}
}
func TestResumeDisposalEmptyOriginalInventory(t *testing.T) {
	f, c := resumeDisposalFleetFixture(t, true)
	execution := prepareDisposalFixture(t, f, c)
	result, err := f.DisposeCheckpointResume(context.Background(), execution)
	if err != nil || !result.ValidFor(c) || result.ReleasedCopyDiskMiB != c.CopyBudgetMiB() {
		t.Fatal("empty reserved copy", err)
	}
}

func TestResumeDisposalThenTerminalSourceCleanup(t *testing.T) {
	f, c := resumeDisposalFleetFixture(t, false)
	d, err := f.DisposeCheckpointResume(context.Background(), prepareDisposalFixture(t, f, c))
	if err != nil {
		t.Fatal(err)
	}
	manifest := c.Retirement.Command.Resume.Manifest
	source := manifest.Source
	m := f.managers[source.DiskOwnerOperationID]
	// The never-launched attempt has no runtime; only the genuine original
	// source supplies the runtime cleanup identity.
	_, prepared := ownershipFixture(t)
	prepared.OperationID = source.StartOperationID
	prepared.CommandSHA256 = source.StartCommandSHA256
	prepared.ProfileSHA256 = source.ProfileSHA256
	if err = writePersistentPrepared(m.p.Workspace, prepared); err != nil {
		t.Fatal(err)
	}
	capture := filepath.Join(m.p.Workspace, "checkpoint-captures", manifest.CheckpointID)
	if err = os.MkdirAll(capture, 0700); err != nil {
		t.Fatal(err)
	}
	for name, a := range map[string]checkpoint.Artifact{checkpoint.RootFileName: manifest.Artifacts.Root, checkpoint.DataFileName: manifest.Artifacts.Data, checkpoint.MemoryFileName: manifest.Artifacts.Memory, checkpoint.StateFileName: manifest.Artifacts.State} {
		file, e := os.OpenFile(filepath.Join(capture, name), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		if e != nil {
			t.Fatal(e)
		}
		e = file.Truncate(a.Bytes)
		file.Close()
		if e != nil {
			t.Fatal(e)
		}
	}
	command := CheckpointCleanupCommand{Version: 2, OperationID: strings.Repeat("c", 32), MachineID: source.MachineID, NodeID: source.NodeID, NodeGenerationSHA256: source.NodeGenerationSHA256, StartOperationID: source.StartOperationID, StartCommandSHA256: source.StartCommandSHA256, DiskOwnerOperationID: source.DiskOwnerOperationID, ProfileSHA256: source.ProfileSHA256, Checkpoints: []CheckpointPin{{CheckpointID: manifest.CheckpointID, ManifestSHA256: manifest.SHA256()}}, ResumeDisposals: []checkpoint.ResumeRetirementDisposalReference{d.StoreDisposal()}}
	// A manager that no longer holds its owner lock (stopped or restarted)
	// takes it before the cleanup mutates the store (CKP-16).
	m.releaseLock()
	result, err := m.CleanupCheckpoint(context.Background(), command)
	if err != nil || !result.ValidFor(command) {
		t.Fatal("source cleanup", err)
	}
	replay, found, err := m.LookupCheckpointCleanup(context.Background(), command)
	if err != nil || !found || snapshotHash(replay) != snapshotHash(result) {
		t.Fatal("cleanup replay", err)
	}
	graph, err := readCheckpointProjection(context.Background(), m.p)
	if err != nil {
		t.Fatal(err)
	}
	refs, complete := checkpointAllDisposalRefs(graph)
	if !complete || !sameDisposalReferences(refs, command.ResumeDisposals) {
		t.Fatal("collected history lost disposal proofs")
	}
	store, err := checkpoint.OpenReader(filepath.Join(m.p.Workspace, "checkpoint-artifacts"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	_, owner, err := store.ReadOwnershipMetadata(context.Background(), manifest.CheckpointID, manifest.SHA256())
	if err != nil || owner.Resume != nil || owner.ResumeExit != nil || owner.Phase != "retired" {
		t.Fatal("invented never-launched runtime exit", err)
	}
	receipt, found, err := store.ReadCollectionMetadata(context.Background(), manifest.CheckpointID, manifest.SHA256())
	if err != nil || !found || receipt.Version != 2 || !sameDisposalReferences(receipt.ResumeDisposals, command.ResumeDisposals) {
		t.Fatal("typed collection receipt", err)
	}
}

type resumeDisposalChildInput struct {
	Directory string
	Base      Profile
	Manager   Profile
	Command   CheckpointResumeDisposalCommand
	Policy    CheckpointResumeRetirementPolicy
	Boundary  string
}

func TestResumeDisposalCrashChild(t *testing.T) {
	path := os.Getenv("SHAPEBOX_RESUME_DISPOSAL_CHILD")
	if path == "" {
		t.Skip("subprocess-only crash child")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var in resumeDisposalChildInput
	if err = json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	owner := in.Command.Retirement.Command.Resume.Manifest.Source.DiskOwnerOperationID
	f := &PersistentFleet{ctx: context.Background(), p: in.Base, dir: in.Directory, limits: FleetLimits{UIDBase: 61001, GIDBase: 61001}, managers: map[string]*PersistentManager{owner: {ctx: context.Background(), p: in.Manager}}}
	if err = f.ConfigureCheckpointResumeRetirementPolicy(in.Policy); err != nil {
		t.Fatal(err)
	}
	execution := prepareDisposalFixture(t, f, in.Command)
	armJournalDeath(t)
	_, err = f.disposeCheckpointResume(context.Background(), execution, func(point string) error {
		if point == in.Boundary {
			os.Exit(93)
		}
		return nil
	})
	t.Fatalf("crash boundary not reached: %v", err)
}
func TestResumeDisposalSubprocessCrashReplay(t *testing.T) {
	for _, boundary := range []string{"intent_published", "after_unlink_partial-memory.bin", "after_unlink_.", "objects_absent", "receipt_published"} {
		t.Run(boundary, func(t *testing.T) {
			f, c := resumeDisposalFleetFixture(t, false)
			owner := c.Retirement.Command.Resume.Manifest.Source.DiskOwnerOperationID
			m := f.managers[owner]
			if m.lock != nil {
				m.lock.Close()
				m.lock = nil
			}
			in := resumeDisposalChildInput{Directory: f.dir, Base: f.p, Manager: m.p, Command: c, Policy: *f.resumeRetirementPolicy, Boundary: boundary}
			raw, err := json.Marshal(in)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(filepath.Dir(in.Policy.HistoricalHelperPath), "crash-input.json")
			if err = os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			binary, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			defer cancel()
			child := exec.CommandContext(ctx, binary, "-test.run=^TestResumeDisposalCrashChild$", "-test.v")
			child.Env = append(os.Environ(), "SHAPEBOX_RESUME_DISPOSAL_CHILD="+path)
			output, err := child.CombinedOutput()
			var status *exec.ExitError
			if !errors.As(err, &status) || status.ExitCode() != 93 {
				t.Fatalf("child failed before crash boundary: %v %s", err, output)
			}
			result, found, err := f.LookupCheckpointResumeDisposal(context.Background(), c)
			if err != nil {
				t.Fatal(err)
			}
			if !found {
				execution := prepareDisposalFixture(t, f, c)
				result, err = f.DisposeCheckpointResume(context.Background(), execution)
				if err != nil {
					t.Fatal("crash repair", err)
				}
			}
			if !result.ValidFor(c) {
				t.Fatal("invalid recovered receipt")
			}
			replay, found, err := f.LookupCheckpointResumeDisposal(context.Background(), c)
			if err != nil || !found || replay.SHA256() != result.SHA256() {
				t.Fatal("receipt not durable", err)
			}
		})
	}
}

func TestResumeDisposalCanceledAndSubstitutedPreparationRefused(t *testing.T) {
	for _, kind := range []string{"canceled", "root_substitution", "file_substitution"} {
		t.Run(kind, func(t *testing.T) {
			f, c := resumeDisposalFleetFixture(t, false)
			e := prepareDisposalFixture(t, f, c)
			path := filepath.Join(f.dir, c.Retirement.Command.Resume.Manifest.Source.DiskOwnerOperationID, "checkpoint-resume-quarantine", c.Retirement.Command.Resume.Identity.OperationID)
			ctx := context.Background()
			switch kind {
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "root_substitution":
				if err := os.Rename(path, path+".preserved"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			case "file_substitution":
				file := filepath.Join(path, "partial-memory.bin")
				if err := os.Rename(file, file+".preserved"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(file, []byte("retain exactly"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := f.DisposeCheckpointResume(ctx, e); err == nil {
				t.Fatal("unsafe disposal admitted")
			}
			if _, err := f.DisposeCheckpointResume(context.Background(), e); err == nil {
				t.Fatal("failed one-use session reused")
			}
			if _, err := os.Lstat(filepath.Join(filepath.Dir(filepath.Dir(path)), "checkpoint-resume-disposals")); !os.IsNotExist(err) {
				t.Fatal("journal published after failed revalidation", err)
			}
		})
	}
}
