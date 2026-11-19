//go:build linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func claimedRetirementFleetFixture(t *testing.T) (*PersistentFleet, CheckpointResumeRetirementCommand) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root protected runtime fixture")
	}
	parent := os.Getenv("AGENTS_CHECKPOINT_TEST_PARENT")
	if parent == "" {
		parent = "/root"
	}
	dir, e := os.MkdirTemp(parent, ".claimed-retirement-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	ownerID := strings.Repeat("a", 32)
	m, abort := prelaunchManagerFixture(t, filepath.Join(dir, ownerID), "fleet-runtime-identity")
	store, e := checkpoint.Open(filepath.Join(m.p.Workspace, "checkpoint-artifacts"))
	if e != nil {
		t.Fatal(e)
	}
	owner, _, e := store.ClaimResume(context.Background(), abort.Resume.Manifest.CheckpointID, abort.Resume.ManifestSHA256, abort.Resume.ResumeIdentity(), abort.Resume.CurrentCompatibility)
	store.Close()
	if e != nil {
		t.Fatal(e)
	}
	if e = writeExclusive(filepath.Join(m.p.Workspace, "persistent-checkpoints"), abort.Resume.Identity.OperationID+".resume-intent.json", abort.Resume); e != nil {
		t.Fatal(e)
	}
	c, _ := retirementFixture(abort.Resume, *owner.SourceExit)
	c.ExpectedOwnership = owner
	c.IssuedAt = time.Now().UTC()
	helperDir, e := os.MkdirTemp(parent, ".retirement-helper-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(helperDir) })
	helper := filepath.Join(helperDir, "historical-node-agent")
	bytes := []byte("audited fixture helper")
	hash := sha256.Sum256(bytes)
	c.HistoricalHelperSHA256 = hex.EncodeToString(hash[:])
	if e = os.WriteFile(helper, bytes, 0700); e != nil {
		t.Fatal(e)
	}
	stage := filepath.Join(m.p.Workspace, "persistent-disks", abort.Resume.Identity.OperationID)
	if e = os.MkdirAll(stage, 0700); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(stage, "partial-memory.bin"), []byte("retain exactly"), 0600); e != nil {
		t.Fatal(e)
	}
	base := m.p
	base.Workspace = dir
	f := &PersistentFleet{ctx: context.Background(), p: base, dir: dir, limits: FleetLimits{UIDBase: 61001, GIDBase: 61001}, managers: map[string]*PersistentManager{ownerID: m}}
	entry := fleetEntry{Version: 1, OperationID: ownerID, Owner: ownerID, CommandSHA256: c.Resume.Manifest.Source.StartCommandSHA256, ProfileSHA256: profileHash(base), RuntimeProfile: m.p.RuntimeProfile, RuntimeProfileSHA256: m.p.RuntimeProfileSHA256, RuntimeUID: 61001, RuntimeGID: 61001, NetworkMode: "isolated_no_nic"}
	if e = writeExclusive(dir, ownerID+".json", entry); e != nil {
		t.Fatal(e)
	}
	entry.OperationID = c.Resume.Identity.OperationID
	entry.CommandSHA256 = c.Resume.SHA256()
	if e = writeExclusive(dir, entry.OperationID+".json", entry); e != nil {
		t.Fatal(e)
	}
	policy := CheckpointResumeRetirementPolicy{Version: 1, Contract: "prepare-ownership-before-start-v1", HistoricalHelperPath: helper, HistoricalHelperSHA256: c.HistoricalHelperSHA256, HistoricalProvenanceSHA256: c.HistoricalProvenanceSHA256}
	if e = f.ConfigureCheckpointResumeRetirementPolicy(policy); e != nil {
		t.Fatal(e)
	}
	return f, c
}
func prepareClaimedFixture(t *testing.T, f *PersistentFleet, c CheckpointResumeRetirementCommand) CheckpointResumeRetirementExecution {
	t.Helper()
	now := time.Now().UTC()
	q := CheckpointResumeRetirementPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(2 * time.Minute)}
	p, e := f.prepareCheckpointResumeRetirement(context.Background(), q, func(CheckpointResumeRetirementPolicy) bool { return true }, func(context.Context, Profile) (checkpoint.Compatibility, error) {
		return c.Resume.CurrentCompatibility, nil
	})
	if e != nil {
		t.Fatal("prepare", e)
	}
	return CheckpointResumeRetirementExecution{Command: c, Preparation: p}
}
func TestClaimedRetirementCompleteAndDurableRepairBoundaries(t *testing.T) {
	for _, boundary := range []string{"none", "fence_published", "plan_published", "quarantine_renamed", "receipt_published", "ownership_committed"} {
		t.Run(boundary, func(t *testing.T) {
			f, c := claimedRetirementFleetFixture(t)
			execution := prepareClaimedFixture(t, f, c)
			stop := errors.New("simulated loss after durable boundary")
			result, e := f.retireCheckpointResume(context.Background(), execution, func(point string) error {
				if point == boundary {
					return stop
				}
				return nil
			})
			if boundary == "none" {
				if e != nil {
					t.Fatal("retire", e)
				}
			} else if !errors.Is(e, stop) {
				t.Fatal("boundary not reached", e)
			}
			if e != nil {
				var found bool
				result, found, e = f.LookupCheckpointResumeRetirement(context.Background(), c)
				if e != nil {
					t.Fatal("lookup", e)
				}
				if !found {
					fresh := prepareClaimedFixture(t, f, c)
					result, e = f.RetireCheckpointResume(context.Background(), fresh)
					if e != nil {
						t.Fatal("repair", e)
					}
				}
			}
			if !result.ValidFor(c) {
				t.Fatal("invalid result")
			}
			replay, found, e := f.LookupCheckpointResumeRetirement(context.Background(), c)
			if e != nil || !found || replay.SHA256() != result.SHA256() {
				t.Fatal("durable receipt", e)
			}
			source := filepath.Join(f.dir, c.Resume.Manifest.Source.DiskOwnerOperationID)
			raw, e := os.ReadFile(filepath.Join(source, "checkpoint-resume-quarantine", c.Resume.Identity.OperationID, "partial-memory.bin"))
			if e != nil || string(raw) != "retain exactly" {
				t.Fatal("preservation", e)
			}
			if checkpointResumeFence(filepath.Join(source, "persistent-checkpoints"), c.Resume.Identity.OperationID) == nil {
				t.Fatal("old execution not fenced")
			}
		})
	}
}

func TestClaimedRetirementSessionCancellationAndSubstitution(t *testing.T) {
	for _, kind := range []string{"canceled", "substituted_staging", "substituted_helper"} {
		t.Run(kind, func(t *testing.T) {
			f, c := claimedRetirementFleetFixture(t)
			e := prepareClaimedFixture(t, f, c)
			ctx := context.Background()
			switch kind {
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "substituted_staging":
				path := filepath.Join(f.dir, c.Resume.Manifest.Source.DiskOwnerOperationID, "persistent-disks", c.Resume.Identity.OperationID)
				if err := os.Rename(path, path+".preserved"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			case "substituted_helper":
				path := f.resumeRetirementPolicy.HistoricalHelperPath
				raw, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if err = os.Rename(path, path+".preserved"); err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(path, raw, 0700); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := f.RetireCheckpointResume(ctx, e); err == nil {
				t.Fatal("unsafe mutation admitted")
			}
			root := filepath.Join(f.dir, c.Resume.Manifest.Source.DiskOwnerOperationID)
			if _, err := os.Lstat(filepath.Join(root, "persistent-checkpoints", c.Resume.Identity.OperationID+".resume-retirement-intent.json")); !os.IsNotExist(err) {
				t.Fatal("fence published before failed revalidation", err)
			}
			if _, err := f.RetireCheckpointResume(context.Background(), e); err == nil {
				t.Fatal("failed session reused")
			}
		})
	}
}

type claimedRetirementChildInput struct {
	Directory string
	Base      Profile
	Manager   Profile
	Command   CheckpointResumeRetirementCommand
	Policy    CheckpointResumeRetirementPolicy
	Boundary  string
}

func TestClaimedRetirementCrashChild(t *testing.T) {
	path := os.Getenv("AGENTS_CLAIMED_RETIREMENT_CHILD")
	if path == "" {
		t.Skip("subprocess-only crash child")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var in claimedRetirementChildInput
	if err = json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	owner := in.Command.Resume.Manifest.Source.DiskOwnerOperationID
	f := &PersistentFleet{ctx: context.Background(), p: in.Base, dir: in.Directory, limits: FleetLimits{UIDBase: 61001, GIDBase: 61001}, managers: map[string]*PersistentManager{owner: {ctx: context.Background(), p: in.Manager}}}
	if err = f.ConfigureCheckpointResumeRetirementPolicy(in.Policy); err != nil {
		t.Fatal(err)
	}
	execution := prepareClaimedFixture(t, f, in.Command)
	armJournalDeath(t)
	_, err = f.retireCheckpointResume(context.Background(), execution, func(point string) error {
		if point == in.Boundary {
			os.Exit(93)
		}
		return nil
	})
	t.Fatalf("crash boundary not reached: %v", err)
}
func TestClaimedRetirementSubprocessCrashReplay(t *testing.T) {
	for _, boundary := range []string{"fence_published", "plan_published", "quarantine_renamed", "receipt_published", "ownership_committed"} {
		t.Run(boundary, func(t *testing.T) {
			f, c := claimedRetirementFleetFixture(t)
			owner := c.Resume.Manifest.Source.DiskOwnerOperationID
			m := f.managers[owner]
			if m.lock != nil {
				m.lock.Close()
				m.lock = nil
			}
			in := claimedRetirementChildInput{Directory: f.dir, Base: f.p, Manager: m.p, Command: c, Policy: *f.resumeRetirementPolicy, Boundary: boundary}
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
			child := exec.CommandContext(ctx, binary, "-test.run=^TestClaimedRetirementCrashChild$", "-test.v")
			child.Env = append(os.Environ(), "AGENTS_CLAIMED_RETIREMENT_CHILD="+path)
			output, err := child.CombinedOutput()
			var status *exec.ExitError
			if !errors.As(err, &status) || status.ExitCode() != 93 {
				t.Fatalf("child failed before crash boundary: %v %s", err, output)
			}
			result, found, err := f.LookupCheckpointResumeRetirement(context.Background(), c)
			if err != nil {
				t.Fatal(err)
			}
			if !found {
				execution := prepareClaimedFixture(t, f, c)
				result, err = f.RetireCheckpointResume(context.Background(), execution)
				if err != nil {
					t.Fatal("crash repair", err)
				}
			}
			if !result.ValidFor(c) {
				t.Fatal("invalid recovered receipt")
			}
			replay, found, err := f.LookupCheckpointResumeRetirement(context.Background(), c)
			if err != nil || !found || replay.SHA256() != result.SHA256() {
				t.Fatal("receipt not durable", err)
			}
		})
	}
}
