//go:build linux

package hostruntime

import (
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
	"golang.org/x/sys/unix"
)

// transitionNetworkProofFixture is a valid restricted-network transition
// command and the network journal its launch writes (CKP-107).
func transitionNetworkProofFixture(t *testing.T) (TransitionResumeCommand, CheckpointNetworkEvidence) {
	t.Helper()
	_, ordinary := networkRestoreProofFixture()
	c, _ := transitionExecutionAndRetirementFixtureWith(t, func(m *checkpoint.Manifest) {
		m.Source.NetworkMode = "restricted_ipv4_egress"
		m.Network = &checkpoint.NetworkSnapshot{AgentEpoch: ordinary.Request.AgentEpoch, IfIndex: ordinary.Acknowledgement.Observed.IfIndex, Config: ordinary.Request.SourceConfig}
	})
	stage := ordinary.Stage
	stage.OperationID = c.Identity.OperationID
	q := ordinary.Request
	q.ResumeOperationID, q.RuntimeID, q.ResumeCommandSHA256, q.GuestBootID = c.Identity.OperationID, c.Identity.OperationID, c.SHA256(), c.Manifest.Source.GuestBootID
	ack := ordinary.Acknowledgement
	ack.RequestSHA256, ack.GuestBootID = q.SHA256(), q.GuestBootID
	p := CheckpointNetworkEvidence{Version: 1, Stage: stage, Request: q, Acknowledgement: ack, Activation: PersistentNetworkActivation{Version: 1, Stage: stage}}
	if !transitionNetworkProofValid(c, p) {
		t.Fatal("invalid transition network fixture")
	}
	return c, p
}

// CKP-107 (the M5 W5‴ I.5 root cause): a restricted-network transition launch
// journals its request in checkpoint-network before its spawn guard re-reads
// the accounting projection. The projection must accept that journal (and the
// later phases) of a transition resume, and still refuse a foreign or forged
// one.
func TestCheckpointNetworkJournalTransitionResume(t *testing.T) {
	for _, phase := range []int{0, 1, 2, 3} {
		t.Run(string(rune('0'+phase)), func(t *testing.T) {
			c, p := transitionNetworkProofFixture(t)
			workspace := checkpointNetworkJournalWorkspace(t)
			if e := os.Chmod(workspace, 0700); e != nil {
				t.Fatal(e)
			}
			dir, e := checkpointDirectory(workspace, "checkpoint-network")
			if e != nil {
				t.Fatal(e)
			}
			id := c.Identity.OperationID
			g := checkpointProjection{transitionResumes: map[string]TransitionResumeCommand{id: c}, transitionResumed: map[string]TransitionResumeResult{}}
			if phase >= 1 {
				if e = writeExclusive(dir, id+".request.json", checkpointNetworkIntent{1, c.ManifestSHA256, p.Stage, p.Request}); e != nil {
					t.Fatal(e)
				}
			}
			if phase >= 2 {
				if e = writeExclusive(dir, id+".ack.json", p.Acknowledgement); e != nil {
					t.Fatal(e)
				}
			}
			if phase >= 3 {
				if e = writeExclusive(dir, id+".active.json", p); e != nil {
					t.Fatal(e)
				}
			}
			if e = verifyCheckpointNetworkHistory(context.Background(), workspace, g); e != nil {
				t.Fatal("the transition's own partial journal refused (the I.5 guard refusal)", e)
			}
			// The same journal is foreign without its transition intent.
			if phase >= 1 {
				if e = verifyCheckpointNetworkHistory(context.Background(), workspace, checkpointProjection{}); e == nil {
					t.Fatal("journal without its resume accepted")
				}
			}
			g.transitionResumed[id] = TransitionResumeResult{Command: c, Status: PersistentStatus{Evidence: Evidence{CheckpointNetwork: &p}}}
			e = verifyCheckpointNetworkHistory(context.Background(), workspace, g)
			if (phase == 3) != (e == nil) {
				t.Fatalf("phase %d completion: %v", phase, e)
			}
			if phase == 3 {
				other := p
				other.Activation.Stage.ClaimSHA256 = strings.Repeat("8", 64)
				g.transitionResumed[id] = TransitionResumeResult{Command: c, Status: PersistentStatus{Evidence: Evidence{CheckpointNetwork: &other}}}
				if e = verifyCheckpointNetworkHistory(context.Background(), workspace, g); e == nil {
					t.Fatal("completion bound to another proof accepted")
				}
			}
		})
	}
	t.Run("forged", func(t *testing.T) {
		for _, fault := range []string{"other-command", "other-manifest", "ack-ifindex", "active-stage"} {
			c, p := transitionNetworkProofFixture(t)
			workspace := checkpointNetworkJournalWorkspace(t)
			os.Chmod(workspace, 0700)
			dir, e := checkpointDirectory(workspace, "checkpoint-network")
			if e != nil {
				t.Fatal(e)
			}
			id := c.Identity.OperationID
			intent := checkpointNetworkIntent{1, c.ManifestSHA256, p.Stage, p.Request}
			switch fault {
			case "other-command":
				intent.Request.ResumeCommandSHA256 = strings.Repeat("8", 64)
			case "other-manifest":
				intent.ManifestSHA256 = strings.Repeat("8", 64)
			}
			if e = writeExclusive(dir, id+".request.json", intent); e != nil {
				t.Fatal(e)
			}
			switch fault {
			case "ack-ifindex":
				ack := p.Acknowledgement
				ack.Observed.IfIndex++
				e = writeExclusive(dir, id+".ack.json", ack)
			case "active-stage":
				if e = writeExclusive(dir, id+".ack.json", p.Acknowledgement); e == nil {
					other := p
					other.Activation.Stage.ClaimSHA256 = strings.Repeat("8", 64)
					e = writeExclusive(dir, id+".active.json", other)
				}
			}
			if e != nil {
				t.Fatal(e)
			}
			g := checkpointProjection{transitionResumes: map[string]TransitionResumeCommand{id: c}}
			if e = verifyCheckpointNetworkHistory(context.Background(), workspace, g); e == nil {
				t.Fatal(fault, "forged transition journal accepted")
			}
		}
	})
	t.Run("completed-without-journal", func(t *testing.T) {
		c, p := transitionNetworkProofFixture(t)
		workspace := checkpointNetworkJournalWorkspace(t)
		g := checkpointProjection{transitionResumes: map[string]TransitionResumeCommand{c.Identity.OperationID: c}, transitionResumed: map[string]TransitionResumeResult{c.Identity.OperationID: {Command: c, Status: PersistentStatus{Evidence: Evidence{CheckpointNetwork: &p}}}}}
		if e := verifyCheckpointNetworkHistory(context.Background(), workspace, g); e == nil {
			t.Fatal("completed restricted transition without its journal accepted")
		}
	})
}

// unspawnedNeverFixture is the never-launched fixture with an unspawned
// launch (CKP-108): the claimed transition, its route, execution and intent,
// the prepared target copy, the unspawned record of this boot and, with
// withPrepared, its prepared ownership. The pinned cgroup and namespace do
// not exist (only a privileged host can make them;
// TestTransitionSpawnGuardRefusalSettlesOnRealBoot makes real ones).
func unspawnedNeverFixture(t *testing.T, withPrepared bool) (*PersistentFleet, TransitionTerminalCommand, PersistentOwnership, persistentUnspawned) {
	t.Helper()
	requirePoolTransactionLock(t)
	m, r, o := transitionExecutionOnDiskFixture(t, true, true)
	id := r.Command.Identity.OperationID
	prepared, err := readPersistentPrepared(m.p.Workspace, id)
	if err != nil {
		t.Fatal(err)
	}
	// As transitionNeverFixture: the claimed, never-running phase.
	o.Phase = "transition_claimed"
	o.Revision--
	o.Runtime = nil
	raw, _ := json.Marshal(o)
	if err = os.WriteFile(filepath.Join(m.p.Workspace, "checkpoint-artifacts", r.Command.Manifest.CheckpointID+".ownership.json"), append(raw, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(m.p.Workspace, "persistent-checkpoints", id+".transition-resumed.json"), filepath.Join(m.p.Workspace, "persistent-ownership", id+".prepared.json"), filepath.Join(m.p.Workspace, "persistent-ownership", id+".launched.json")} {
		if err = os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	f := &PersistentFleet{ctx: context.Background(), p: m.p, dir: t.TempDir(), limits: FleetLimits{UIDBase: m.p.UID, GIDBase: m.p.GID}, managers: map[string]*PersistentManager{r.Command.Manifest.Source.DiskOwnerOperationID: m}}
	for _, identity := range []struct{ id, hash string }{{r.Command.Manifest.Source.DiskOwnerOperationID, r.Command.Manifest.Source.StartCommandSHA256}, {id, r.Command.SHA256()}} {
		entry := fleetEntry{Version: 1, OperationID: identity.id, CommandSHA256: identity.hash, Owner: r.Command.Manifest.Source.DiskOwnerOperationID, ProfileSHA256: profileHash(f.p), RuntimeUID: m.p.UID, RuntimeGID: m.p.GID, NetworkMode: "isolated_no_nic", RuntimeProfile: m.p.RuntimeProfile, RuntimeProfileSHA256: m.p.RuntimeProfileSHA256}
		if err = writeExclusive(f.dir, identity.id+".json", entry); err != nil {
			t.Fatal(err)
		}
	}
	c := TransitionTerminalCommand{Version: 1, OperationID: strings.Repeat("e", 32), Resume: r.Command, ExpectedOwnership: o, Kind: "never_launched", IssuedAt: time.Now().UTC()}
	if !c.Valid() {
		t.Fatal("invalid never-launched fixture")
	}
	// This boot's records, in the boot's order: unspawned, then prepared.
	boot, err := unspawnedBootID()
	if err != nil {
		t.Fatal(err)
	}
	record := persistentUnspawned{Version: 1, Scope: "persistent_linux_unspawned", OperationID: id, CommandSHA256: r.Command.SHA256(), BootID: boot, Helper: prepared.Helper, RecordedAt: time.Now().UTC().Add(-time.Second)}
	prepared.BootID = boot
	prepared.CommandSHA256 = record.CommandSHA256
	prepared.PreparedAtUTC = record.RecordedAt.Add(time.Millisecond)
	if !record.validFor(prepared) {
		t.Fatal("unspawned record does not bind the prepared fixture")
	}
	writeUnspawnedFixtureRecord(t, m.p.Workspace, id+unspawnedSuffix, record)
	if withPrepared {
		writeUnspawnedFixtureRecord(t, m.p.Workspace, id+".prepared.json", prepared)
	}
	return f, c, prepared, record
}

func writeUnspawnedFixtureRecord(t *testing.T, workspace, name string, v any) {
	t.Helper()
	work, dir, err := ownershipDir(workspace, true)
	if err != nil {
		t.Fatal(err)
	}
	defer work.Close()
	defer dir.Close()
	if err = ownershipWrite(dir, name, v); err != nil {
		t.Fatal(err)
	}
}

func unspawnedOwnershipNames(t *testing.T, workspace, id string) []string {
	t.Helper()
	var out []string
	for _, suffix := range []string{unspawnedSuffix, ".prepared.json", ".launched.json"} {
		if _, err := os.Lstat(filepath.Join(workspace, "persistent-ownership", id+suffix)); err == nil {
			out = append(out, suffix)
		} else if !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	return out
}

func unspawnedPreparation(f *PersistentFleet, c TransitionTerminalCommand) (TransitionTerminalPreparation, error) {
	now := time.Now().UTC()
	q := TransitionTerminalPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	audit := func(context.Context, TransitionResumeCommand) (transitionNeverExecutorEvidence, error) {
		path := filepath.Join(f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID].p.Workspace, "terminal-test-executor")
		var st unix.Stat_t
		if err := unix.Stat(path, &st); err != nil {
			return transitionNeverExecutorEvidence{}, err
		}
		return transitionNeverExecutorEvidence{Path: path, Object: ObjectIdentity{Device: uint64(st.Dev), Inode: st.Ino}}, nil
	}
	return f.prepareTransitionNeverTerminal(context.Background(), q, audit, func(context.Context, Profile) (checkpoint.Compatibility, error) {
		return c.Resume.CurrentCompatibility, nil
	})
}

// settleUnspawnedThroughNeverLaunched runs a never_launched preparation and
// execution, then the disposal, and checks the end state.
func settleUnspawnedThroughNeverLaunched(t *testing.T, f *PersistentFleet, c TransitionTerminalCommand) TransitionTerminalResult {
	t.Helper()
	m := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID]
	id := c.Resume.Identity.OperationID
	preparation, err := unspawnedPreparation(f, c)
	if err != nil {
		t.Fatal("never_launched preparation", err)
	}
	result, err := f.executeTransitionNeverTerminal(context.Background(), TransitionTerminalExecution{Command: c, Preparation: preparation}, nil)
	if err != nil || !result.ValidFor(c) {
		t.Fatal("never_launched settlement", err)
	}
	if names := unspawnedOwnershipNames(t, m.p.Workspace, id); len(names) != 0 {
		t.Fatal("preparation records left", names)
	}
	if _, err = os.Stat(filepath.Join(m.p.Workspace, "checkpoint-transition-quarantine", id)); err != nil {
		t.Fatal("target copy not quarantined", err)
	}
	disposal := TransitionDisposalCommand{Version: 1, OperationID: strings.Repeat("8", 32), Retirement: result, IssuedAt: time.Now().UTC()}
	if !disposal.Valid() {
		t.Fatal("invalid disposal")
	}
	done, err := f.DisposeTransitionCopy(context.Background(), prepareTransitionDisposalFixture(t, f, disposal))
	if err != nil || !done.ValidFor(disposal) {
		t.Fatal("disposal", err)
	}
	if _, err = os.Stat(filepath.Join(m.p.Workspace, "checkpoint-transition-quarantine", id)); !os.IsNotExist(err) {
		t.Fatal("target copy remains after disposal", err)
	}
	return result
}

// CKP-108: a launch refused before its spawn, whose preparation was left (the
// I.5 state) together with its unspawned record, settles through
// never_launched and its disposal. Before CKP-108 the preparation refused at
// stage absence.
func TestTransitionUnspawnedLaunchSettlesThroughNeverLaunched(t *testing.T) {
	for _, prepared := range []bool{true, false} {
		t.Run(map[bool]string{true: "prepared", false: "record-only"}[prepared], func(t *testing.T) {
			f, c, _, _ := unspawnedNeverFixture(t, prepared)
			settleUnspawnedThroughNeverLaunched(t, f, c)
		})
	}
}

// The prepared ownership of an older helper has no unspawned record: it may
// have spawned, so it keeps its ambiguous classification and never_launched
// still refuses it.
func TestTransitionPreparedWithoutUnspawnedRecordStillRefused(t *testing.T) {
	f, c, _, _ := unspawnedNeverFixture(t, true)
	m := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID]
	if err := removeUnspawnedRecord(m.p.Workspace, c.Resume.Identity.OperationID, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := unspawnedPreparation(f, c); err == nil {
		t.Fatal("prepared launch without an unspawned record accepted as never launched")
	}
}

// Refusals: the unspawned record must bind the prepared record, no launch
// record may coexist, the boot must be the same, and a live helper other than
// this process is never drained.
func TestTransitionUnspawnedRecordRefusals(t *testing.T) {
	for _, fault := range []string{"other-command", "launched", "live-foreign-helper", "prepared-before-record", "other-boot", "network-ack"} {
		t.Run(fault, func(t *testing.T) {
			f, c, p, record := unspawnedNeverFixture(t, false)
			m := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID]
			id := c.Resume.Identity.OperationID
			switch fault {
			case "other-command":
				p.CommandSHA256 = strings.Repeat("8", 64)
			case "prepared-before-record":
				p.PreparedAtUTC = record.RecordedAt.Add(-time.Second)
			case "other-boot":
				p.BootID = "01234567-89ab-cdef-0123-456789abcdef"
			case "live-foreign-helper":
				// PID 1 is alive and is not this process.
				one, err := ownershipProcess(1)
				if err != nil {
					t.Skip("PID 1 identity unreadable", err)
				}
				p.Helper, record.Helper = one, one
				if err = removeUnspawnedRecord(m.p.Workspace, id, "test"); err != nil {
					t.Fatal(err)
				}
				writeUnspawnedFixtureRecord(t, m.p.Workspace, id+unspawnedSuffix, record)
			case "network-ack":
				dir, err := checkpointDirectory(m.p.Workspace, "checkpoint-network")
				if err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(filepath.Join(dir, id+".ack.json"), []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			writeUnspawnedFixtureRecord(t, m.p.Workspace, id+".prepared.json", p)
			if fault == "launched" {
				hash, _ := p.SHA256()
				launch := LaunchedOwnership{Version: 1, Scope: "persistent_linux_launch", OperationID: id, PreparedSHA256: hash, Process: ProcessIdentity{2000000125, 44}, Executable: ObjectIdentity{1, 9}, LaunchedAt: p.PreparedAtUTC.Add(time.Second)}
				if err := writePersistentLaunched(m.p.Workspace, p, launch); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := unspawnedPreparation(f, c); err == nil {
				t.Fatal("unsafe unspawned launch accepted")
			}
			if names := unspawnedOwnershipNames(t, m.p.Workspace, id); len(names) < 2 {
				t.Fatal("a refused preparation removed records", names)
			}
		})
	}
}

// Crash consistency: an interruption at every settlement step, and an I/O
// failure before or after every durable operation of the settlement, leaves
// a state that a fresh never_launched preparation and execution complete.
func TestTransitionUnspawnedSettlementConvergesAfterEveryInterruption(t *testing.T) {
	steps := []string{"drain", "network_journal", "prepared", "record"}
	for _, step := range append(steps, "unspawned_settled") {
		t.Run("step-"+step, func(t *testing.T) {
			f, c, _, _ := unspawnedNeverFixture(t, true)
			preparation, err := unspawnedPreparation(f, c)
			if err != nil {
				t.Fatal(err)
			}
			interrupted := false
			if step != "unspawned_settled" {
				spawnRefusalHook = func(at string) error {
					if at == step {
						interrupted = true
						return errors.New("interrupted settlement")
					}
					return nil
				}
				t.Cleanup(func() { spawnRefusalHook = nil })
			}
			_, err = f.executeTransitionNeverTerminal(context.Background(), TransitionTerminalExecution{Command: c, Preparation: preparation}, func(at string) error {
				if at == step {
					interrupted = true
					return errors.New("interrupted settlement")
				}
				return nil
			})
			spawnRefusalHook = nil
			if err == nil || !interrupted {
				t.Fatal("step not interrupted", err)
			}
			settleUnspawnedThroughNeverLaunched(t, f, c)
		})
	}
	// Every durable operation the settlement performs, failed before it ran
	// and after it ran (an ambiguous commit).
	f, c, _, _ := unspawnedNeverFixture(t, true)
	var labels []string
	t.Cleanup(func() { durableHook = nil })
	durableHook = func(op durableOp) error {
		if !op.Done && strings.HasPrefix(op.Label, "unspawned:") {
			labels = append(labels, op.Kind+" "+op.Label)
		}
		return nil
	}
	settleUnspawnedThroughNeverLaunched(t, f, c)
	durableHook = nil
	if len(labels) < 4 {
		t.Fatal("settlement durable operations not observed", labels)
	}
	for i := range labels {
		for _, after := range []bool{false, true} {
			t.Run(labels[i]+map[bool]string{false: " before", true: " after"}[after], func(t *testing.T) {
				f, c, _, _ := unspawnedNeverFixture(t, true)
				preparation, err := unspawnedPreparation(f, c)
				if err != nil {
					t.Fatal(err)
				}
				index, failed := -1, false
				durableHook = func(op durableOp) error {
					if !strings.HasPrefix(op.Label, "unspawned:") {
						return nil
					}
					if !op.Done {
						index++
					}
					if index == i && op.Done == after && !failed {
						failed = true
						return unix.EIO
					}
					return nil
				}
				_, err = f.executeTransitionNeverTerminal(context.Background(), TransitionTerminalExecution{Command: c, Preparation: preparation}, nil)
				durableHook = nil
				if err == nil || !failed {
					t.Fatal("durable operation not failed", err, failed)
				}
				settleUnspawnedThroughNeverLaunched(t, f, c)
			})
		}
	}
}

// The spawn commit runs after the guard and before Start. A
// failed commit never starts the child.
func TestGuardedSpawnCommitIsTheLastStepBeforeStart(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var order []string
	command := exec.Command(executable, "-test.run=^TestTransitionGuardedChildProcess$")
	err = startGuardedPersistentCommand(context.Background(), command, func(context.Context) error { order = append(order, "guard"); return nil }, func() error {
		order = append(order, "commit")
		return errors.New("commit failed")
	})
	if err == nil || command.Process != nil || strings.Join(order, ",") != "guard,commit" {
		t.Fatal("failed commit started the child or ran out of order", err, order)
	}
	order = nil
	command = exec.Command(executable, "-test.run=^TestTransitionGuardedChildProcess$")
	err = startGuardedPersistentCommand(context.Background(), command, func(context.Context) error { order = append(order, "guard"); return errors.New("refused") }, func() error {
		order = append(order, "commit")
		return nil
	})
	if err == nil || command.Process != nil || strings.Join(order, ",") != "guard" {
		t.Fatal("refused guard committed or started", err, order)
	}
	for _, tc := range []struct {
		name      string
		wantOrder string
	}{
		{"canceled before guard", ""},
		{"canceled during guard", "guard"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.wantOrder == "" {
				cancel()
			}
			var calls []string
			cmd := exec.Command(executable, "-test.run=^TestTransitionGuardedChildProcess$")
			err := startGuardedPersistentCommand(ctx, cmd, func(context.Context) error {
				calls = append(calls, "guard")
				cancel()
				return nil
			}, func() error {
				calls = append(calls, "commit")
				return nil
			})
			if !errors.Is(err, context.Canceled) || strings.Join(calls, ",") != tc.wantOrder || cmd.Process != nil {
				t.Fatalf("calls %v, process %v, error %v", calls, cmd.Process, err)
			}
		})
	}
}

var _ = executiongrant.GenerateKey

// CKP-108 logging: a provenance refusal names the step that failed, and a
// mismatch names the differing fields, without copying values.
func TestTransitionProvenanceRefusalNamesTheDifference(t *testing.T) {
	g := HostGeneration{Version: 1, BootID: "b", CgroupInode: 1}
	h := g
	h.CgroupInode = 2
	h.Kernel = "other"
	if got := transitionFieldDifference(g, h); got != "differs cgroup_inode kernel" {
		t.Fatal(got)
	}
	if got := transitionFieldDifference(g, g); got != "workspace pin" {
		t.Fatal(got)
	}
	long := HostGeneration{Version: 2, BootID: "x", MachineIDHash: "x", Architecture: "x", Kernel: "x", CPUIdentitySHA256: "x", HelperSHA256: "x", ProfileSHA256: "x", WorkspaceDevice: 9, WorkspaceInode: 9, FilesystemType: 9, CgroupDevice: 9, CgroupInode: 9}
	if got := transitionFieldDifference(HostGeneration{}, long); len(got) > 65 || !strings.HasSuffix(got, " more") || !failureMessagePattern.MatchString(got) {
		t.Fatal("unbounded difference", got)
	}
	f, c, public, observe := transitionProtectedPreparationFixture(t)
	lane := f.qualification.profile.Workspace
	for _, tc := range []struct {
		name    string
		observe qualificationProvenanceObserver
		message string
	}{
		{"lane cgroup", func(ctx context.Context, p Profile) (HostGeneration, checkpoint.Compatibility, error) {
			g, cc, err := observe(ctx, p)
			if p.Workspace == lane {
				g.CgroupInode++
			}
			return g, cc, err
		}, "lane host generation changed: differs cgroup_inode"},
		{"root compatibility", func(ctx context.Context, p Profile) (HostGeneration, checkpoint.Compatibility, error) {
			g, cc, err := observe(ctx, p)
			if p.Workspace != lane {
				cc.HostKernel = "other"
			}
			return g, cc, err
		}, "root compatibility changed: differs host_kernel"},
		{"lane observation", func(ctx context.Context, p Profile) (HostGeneration, checkpoint.Compatibility, error) {
			if p.Workspace == lane {
				return HostGeneration{}, checkpoint.Compatibility{}, withHostDetail("preflight policy", errors.New("fixture"))
			}
			return observe(ctx, p)
		}, "lane host observation: preflight policy"},
	} {
		ctx := context.WithValue(context.Background(), resourceEnvelopeKey{}, resourceEnvelopeConfig{})
		now := time.Now().UTC()
		q := TransitionResumePreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
		_, err := f.prepareTransitionResumeObserved(ctx, q, public, tc.observe)
		if cause := TransitionResumeFailureCause(err); cause.Stage != "transition_provenance" || cause.Message != tc.message {
			t.Fatalf("%s: %+v %v", tc.name, cause, err)
		}
	}
}

// A spawn commit or command.Start that failed without a child leaves the
// launch unspawned: the boot re-records the same record, byte for byte, so its
// deferred settlement (or never_launched) can drain the preparation instead of
// leaving the ambiguous state. A started child is never re-recorded.
func TestTransitionFailedStartStaysUnspawned(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root required: ownership records are root-owned")
	}
	id := strings.Repeat("c", 32)
	hash := strings.Repeat("d", 64)
	guard := func(context.Context) error { return nil }
	for _, fault := range []string{"start", "commit-before-unlink", "commit-after-unlink", "started"} {
		t.Run(fault, func(t *testing.T) {
			workspace := t.TempDir()
			if err := os.Chmod(workspace, 0700); err != nil {
				t.Fatal(err)
			}
			s := &persistentSession{id: id, p: Profile{Workspace: workspace}}
			// A path that cannot be executed: Start fails and leaves no child.
			s.command = exec.Command(filepath.Join(workspace, "no-such-jailer"))
			if err := s.recordUnspawned(hash); err != nil {
				t.Fatal(err)
			}
			original, err := os.ReadFile(filepath.Join(workspace, "persistent-ownership", id+unspawnedSuffix))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { durableHook = nil })
			switch fault {
			case "commit-before-unlink", "commit-after-unlink":
				durableHook = func(op durableOp) error {
					if op.Label == "unspawned:spawn" && op.Kind == "unlink" && op.Done == (fault == "commit-after-unlink") {
						return unix.EIO
					}
					return nil
				}
			}
			err = startGuardedPersistentCommand(context.Background(), s.command, guard, s.releaseUnspawned)
			durableHook = nil
			if err == nil || s.command.Process != nil || s.unspawned {
				t.Fatal("the spawn did not fail as arranged", err, s.command.Process, s.unspawned)
			}
			if fault == "started" {
				// A child exists: the launch is no longer provably unspawned.
				self, findErr := os.FindProcess(os.Getpid())
				if findErr != nil {
					t.Fatal(findErr)
				}
				s.command.Process = self
				if err = s.restoreUnspawnedAfterFailedStart(); err == nil || s.unspawned {
					t.Fatal("a started launch was re-recorded as unspawned", err)
				}
				if _, statErr := os.Lstat(filepath.Join(workspace, "persistent-ownership", id+unspawnedSuffix)); !os.IsNotExist(statErr) {
					t.Fatal("record present after a started child", statErr)
				}
				return
			}
			if err = s.restoreUnspawnedAfterFailedStart(); err != nil || !s.unspawned {
				t.Fatal("failed start not re-recorded as unspawned", err)
			}
			again, err := os.ReadFile(filepath.Join(workspace, "persistent-ownership", id+unspawnedSuffix))
			if err != nil || string(again) != string(original) {
				t.Fatal("the re-recorded record differs", err)
			}
			u, err := readUnspawned(workspace, id)
			if err != nil || u == nil || u.Prepared != nil || u.Record != *s.unspawnedRecord {
				t.Fatal("re-recorded launch unreadable", err, u)
			}
		})
	}
}

// unspawnedRecordWorkspace is a root-owned workspace holding the unspawned
// record of id, written by this process as a guarded boot writes it.
func unspawnedRecordWorkspace(t *testing.T, id string) (Profile, *persistentSession) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root required: ownership records are root-owned")
	}
	workspace := t.TempDir()
	if err := os.Chmod(workspace, 0700); err != nil {
		t.Fatal(err)
	}
	p := Profile{Workspace: workspace}
	s := &persistentSession{id: id, p: p}
	if err := s.recordUnspawned(strings.Repeat("d", 64)); err != nil {
		t.Fatal(err)
	}
	return p, s
}

// Mutation survivors of the #872 review: each check of the unspawned record
// and its settlement, exercised directly.
func TestTransitionUnspawnedRecordChecks(t *testing.T) {
	id := strings.Repeat("c", 32)
	ownership := func(p Profile, name string) string { return filepath.Join(p.Workspace, "persistent-ownership", name) }
	t.Run("record-after-prepared", func(t *testing.T) {
		if os.Geteuid() != 0 {
			t.Skip("root required")
		}
		workspace := t.TempDir()
		os.Chmod(workspace, 0700)
		writeUnspawnedFixtureRecord(t, workspace, id+".prepared.json", map[string]int{"version": 1})
		s := &persistentSession{id: id, p: Profile{Workspace: workspace}}
		if err := s.recordUnspawned(strings.Repeat("d", 64)); err == nil || s.unspawned {
			t.Fatal("unspawned record written after a prepared record", err)
		}
	})
	for _, name := range []string{".launched.json", ".containment.json"} {
		t.Run("coexists"+name, func(t *testing.T) {
			p, _ := unspawnedRecordWorkspace(t, id)
			writeUnspawnedFixtureRecord(t, p.Workspace, id+name, map[string]int{"version": 1})
			if u, err := readUnspawned(p.Workspace, id); err == nil || u != nil {
				t.Fatal("unspawned record accepted beside", name, err)
			}
		})
	}
	t.Run("record-names-another-operation", func(t *testing.T) {
		p, s := unspawnedRecordWorkspace(t, id)
		other := *s.unspawnedRecord
		other.OperationID = strings.Repeat("b", 32)
		if err := removeUnspawnedRecord(p.Workspace, id, "test"); err != nil {
			t.Fatal(err)
		}
		writeUnspawnedFixtureRecord(t, p.Workspace, id+unspawnedSuffix, other)
		if u, err := readUnspawned(p.Workspace, id); err == nil || u != nil {
			t.Fatal("a record of another operation accepted under this name", err)
		}
	})
	t.Run("other-boot", func(t *testing.T) {
		p, s := unspawnedRecordWorkspace(t, id)
		other := *s.unspawnedRecord
		other.BootID = "01234567-89ab-cdef-0123-456789abcdef"
		if err := removeUnspawnedRecord(p.Workspace, id, "test"); err != nil {
			t.Fatal(err)
		}
		writeUnspawnedFixtureRecord(t, p.Workspace, id+unspawnedSuffix, other)
		if u, err := readUnspawned(p.Workspace, id); err == nil || u != nil {
			t.Fatal("a record of another boot accepted", err)
		}
	})
	t.Run("other-expected-hash", func(t *testing.T) {
		p, _ := unspawnedRecordWorkspace(t, id)
		if found, err := settleUnspawned(context.Background(), p, id, strings.Repeat("9", 64)); !found || err == nil {
			t.Fatal("settled a launch other than the inspected one", found, err)
		}
		if _, err := os.Lstat(ownership(p, id+unspawnedSuffix)); err != nil {
			t.Fatal("record removed by a refused settlement", err)
		}
	})
	t.Run("network-request-removed", func(t *testing.T) {
		p, _ := unspawnedRecordWorkspace(t, id)
		dir, err := checkpointDirectory(p.Workspace, "checkpoint-network")
		if err != nil {
			t.Fatal(err)
		}
		if err = writeExclusive(dir, id+".request.json", map[string]int{"version": 1}); err != nil {
			t.Fatal(err)
		}
		u, err := readUnspawned(p.Workspace, id)
		if err != nil || u == nil {
			t.Fatal(err)
		}
		if found, err := settleUnspawned(context.Background(), p, id, u.sha256()); !found || err != nil {
			t.Fatal("record-only settlement", found, err)
		}
		for _, path := range []string{filepath.Join(p.Workspace, "checkpoint-network"), ownership(p, id+unspawnedSuffix)} {
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatal("left after the settlement:", path, err)
			}
		}
	})
	for _, phase := range []string{".ack.json", ".active.json"} {
		t.Run("network"+phase, func(t *testing.T) {
			p, _ := unspawnedRecordWorkspace(t, id)
			dir, err := checkpointDirectory(p.Workspace, "checkpoint-network")
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{".request.json", phase} {
				if err = writeExclusive(dir, id+name, map[string]int{"version": 1}); err != nil {
					t.Fatal(err)
				}
			}
			if found, err := settleUnspawned(context.Background(), p, id, ""); !found || err == nil {
				t.Fatal("an unspawned launch with a guest network phase settled", found, err)
			}
			if _, err := os.Lstat(filepath.Join(dir, id+".request.json")); err != nil {
				t.Fatal("request removed by a refused settlement", err)
			}
		})
	}
	t.Run("record-only-resource-present", func(t *testing.T) {
		if _, err := os.Stat("/.dockerenv"); err != nil {
			t.Skip("creates /run/netns/ac-persistent-<id>: disposable container only")
		}
		p, _ := unspawnedRecordWorkspace(t, id)
		if err := os.MkdirAll("/run/netns", 0755); err != nil {
			t.Skip("cannot create /run/netns", err)
		}
		ns := filepath.Join("/run/netns", "ac-persistent-"+id)
		if err := os.WriteFile(ns, nil, 0600); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Remove(ns) })
		if found, err := settleUnspawned(context.Background(), p, id, ""); !found || err == nil {
			t.Fatal("a record without a prepared pin settled beside an unpinned namespace", found, err)
		}
		if _, err := os.Lstat(ownership(p, id+unspawnedSuffix)); err != nil {
			t.Fatal("record removed by a refused settlement", err)
		}
	})
	t.Run("live-other-process", func(t *testing.T) {
		// A live process that is not this one: a child we start and reap.
		child := exec.Command("sleep", "30")
		if err := child.Start(); err != nil {
			t.Skip("cannot start a child process", err)
		}
		t.Cleanup(func() { child.Process.Kill(); child.Wait() })
		one, err := ownershipProcess(child.Process.Pid)
		if err != nil {
			t.Fatal("child identity", err)
		}
		// The self key names the child, which is alive and is not this process.
		ctx := context.WithValue(context.Background(), spawnRefusalSelfKey{}, one)
		if err = recoveryHelperGone(ctx, one); err == nil {
			t.Fatal("a live helper other than this process was treated as this one")
		}
		self, err := ownershipProcess(os.Getpid())
		if err != nil {
			t.Fatal(err)
		}
		if err = recoveryHelperGone(context.WithValue(context.Background(), spawnRefusalSelfKey{}, self), self); err != nil {
			t.Fatal("this process refused as its own unspawned launch's helper", err)
		}
		if err = recoveryHelperGone(context.Background(), self); err == nil {
			t.Fatal("a live helper accepted without the self key")
		}
	})
}

// Without an unspawned record, never_launched still requires the runtime
// objects absent: CKP-108 relaxes that only for a launch with its record.
func TestTransitionNeverWithoutRecordRequiresRuntimeObjectsAbsent(t *testing.T) {
	if _, err := os.Stat("/.dockerenv"); err != nil {
		t.Skip("creates /run/netns/ac-persistent-<id>: disposable container only")
	}
	f, c, _, _ := unspawnedNeverFixture(t, false)
	m := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID]
	id := c.Resume.Identity.OperationID
	if err := removeUnspawnedRecord(m.p.Workspace, id, "test"); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll("/run/netns", 0755); err != nil {
		t.Skip("cannot create /run/netns", err)
	}
	ns := filepath.Join("/run/netns", "ac-persistent-"+id)
	if err := os.WriteFile(ns, nil, 0600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(ns) })
	if _, err := unspawnedPreparation(f, c); err == nil {
		t.Fatal("never_launched accepted a launch whose namespace remains, without an unspawned record")
	}
	if err := os.Remove(ns); err != nil {
		t.Fatal(err)
	}
	settleUnspawnedThroughNeverLaunched(t, f, c)
}

func TestGuardedSpawnCanceledDuringCommit(t *testing.T) {
	id := strings.Repeat("c", 32)
	p, s := unspawnedRecordWorkspace(t, id)
	original := *s.unspawnedRecord
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	s.command = exec.Command(executable, "-test.run=^TestTransitionGuardedChildProcess$")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	err = startGuardedPersistentCommand(ctx, s.command, func(context.Context) error { return nil }, func() error {
		if err := s.releaseUnspawned(); err != nil {
			return err
		}
		cancel()
		return nil
	})
	if s.command.Process != nil {
		_ = s.command.Wait()
		t.Fatal("started child after cancellation during commit")
	}
	if !errors.Is(err, context.Canceled) || s.unspawned {
		t.Fatal("expected cancellation after record release", err, s.unspawned)
	}
	if err := s.restoreUnspawnedAfterFailedStart(); err != nil {
		t.Fatal(err)
	}
	u, err := readUnspawned(p.Workspace, id)
	if err != nil || !s.unspawned || u == nil || u.Prepared != nil || u.Record != original {
		t.Fatal("failed to restore original unspawned record", err, u)
	}
}
