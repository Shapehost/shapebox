//go:build linux

package hostruntime

// Two chained transitions (#498 review follow-up): the settled-successor
// projection, K.2 collection of each link and the K.3 cleanup of the whole
// lineage, each replayed after a crash. The HJ sequences below run them
// through the power-loss, I/O-error and process-death matrices.

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

const twoLinkDiskMiB = 2 * m5G3ChainDiskMiB

// twoLinkCleanupCommand is K.3 for both links: the three captures, both
// transition edges, both predecessor disposals; the lineage's current
// runtime is T2 (C2 is not resumed).
func twoLinkCleanupCommand(t *testing.T, c transitionTwoLinkChain, edges []TransitionCleanupEdge) TransitionCleanupCommand {
	t.Helper()
	g, err := readCheckpointAccountingProjection(context.Background(), c.m.p)
	if err != nil {
		t.Fatal(err)
	}
	var refs []checkpoint.ResumeRetirementDisposalReference
	type history struct {
		id string
		o  checkpoint.Ownership
	}
	histories := []history{{c.r.Command.Manifest.CheckpointID, c.owner.PriorOwnership}, {c.r2.Command.Manifest.CheckpointID, c.owner2.PriorOwnership}, {c.successor2.Manifest.CheckpointID, g.owners[c.successor2.Command.Source.SuspendOperationID]}}
	sort.Slice(histories, func(i, j int) bool { return histories[i].id < histories[j].id })
	for _, h := range histories {
		r, complete := checkpointOwnerDisposalRefs(g, h.o)
		if !complete {
			t.Fatal("disposal references incomplete", h.id)
		}
		refs = append(refs, r...)
	}
	if len(refs) != 2 {
		t.Fatal("expected both predecessor disposals", len(refs))
	}
	t2 := c.r2.Command
	src := c.r.Command.Manifest.Source
	pins := []CheckpointPin{{c.r.Command.Manifest.CheckpointID, c.r.Command.ManifestSHA256}, {t2.Manifest.CheckpointID, t2.ManifestSHA256}, {c.successor2.Manifest.CheckpointID, c.successor2.Manifest.SHA256()}}
	sort.Slice(pins, func(i, j int) bool { return pins[i].CheckpointID < pins[j].CheckpointID })
	if edges == nil {
		edges = []TransitionCleanupEdge{{Resume: c.r.Command, Ownership: c.owner}, {Resume: t2, Ownership: c.owner2}}
	}
	return TransitionCleanupCommand{Version: 1, OperationID: strings.Repeat("e6", 16), NodeGenerationSHA256: t2.Identity.NodeGenerationSHA256, MachineID: src.MachineID, NodeID: src.NodeID, StartOperationID: t2.Identity.OperationID, StartCommandSHA256: t2.SHA256(), DiskOwnerOperationID: src.DiskOwnerOperationID, ProfileSHA256: t2.ProfileSHA256, Checkpoints: pins, Transitions: edges, ResumeDisposals: refs, IssuedAt: time.Now().UTC()}
}

func (c transitionTwoLinkChain) collect(t *testing.T, link int) TransitionCollectCommand {
	t.Helper()
	if link == 1 {
		return twoLinkCollectCommand(t, c.m, c.r, c.owner, c.transitionSuccessorChain.successor, strings.Repeat("c3", 16))
	}
	return twoLinkCollectCommand(t, c.m, c.r2, c.owner2, c.successor2, strings.Repeat("c4", 16))
}

// Both edges settle only with both successors: a running second transition,
// or one whose successor receipt is missing, keeps compute held and every
// ordinary consumer fenced. Once both settle, ordinary resume of the last
// successor passes every fleet and manager gate (it stops at the backend's
// own start, as in the one-link test), while the first successor, now owned
// by T2, stays unresumable.
func TestTwoTransitionChainProjectionSettlesOnlyWithBothSuccessors(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("protected checkpoint fixtures require Linux root")
	}
	ctx := context.Background()
	unsettled := func(t *testing.T, c transitionTwoLinkChain) {
		t.Helper()
		g, err := readCheckpointAccountingProjection(ctx, c.m.p)
		if err != nil || !g.active || transitionHistorySettled(g) {
			t.Fatal("unsettled second link released compute or settled", g.active, err)
		}
		if _, err = readCheckpointSuccessorProjection(ctx, c.m.p); !errors.Is(err, ErrRecoveryRequired) {
			t.Fatal("ordinary consumer opened beside an unsettled second transition", err)
		}
	}
	t.Run("second-running", func(t *testing.T) {
		c := transitionTwoLinkChainFixture(t, twoLinkDiskMiB, false)
		unsettled(t, c)
		// The first link alone is still settled.
		g, _ := readCheckpointAccountingProjection(ctx, c.m.p)
		if !transitionSuccessorSettled(g, g.transitionOwners[c.r.Command.Manifest.Source.SuspendOperationID]) {
			t.Fatal("first link unsettled by the second transition")
		}
	})
	t.Run("second-successor-receipt-missing", func(t *testing.T) {
		c := transitionTwoLinkChainFixture(t, twoLinkDiskMiB, true)
		if err := os.Remove(filepath.Join(c.m.p.Workspace, "persistent-checkpoints", c.successor2.Command.Source.SuspendOperationID+".suspended.json")); err != nil {
			t.Fatal(err)
		}
		unsettled(t, c)
	})
	t.Run("first-successor-receipt-missing", func(t *testing.T) {
		c := transitionTwoLinkChainFixture(t, twoLinkDiskMiB, true)
		// The second link was built on S1; without its receipt the first
		// edge (and so the history) is unsettled even though T2 settled.
		if err := os.Remove(filepath.Join(c.m.p.Workspace, "persistent-checkpoints", c.transitionSuccessorChain.successor.Command.Source.SuspendOperationID+".suspended.json")); err != nil {
			t.Fatal(err)
		}
		g, err := readCheckpointAccountingProjection(ctx, c.m.p)
		if err == nil && transitionHistorySettled(g) {
			t.Fatal("history settled without the first successor receipt")
		}
	})
	t.Run("settled", func(t *testing.T) {
		c := transitionTwoLinkChainFixture(t, twoLinkDiskMiB, true)
		c.reopened(t)
		g, err := readCheckpointAccountingProjection(ctx, c.m.p)
		if err != nil || g.active || !transitionHistorySettled(g) || len(g.transitionOwners) != 2 {
			t.Fatal("two settled links", g.active, len(g.transitionOwners), err)
		}
		for _, o := range g.transitionOwners {
			if !transitionSuccessorSettled(g, o) {
				t.Fatal("link unsettled", o.CheckpointID)
			}
		}
		if _, err = readCheckpointSuccessorProjection(ctx, c.m.p); err != nil {
			t.Fatal("successor projection", err)
		}
		// In-memory states no writer produces (as the one-link
		// TestTransitionSuccessorSettlementIsExact): the second successor's
		// exit substituted, or that successor attributed to the first link.
		s2 := c.successor2.Command.Source.SuspendOperationID
		for label, change := range map[string]func(*SuspendResult, *SuspendCommand){
			"second-successor-exit": func(s *SuspendResult, _ *SuspendCommand) { s.SourceExit.ReceiptSHA256 = strings.Repeat("5", 64) },
			"second-successor-on-first-link": func(s *SuspendResult, cmd *SuspendCommand) {
				s.Command.Source.StartOperationID = c.r.Command.Identity.OperationID
				cmd.Source.StartOperationID = c.r.Command.Identity.OperationID
			},
		} {
			forged := g
			forged.suspended = map[string]SuspendResult{}
			forged.suspends = map[string]SuspendCommand{}
			for id, v := range g.suspended {
				forged.suspended[id] = v
			}
			for id, v := range g.suspends {
				forged.suspends[id] = v
			}
			r, cmd := forged.suspended[s2], forged.suspends[s2]
			change(&r, &cmd)
			forged.suspended[s2], forged.suspends[s2] = r, cmd
			if transitionHistorySettled(forged) {
				t.Fatal("history settled with", label)
			}
		}
		if _, err = readCheckpointProjection(ctx, c.m.p); !errors.Is(err, ErrRecoveryRequired) {
			t.Fatal("legacy consumers lost the transition fence", err)
		}
		if active, r := c.usage(t); active != 0 || r.VCPUs != 0 || r.MemoryMiB != 0 {
			t.Fatal("two settled links hold compute", active, r)
		}
		// The first successor's ordinary resume was retired and T2 owns C1.
		if _, err = c.fleet.resume(ctx, c.resume, observeSuccessorCompatibility(c.resume)); err == nil || resumeStage(err) == "backend_start" {
			t.Fatal("first successor resumed after the second transition", resumeStage(err), err)
		}
		c.reopened(t)
		_, err = c.fleet.resume(ctx, c.resume2, observeSuccessorCompatibility(c.resume2))
		if stage := resumeStage(err); stage != "backend_start" {
			t.Fatalf("second successor resume stopped at %s: %v", stage, err)
		}
		store, err := checkpoint.OpenReader(filepath.Join(c.m.p.Workspace, "checkpoint-artifacts"))
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		o, err := store.Ownership(ctx, c.successor2.Manifest.CheckpointID, c.successor2.Manifest.SHA256())
		if err != nil || o.Phase != "resume_claimed" || o.Resume == nil || *o.Resume != c.resume2.ResumeIdentity() {
			t.Fatal("second successor claim", o.Phase, err)
		}
	})
}

// Each link's K.2 collection binds exactly its own successor and replays; the
// K.3 cleanup binds both edges and replays, whether or not K.2 ran first.
func TestTwoTransitionChainCollectsBothLinksAndCleansUp(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("protected checkpoint fixtures require Linux root")
	}
	ctx := context.Background()
	for _, order := range [][]int{{1, 2}, {2, 1}, {}} {
		name := "cleanup-only"
		if len(order) > 0 {
			name = "collect-" + map[int]string{1: "first", 2: "second"}[order[0]] + "-link-first"
		}
		t.Run(name, func(t *testing.T) {
			c := transitionTwoLinkChainFixture(t, twoLinkDiskMiB, true)
			c.reopened(t)
			_, before := c.usage(t)
			for _, link := range order {
				collect := c.collect(t, link)
				// A link's collection names its own successor; the other
				// link's successor is refused before any mutation.
				wrong := collect
				if link == 1 {
					wrong.Successor = c.successor2
				} else {
					wrong.Successor = c.transitionSuccessorChain.successor
				}
				// Nor a substituted receipt of its own successor capture.
				receipt := collect
				receipt.Successor.CompletedAt = receipt.Successor.CompletedAt.Add(time.Second)
				exit := collect
				exit.Successor.SourceExit.ReceiptSHA256 = strings.Repeat("5", 64)
				for label, bad := range map[string]TransitionCollectCommand{"other-link-successor": wrong, "successor-receipt-substituted": receipt, "successor-exit-substituted": exit} {
					if _, err := c.m.CollectTransitionCheckpoint(ctx, bad); !errors.Is(err, ErrRecoveryRequired) && !errors.Is(err, ErrInvalid) {
						t.Fatal("collection accepted", label, link, err)
					}
				}
				r, err := c.m.CollectTransitionCheckpoint(ctx, collect)
				if err != nil || !r.ValidFor(collect) {
					t.Fatal("K.2 collection of link", link, err)
				}
				if again, err := c.m.CollectTransitionCheckpoint(ctx, collect); err != nil || again.SHA256() != r.SHA256() {
					t.Fatal("K.2 replay of link", link, err)
				}
				if _, after := c.usage(t); after.DiskMiB != before.DiskMiB-3*c.copyMiB {
					t.Fatal("K.2 of link released", link, before.DiskMiB-after.DiskMiB)
				} else {
					before = after
				}
				g, err := readCheckpointAccountingProjection(ctx, c.m.p)
				if err != nil || !transitionHistorySettled(g) {
					t.Fatal("collection unsettled the history", link, err)
				}
			}
			g, err := readCheckpointAccountingProjection(ctx, c.m.p)
			if err != nil {
				t.Fatal(err)
			}
			cleanup := twoLinkCleanupCommand(t, c, nil)
			if !cleanup.Valid() || !transitionCleanupMatches(cleanup, profileHash(c.m.p), g) {
				t.Fatal("cleanup command does not bind the two-link lineage", cleanup.Valid())
			}
			// Neither edge alone, nor the first link's runtime as current,
			// binds the lineage.
			for label, bad := range map[string]TransitionCleanupCommand{
				"first-edge-only":  twoLinkCleanupCommand(t, c, []TransitionCleanupEdge{{Resume: c.r.Command, Ownership: c.owner}}),
				"second-edge-only": twoLinkCleanupCommand(t, c, []TransitionCleanupEdge{{Resume: c.r2.Command, Ownership: c.owner2}}),
				"edges-swapped":    twoLinkCleanupCommand(t, c, []TransitionCleanupEdge{{Resume: c.r.Command, Ownership: c.owner2}, {Resume: c.r2.Command, Ownership: c.owner}}),
				"first-edge-twice": twoLinkCleanupCommand(t, c, []TransitionCleanupEdge{{Resume: c.r.Command, Ownership: c.owner}, {Resume: c.r.Command, Ownership: c.owner}, {Resume: c.r2.Command, Ownership: c.owner2}}),
				// T2's owner as it was before its successor suspend.
				"second-edge-running-ownership": twoLinkCleanupCommand(t, c, []TransitionCleanupEdge{{Resume: c.r.Command, Ownership: c.owner}, {Resume: c.r2.Command, Ownership: c.running2}}),
				"first-edge-ownership-revision": func() TransitionCleanupCommand {
					o := c.owner
					o.Revision++
					return twoLinkCleanupCommand(t, c, []TransitionCleanupEdge{{Resume: c.r.Command, Ownership: o}, {Resume: c.r2.Command, Ownership: c.owner2}})
				}(),
				// A substituted T1 command with an ownership bound to it.
				"first-edge-pair-substituted": func() TransitionCleanupCommand {
					r := c.r.Command
					r.IssuedAt = r.IssuedAt.Add(time.Second)
					o := c.owner
					o.Resume = r.ResumeIdentity()
					return twoLinkCleanupCommand(t, c, []TransitionCleanupEdge{{Resume: r, Ownership: o}, {Resume: c.r2.Command, Ownership: c.owner2}})
				}(),
				"first-edge-resume-substituted": func() TransitionCleanupCommand {
					r := c.r.Command
					r.IssuedAt = r.IssuedAt.Add(time.Second)
					return twoLinkCleanupCommand(t, c, []TransitionCleanupEdge{{Resume: r, Ownership: c.owner}, {Resume: c.r2.Command, Ownership: c.owner2}})
				}(),
				"first-runtime-current": func() TransitionCleanupCommand {
					x := cleanup
					x.StartOperationID, x.StartCommandSHA256, x.NodeGenerationSHA256 = c.r.Command.Identity.OperationID, c.r.Command.SHA256(), c.r.Command.Identity.NodeGenerationSHA256
					return x
				}(),
				"one-disposal": func() TransitionCleanupCommand {
					x := cleanup
					x.ResumeDisposals = x.ResumeDisposals[:1]
					return x
				}(),
			} {
				if bad.Valid() && transitionCleanupMatches(bad, profileHash(c.m.p), g) {
					t.Fatal("cleanup bound a partial lineage:", label)
				}
				t.Logf("%s refused by %s", label, map[bool]string{true: "the lineage match", false: "command validity"}[bad.Valid()])
			}
			done, err := c.m.CleanupTransitionCheckpoint(ctx, cleanup)
			if err != nil || !done.ValidFor(cleanup) {
				t.Fatal("K.3 cleanup", err)
			}
			if again, err := c.m.CleanupTransitionCheckpoint(ctx, cleanup); err != nil || snapshotHash(again) != snapshotHash(done) {
				t.Fatal("K.3 cleanup replay", err)
			}
			if active, r := c.usage(t); active != 0 || r != (fleetResources{}) {
				t.Fatal("cleaned two-link machine still accounted", active, r)
			}
			for _, d := range []string{"checkpoint-captures", "persistent-disks"} {
				entries, err := os.ReadDir(filepath.Join(c.m.p.Workspace, d))
				if err != nil || len(entries) != 0 {
					t.Fatal("cleanup left", d, len(entries), err)
				}
			}
		})
	}
}

// Retry after a crash: a crash child dies inside the first link's
// collection, inside the second's, and inside the cleanup that follows
// them; a fresh helper replays each to the same receipt (the matrices below
// cover every durable operation).
func TestTwoTransitionChainReplaysAfterACrashInEachStep(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("protected checkpoint fixtures require Linux root")
	}
	for _, step := range []string{"collect-1", "collect-2", "cleanup"} {
		t.Run(step, func(t *testing.T) {
			c, k := twoLinkCase(t, step)
			fx := hjTransitionCollectFrom(t, c.m, k)
			// Die at the middle of the step's journal operations.
			probe, k2 := twoLinkCase(t, step)
			log, err := hjLogOps(t, func() error {
				_, err := k2.run(context.Background(), probe.m)
				return err
			})
			if err != nil || len(log.ops) < 4 {
				t.Fatal("probe run", len(log.ops), err)
			}
			hjReleaseLock(t, c.m)
			raw, err := json.Marshal(k)
			if err != nil {
				t.Fatal(err)
			}
			input := filepath.Join(t.TempDir(), "two-link.json")
			if err = os.WriteFile(input, raw, 0600); err != nil {
				t.Fatal(err)
			}
			at := len(log.ops) / 2
			child := exec.Command(os.Args[0], "-test.run=^TestTransitionCollectCrashChild$", "-test.v", "-test.count=1")
			child.Env = append(os.Environ(), transitionCollectCrashEnv+"="+input, journalDeathEnv+"="+strconv.Itoa(at))
			output, err := child.CombinedOutput()
			status, ok := child.ProcessState.Sys().(syscall.WaitStatus)
			if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL || !strings.Contains(string(output), "journal-death-reached") {
				t.Fatalf("crash child did not die at operation %d: %v\n%s", at, err, output)
			}
			label := strings.TrimSpace(string(output)[strings.LastIndex(string(output), "journal-death-reached"):])
			digest, err := hjReplay(fx)
			if err != nil {
				t.Fatal("replay after a crash before", label, err)
			}
			if got, found, err := fx.lookup(); err != nil || !found || got != digest {
				t.Fatal("replayed receipt not durable", found, err)
			}
		})
	}
}

// twoLinkCase builds a fresh two-link chain at the given step: K.2 of link 1,
// K.2 of link 2 (after link 1), or K.3 (after both collections).
func twoLinkCase(t *testing.T, step string) (transitionTwoLinkChain, transitionCollectCase) {
	t.Helper()
	ctx := context.Background()
	c := transitionTwoLinkChainFixture(t, twoLinkDiskMiB, true)
	c.reopened(t)
	k := transitionCollectCase{Profile: c.m.p}
	switch step {
	case "collect-1":
		x := c.collect(t, 1)
		k.Collect = &x
	case "collect-2":
		if _, err := c.m.CollectTransitionCheckpoint(ctx, c.collect(t, 1)); err != nil {
			t.Fatal(err)
		}
		x := c.collect(t, 2)
		k.Collect = &x
	case "cleanup":
		for link := 1; link <= 2; link++ {
			if _, err := c.m.CollectTransitionCheckpoint(ctx, c.collect(t, link)); err != nil {
				t.Fatal(err)
			}
		}
		x := twoLinkCleanupCommand(t, c, nil)
		k.Cleanup = &x
	case "cleanup-direct":
		x := twoLinkCleanupCommand(t, c, nil)
		k.Cleanup = &x
	default:
		t.Fatal("unknown step", step)
	}
	hjReleaseLock(t, c.m)
	return c, k
}

func hjTwoLink(step string) func(t *testing.T) *hjFixture {
	return func(t *testing.T) *hjFixture {
		if os.Geteuid() != 0 {
			t.Skip("protected checkpoint fixtures require Linux root")
		}
		c, k := twoLinkCase(t, step)
		return hjTransitionCollectFrom(t, c.m, k)
	}
}

func hjTwoLinkDeath(step string) func(t *testing.T) hjDeathCase {
	return func(t *testing.T) hjDeathCase {
		if os.Geteuid() != 0 {
			t.Skip("protected checkpoint fixtures require Linux root")
		}
		c, k := twoLinkCase(t, step)
		return hjDeathCase{k, transitionCollectCrashEnv, "TestTransitionCollectCrashChild", t.TempDir(), hjTransitionCollectFrom(t, c.m, k)}
	}
}
