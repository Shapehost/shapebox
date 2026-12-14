//go:build linux

package serviceinstall

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/shapehost/shapebox/internal/guestexec"
	"github.com/shapehost/shapebox/internal/hostpath"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"time"
)

// Conservative drain verification: unsupported historical restart journals are
// retained for explicit investigation, never interpreted as proof of no runtime.
func forwardingRuntimeDrained(ctx context.Context) error {
	return forwardingRuntimeDrainedAt(ctx, configRoot+"/smoke-profile.json")
}

// forwardingRuntimeDrainedAt is forwardingRuntimeDrained over the helper
// profile at path (the installed configRoot file in production).
func forwardingRuntimeDrainedAt(ctx context.Context, path string) error {
	if e := forwardingRuntimeResidue(ctx); e != nil {
		return e
	}
	return forwardingWorkspaceDrainedAt(ctx, path)
}

// forwardingRuntimeDrainedExceptHeld is forwardingRuntimeDrained whose
// workspace half is forwardingWorkspaceDrainedExceptHeld: the runtime
// cgroups and the owned namespaces are checked unchanged.
func forwardingRuntimeDrainedExceptHeld(ctx context.Context, skip []string, held string) error {
	if e := forwardingRuntimeResidue(ctx); e != nil {
		return e
	}
	return forwardingWorkspaceDrainedExceptHeld(ctx, skip, held)
}

// forwardingRuntimeResidue is the runtime half of the drain verifier: no
// process in the runtime cgroups and no owned network namespace.
func forwardingRuntimeResidue(ctx context.Context) error {
	for _, root := range forwardingCgroupRoots {
		if _, e := os.Lstat(root); os.IsNotExist(e) {
			continue
		} else if e != nil {
			return e
		}
		count := 0
		e := filepath.WalkDir(root, func(path string, d os.DirEntry, e error) error {
			if e != nil {
				return e
			}
			if !d.IsDir() {
				return nil
			}
			count++
			if count > 8 {
				return ErrRecoveryRequired
			}
			rel, _ := filepath.Rel(root, path)
			if rel != "." && rel != "supervisor" && rel != "smoke" && rel != "persistent" {
				return ErrRecoveryRequired
			}
			b, e := os.ReadFile(filepath.Join(path, "cgroup.procs"))
			if e != nil || strings.TrimSpace(string(b)) != "" {
				return ErrRecoveryRequired
			}
			return ctx.Err()
		})
		if e != nil {
			return errors.New("runtime cgroup residue blocks forwarding recovery")
		}
	}
	entries, e := os.ReadDir("/run/netns")
	if e != nil && !os.IsNotExist(e) {
		return e
	}
	if len(entries) > 1024 {
		return ErrRecoveryRequired
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "ac-") {
			return errors.New("owned runtime namespace blocks forwarding recovery")
		}
	}
	return nil
}

// forwardingWorkspaceDrained is the installed-workspace half of the drain
// verifier. It does not inspect cgroups, so it can run while the helper serves.
func forwardingWorkspaceDrained(ctx context.Context) error {
	return forwardingWorkspaceDrainedAt(ctx, configRoot+"/smoke-profile.json")
}

// forwardingWorkspaceDrainedAt is forwardingWorkspaceDrained over the helper
// profile at path; an absent profile means no installed workspace.
func forwardingWorkspaceDrainedAt(ctx context.Context, path string) error {
	if _, e := os.Lstat(path); os.IsNotExist(e) {
		return nil
	} else if e != nil {
		return e
	}
	p, e := hostruntime.LoadProfileForInspection(path)
	if e != nil {
		return e
	}
	return drainedWorkspace(ctx, p.Workspace)
}

// forwardingWorkspaceDrainedExcept is forwardingWorkspaceDrained with an
// exact set of fleet entries left out of the walk (abandonedFleetPaths).
func forwardingWorkspaceDrainedExcept(ctx context.Context, skip []string) error {
	paths, e := abandonedFleetPaths(skip)
	if e != nil {
		return e
	}
	p, e := hostruntime.LoadProfileForInspection(configRoot + "/smoke-profile.json")
	if e != nil {
		return e
	}
	return drainedWorkspaceExcept(ctx, p.Workspace, paths)
}

func forwardingWorkspaceDrainedExceptHeld(ctx context.Context, skip []string, held string) error {
	paths, e := abandonedFleetPaths(skip)
	if e != nil {
		return e
	}
	p, e := hostruntime.LoadProfileForInspection(configRoot + "/smoke-profile.json")
	if e != nil {
		return e
	}
	return drainedWorkspaceExceptHeld(ctx, p.Workspace, paths, held)
}

// forwardingWorkspaceDrainedExceptStaged is forwardingWorkspaceDrainedExcept
// whose pool may hold exactly one staged, never-activated allocation
// (VerifyForwardingWorkspaceDrainedExceptStaged).
func forwardingWorkspaceDrainedExceptStaged(ctx context.Context, skip []string, staged string) error {
	paths, e := abandonedFleetPaths(skip)
	if e != nil {
		return e
	}
	p, e := hostruntime.LoadProfileForInspection(configRoot + "/smoke-profile.json")
	if e != nil {
		return e
	}
	return drainedWorkspaceExceptPool(ctx, p.Workspace, paths, stagedPool(staged))
}

// forwardingPreparedExceptStaged is VerifyIPv4ForwardingPreparedExceptStaged.
func forwardingPreparedExceptStaged(ctx context.Context, path, staged string) (hostruntime.StagedPersistentNetwork, error) {
	c, sha, e := loadNetworkConfig(path)
	if e != nil {
		return hostruntime.StagedPersistentNetwork{}, e
	}
	p, e := hostruntime.LoadProfileForInspection(configRoot + "/smoke-profile.json")
	if e != nil {
		return hostruntime.StagedPersistentNetwork{}, e
	}
	h, e := hostruntime.InspectStagedPersistentNetwork(ctx, p.Workspace, staged)
	if e != nil {
		return hostruntime.StagedPersistentNetwork{}, fmt.Errorf("the staged network allocation %s is not exactly the product's closed stage: %w", staged, e)
	}
	io, e := newForwardingIO()
	if e != nil {
		return hostruntime.StagedPersistentNetwork{}, e
	}
	now, e := io.Observe(ctx)
	if e != nil {
		return hostruntime.StagedPersistentNetwork{}, e
	}
	if e = verifyForwardingJournalExceptHeld(filepath.Join(c.DataDir, "service-network", now.BootID), sha, now, hostruntime.HeldPersistentNetwork{ID: h.ID, HostLink: h.HostLink, HostIfIndex: h.HostIfIndex}, readInterfaceAlias); e != nil {
		return hostruntime.StagedPersistentNetwork{}, e
	}
	return h, nil
}

// releaseStagedNetwork is ReleaseAbandonedStagedNetwork.
func releaseStagedNetwork(ctx context.Context, staged string, want hostruntime.StagedPersistentNetwork) error {
	p, e := hostruntime.LoadProfileForInspection(configRoot + "/smoke-profile.json")
	if e != nil {
		return e
	}
	return hostruntime.ReleaseStagedPersistentNetwork(ctx, p.Workspace, staged, want)
}

// forwardingPreparedExceptHeld is VerifyIPv4ForwardingPreparedExceptHeld.
func forwardingPreparedExceptHeld(ctx context.Context, path, held string) (hostruntime.HeldPersistentNetwork, error) {
	c, sha, e := loadNetworkConfig(path)
	if e != nil {
		return hostruntime.HeldPersistentNetwork{}, e
	}
	p, e := hostruntime.LoadProfileForInspection(configRoot + "/smoke-profile.json")
	if e != nil {
		return hostruntime.HeldPersistentNetwork{}, e
	}
	h, e := hostruntime.InspectHeldPersistentNetwork(ctx, p.Workspace, held)
	if e != nil {
		return hostruntime.HeldPersistentNetwork{}, fmt.Errorf("the held network allocation %s is not exactly the product's: %w", held, e)
	}
	io, e := newForwardingIO()
	if e != nil {
		return hostruntime.HeldPersistentNetwork{}, e
	}
	now, e := io.Observe(ctx)
	if e != nil {
		return hostruntime.HeldPersistentNetwork{}, e
	}
	if e = verifyForwardingJournalExceptHeld(filepath.Join(c.DataDir, "service-network", now.BootID), sha, now, h, readInterfaceAlias); e != nil {
		return hostruntime.HeldPersistentNetwork{}, e
	}
	return h, nil
}

// verifyForwardingJournalExceptHeld is verifyForwardingJournal over now
// without exactly h's host link (withoutHeldLink).
func verifyForwardingJournalExceptHeld(dir, sha string, now ForwardingSnapshot, h hostruntime.HeldPersistentNetwork, alias func(string) (string, error)) error {
	if h.HostLink != hostruntime.HeldHostLink(h.ID) || !heldClaimID.MatchString(h.ID) || hostpath.Component(h.HostLink) != nil {
		return fmt.Errorf("%w: the held host link %q is not claim %q's", ErrRecoveryRequired, h.HostLink, h.ID)
	}
	got, e := alias(h.HostLink)
	if e != nil {
		return fmt.Errorf("%w: the held host link %s's alias is unreadable: %v", ErrRecoveryRequired, h.HostLink, e)
	}
	rest, e := withoutHeldLink(now, h.HostLink, h.HostIfIndex, hostruntime.HostLinkAliasPrefix+h.ID, got)
	if e != nil {
		return e
	}
	return verifyForwardingJournal(dir, sha, rest)
}

// readInterfaceAlias reads a host interface's alias from sysfs (read-only;
// the kernel bounds an alias to IFALIASZ, 256 bytes).
func readInterfaceAlias(name string) (string, error) {
	if !interfaceName.MatchString(name) || hostpath.Component(name) != nil {
		return "", errors.New("unsafe interface")
	}
	b, e := os.ReadFile("/sys/class/net/" + name + "/ifalias")
	if e != nil {
		return "", e
	}
	if len(b) > 257 {
		return "", errors.New("oversized interface alias")
	}
	return strings.TrimSuffix(string(b), "\n"), nil
}

func drainedWorkspace(ctx context.Context, workspace string) error {
	return drainedWorkspaceExcept(ctx, workspace, nil)
}

// drainedWorkspaceExcept walks the workspace like drainedWorkspace but does
// not enter or interpret the workspace-relative paths in skip. Every skipped
// path must exist and be seen exactly once (a skip that matches nothing is a
// binding error, not a pass). A nil skip is the full verifier.
func drainedWorkspaceExcept(ctx context.Context, workspace string, skip map[string]bool) error {
	return drainedWorkspaceExceptHeld(ctx, workspace, skip, "")
}

// drainedWorkspaceExceptHeld is drainedWorkspaceExcept that, when held is
// not empty, also accepts exactly that one unreleased, active persistent
// network allocation (VerifyForwardingWorkspaceDrainedExceptHeld).
func drainedWorkspaceExceptHeld(ctx context.Context, workspace string, skip map[string]bool, held string) error {
	var pool *poolExemption
	if held != "" {
		pool = &poolExemption{id: held, verify: hostruntime.VerifyReleasedPersistentNetworkHistoryExcept}
	}
	return drainedWorkspaceExceptPool(ctx, workspace, skip, pool)
}

// poolExemption is the one unreleased pool allocation a teardown drain may
// see in the workspace's own pool: the w3pp-e4 live VMM's active claim
// (VerifyReleasedPersistentNetworkHistoryExcept) or the w5ppp-i5 transition
// launch's staged claim (VerifyReleasedPersistentNetworkHistoryExceptStaged).
type poolExemption struct {
	id     string
	verify func(workspace, id string) error
}

func stagedPool(staged string) *poolExemption {
	return &poolExemption{id: staged, verify: hostruntime.VerifyReleasedPersistentNetworkHistoryExceptStaged}
}

func drainedWorkspaceExceptPool(ctx context.Context, workspace string, skip map[string]bool, pool *poolExemption) error {
	if e := rootPath(workspace, true); e != nil {
		return e
	}
	seen := map[string]bool{}
	if e := drainedWorkspaceWalk(ctx, workspace, skip, seen, pool); e != nil {
		return e
	}
	if len(seen) != len(skip) {
		return fmt.Errorf("%w: an exempted workspace path is missing", ErrRecoveryRequired)
	}
	if pool != nil {
		// The walk verifies the pool only if its directory exists. The
		// exempted claim must be there: a missing pool (or claim) refuses
		// here, at plan, not after the helper stop. Read-only.
		if e := pool.verify(workspace, pool.id); e != nil {
			return e
		}
	}
	return nil
}

func drainedWorkspaceWalk(ctx context.Context, workspace string, skip, seen map[string]bool, pool *poolExemption) error {
	checkpointHistories := map[string]*hostruntime.CheckpointDrainHistory{}
	// settledSuspends marks an owner whose whole checkpoint history is settled
	// suspend aborts (CKP-105 S5a): its history is nil, so its runtimes,
	// routes and disks are judged by the ordinary rules, and only the
	// families VerifySettledSuspendHistory verified are skipped.
	settledSuspends := map[string]bool{}
	checkpointHistory := func(owner string) (*hostruntime.CheckpointDrainHistory, error) {
		if value, ok := checkpointHistories[owner]; ok {
			return value, nil
		}
		_, e := os.Lstat(filepath.Join(owner, "persistent-checkpoints"))
		if os.IsNotExist(e) {
			checkpointHistories[owner] = nil
			return nil, nil
		}
		if e != nil {
			return nil, e
		}
		var value hostruntime.CheckpointDrainHistory
		_, transitionErr := os.Lstat(filepath.Join(owner, "checkpoint-transition-deletions"))
		_, ordinaryErr := os.Lstat(filepath.Join(owner, "ordinary-resume-cleanups"))
		if transitionErr == nil {
			// A lineage that ended in a typed transition cleanup (G10). It
			// cannot also have an ordinary resume cleanup.
			if !os.IsNotExist(ordinaryErr) {
				return nil, fmt.Errorf("%w: %w", errCheckpointHistoryUnresolved, ErrRecoveryRequired)
			}
			value, e = hostruntime.VerifyTransitionCleanedCheckpointHistory(ctx, owner)
		} else if !os.IsNotExist(transitionErr) {
			return nil, transitionErr
		} else if _, statErr := os.Lstat(filepath.Join(owner, "ordinary-resume-cleanups")); statErr == nil {
			value, e = hostruntime.VerifyOrdinaryCleanedCheckpointHistory(ctx, owner)
		} else if os.IsNotExist(statErr) {
			_, deletionErr := os.Lstat(filepath.Join(owner, "checkpoint-deletions"))
			if os.IsNotExist(deletionErr) {
				// No cleanup of any kind: the only accepted history is
				// settled suspend aborts alone, an ordinary owner again.
				if e = hostruntime.VerifySettledSuspendHistory(ctx, owner); e != nil {
					return nil, fmt.Errorf("%w: %w", errCheckpointHistoryUnresolved, e)
				}
				settledSuspends[owner] = true
				checkpointHistories[owner] = nil
				return nil, nil
			} else if deletionErr != nil {
				return nil, deletionErr
			}
			value, e = hostruntime.VerifyCollectedCheckpointHistory(ctx, owner)
		} else {
			return nil, statErr
		}
		if e != nil {
			// Unverified checkpoint history may be a suspended RAM
			// checkpoint that still depends on this host's stack.
			return nil, fmt.Errorf("%w: %w", errCheckpointHistoryUnresolved, e)
		}
		checkpointHistories[owner] = &value
		return &value, nil
	}
	// Bound the traversal and never descend into retained disk trees. The
	// walk lists every directory by descriptor beneath the pinned workspace
	// (SEC-86, walkWorkspace).
	count := 0
	return walkWorkspace(workspace, func(path string, d os.DirEntry, parentDir *os.File, e error) error {
		if e != nil {
			return e
		}
		if e = ctx.Err(); e != nil {
			return e
		}
		count++
		if count > 16384 {
			return ErrRecoveryRequired
		}
		if d.Type()&os.ModeSymlink != 0 {
			return ErrRecoveryRequired
		}
		rel, _ := filepath.Rel(workspace, path)
		if skip[filepath.ToSlash(rel)] {
			seen[filepath.ToSlash(rel)] = true
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if len(strings.Split(rel, string(os.PathSeparator))) > 7 {
			return ErrRecoveryRequired
		}
		// Only the root family can be attributed by the pinned journal
		// reader. It checks every child, including seals and deletion
		// receipts, and refuses live references. This verifies drain only.
		if rel == "paired-snapshots" {
			if !d.IsDir() || parentDir == nil {
				return ErrRecoveryRequired
			}
			if _, err := hostruntime.VerifyDeletedSnapshotHistoryAt(ctx, parentDir); err != nil {
				return fmt.Errorf("%w: %w", ErrRecoveryRequired, err)
			}
			return filepath.SkipDir
		}
		if d.IsDir() {
			switch d.Name() {
			case "checkpoint-cold-contained-recovery", "checkpoint-cold-launch-recovery", "checkpoint-cold-recovery", "persistent", "persistent-ownership", "persistent-disks":
				owner := filepath.Dir(path)
				if _, err := os.Lstat(filepath.Join(owner, "checkpoint-cold-contained-recovery", "receipt.json")); err == nil {
					if _, err = hostruntime.VerifyRecoveredCheckpointColdContainedHistory(ctx, owner); err != nil {
						return err
					}
					return filepath.SkipDir
				} else if !os.IsNotExist(err) {
					return err
				}
				if _, err := os.Lstat(filepath.Join(owner, "checkpoint-cold-launch-recovery", "receipt.json")); err == nil {
					if _, err = hostruntime.VerifyRecoveredCheckpointColdLaunchHistory(ctx, owner); err != nil {
						return err
					}
					return filepath.SkipDir
				} else if !os.IsNotExist(err) {
					return err
				}
			}
			switch d.Name() {
			case "guest-files":
				history, e := checkpointHistory(filepath.Dir(path))
				if e != nil {
					return e
				}
				if e := forwardingGuestFilesDrained(ctx, filepath.Dir(path), parentDir, history); e != nil {
					return e
				}
				return filepath.SkipDir
			case "exec-retirement":
				if e := hostruntime.VerifyExecRetirementHistory(filepath.Dir(path)); e != nil {
					return e
				}
				return filepath.SkipDir
			case "persistent-network":
				var e error
				if pool != nil && filepath.Dir(path) == workspace {
					// Only the workspace's own pool may hold the exempted claim.
					e = pool.verify(filepath.Dir(path), pool.id)
				} else {
					e = hostruntime.VerifyReleasedPersistentNetworkHistory(filepath.Dir(path))
				}
				if e != nil {
					return e
				}
				return filepath.SkipDir
			case "ordinary-resume-cleanups", "persistent-checkpoints", "checkpoint-artifacts", "checkpoint-captures", "checkpoint-deletions", "checkpoint-cleanup-files", "checkpoint-network", "checkpoint-collections",
				// Transition records: terminal evidence only through a
				// verified transition cleanup (VerifyTransitionCleanedCheckpointHistory).
				"checkpoint-transition-deletions", "checkpoint-transition-collections", "checkpoint-transition-retirements", "checkpoint-transition-disposals",
				"checkpoint-transition-predecessor-disposals", "checkpoint-transition-ambiguous-retirements", "checkpoint-transition-ambiguous-disposals",
				"checkpoint-transition-quarantine", "checkpoint-transition-ambiguous-quarantine":
				history, e := checkpointHistory(filepath.Dir(path))
				if e != nil {
					return e
				}
				if history == nil && (!settledSuspends[filepath.Dir(path)] || !hostruntime.SettledSuspendFamily(d.Name())) {
					return fmt.Errorf("%w: %w", errCheckpointHistoryUnresolved, ErrRecoveryRequired)
				}
				return filepath.SkipDir

			case "runs":
				entries, e := os.ReadDir(path)
				if e != nil || len(entries) != 0 {
					return ErrRecoveryRequired
				}
				return filepath.SkipDir
			case "persistent-disks":
				if history, e := checkpointHistory(filepath.Dir(path)); e != nil {
					return e
				} else if history != nil {
					return filepath.SkipDir
				}

				disks, e := os.ReadDir(path)
				if e != nil || len(disks) > 1024 {
					return ErrRecoveryRequired
				}
				for _, disk := range disks {
					if !disk.IsDir() || !regexpOperation.MatchString(disk.Name()) {
						return ErrRecoveryRequired
					}
					terminal := filepath.Join(filepath.Dir(path), "persistent", disk.Name()+".stopped.json")
					if e = rootPath(terminal, false); e != nil {
						return e
					}
					st, e := os.Stat(terminal)
					if e != nil || st.Size() > 1<<20 {
						return ErrRecoveryRequired
					}
					b, e := os.ReadFile(terminal)
					if e != nil {
						return e
					}
					var stopped hostruntime.PersistentStatus
					if json.Unmarshal(b, &stopped) != nil || !stopped.ValidObservation() || stopped.State != "stopped" || !stopped.Evidence.CleanupVerified || stopped.OperationID != disk.Name() {
						return ErrRecoveryRequired
					}
				}
				return filepath.SkipDir
			case "persistent-shutdown":
				if e := hostruntime.VerifyCompletedShutdownHistory(ctx, filepath.Dir(path)); e != nil {
					return e
				}
				return filepath.SkipDir
			case "persistent-lineage":
				if e := hostruntime.VerifyDeletedRestartHistory(ctx, filepath.Dir(path)); e != nil {
					return e
				}
				return filepath.SkipDir
			case "checkpoint-cold-disposal":
				if _, e := hostruntime.VerifyDisposedCheckpointColdHistory(ctx, filepath.Dir(path)); e != nil {
					return e
				}
				return filepath.SkipDir
			case "checkpoint-cold-recovery":
				if e := hostruntime.VerifyDeletedCheckpointColdHistory(ctx, filepath.Dir(path)); e != nil {
					return e
				}
				return filepath.SkipDir
			case "persistent-restarts":
				entries, e := os.ReadDir(path)
				if e != nil || len(entries) != 0 {
					return errors.New("restart ownership requires explicit reconciliation before network rollback")
				}
				return filepath.SkipDir
			}
			return nil
		}
		// A route is fleet/<op>.json, or its retired copy
		// fleet/<owner>/retired-routes/<op>.json (docs/fleet-route-retention.md
		// R18): the copy passes the same terminal rule as a live route, and is
		// bound to its directory's owner and never an owner route.
		fleetDir, retiredOwner := filepath.Dir(path), ""
		if filepath.Base(filepath.Dir(path)) == hostruntime.FleetRetiredRouteFamily && filepath.Base(filepath.Dir(filepath.Dir(filepath.Dir(path)))) == "fleet" {
			retiredOwner = filepath.Base(filepath.Dir(filepath.Dir(path)))
			fleetDir = filepath.Dir(filepath.Dir(filepath.Dir(path)))
		}
		if (filepath.Base(filepath.Dir(path)) == "fleet" || retiredOwner != "") && strings.HasSuffix(d.Name(), ".json") {
			if e := rootPath(path, false); e != nil {
				return e
			}
			st, e := os.Stat(path)
			if e != nil || st.Size() > 1<<20 {
				return ErrRecoveryRequired
			}
			b, e := os.ReadFile(path)
			if e != nil {
				return e
			}
			var route struct {
				Owner         string `json:"owner"`
				OperationID   string `json:"operation_id"`
				CommandSHA256 string `json:"command_sha256"`
			}
			if json.Unmarshal(b, &route) != nil || !regexpOperation.MatchString(route.Owner) || !regexpOperation.MatchString(route.OperationID) {
				return ErrRecoveryRequired
			}
			if retiredOwner != "" && (route.Owner != retiredOwner || route.OperationID == retiredOwner || strings.TrimSuffix(d.Name(), ".json") != route.OperationID) {
				return ErrRecoveryRequired
			}
			if history, e := checkpointHistory(filepath.Join(fleetDir, route.Owner)); e != nil {
				return e
			} else if history != nil {
				op, ok := history.Operations[route.OperationID]
				hash := op.CommandSHA256
				if !ok {
					hash, ok = history.Unlaunched[route.OperationID]
				}
				if !ok {
					if recovered, exists := history.RecoveredLaunched[route.OperationID]; exists {
						command := recovered.Command
						if !recovered.ValidFor(command) || command.Resume.Identity.OperationID != route.OperationID || command.Resume.Manifest.Source.DiskOwnerOperationID != route.Owner || command.Resume.ProfileSHA256 != history.ProfileSHA256 {
							return ErrRecoveryRequired
						}
						hash, ok = command.Resume.SHA256(), true
					}
				}
				if !ok || strings.TrimSuffix(d.Name(), ".json") != route.OperationID || history.DiskOwnerOperationID != route.Owner || hash != route.CommandSHA256 {
					return ErrRecoveryRequired
				}
				return nil
			}
			ownerPath := filepath.Join(fleetDir, route.Owner)
			if _, e := os.Lstat(filepath.Join(ownerPath, "checkpoint-cold-contained-recovery", "receipt.json")); e == nil {
				result, e := hostruntime.VerifyRecoveredCheckpointColdContainedHistory(ctx, ownerPath)
				if e != nil || route.Owner != route.OperationID || route.OperationID != result.Command.Cold.Identity.OperationID || route.CommandSHA256 != result.ColdCommandSHA256 || strings.TrimSuffix(d.Name(), ".json") != route.OperationID {
					return ErrRecoveryRequired
				}
				return nil
			} else if !os.IsNotExist(e) {
				return e
			}

			if _, e := os.Lstat(filepath.Join(ownerPath, "checkpoint-cold-launch-recovery", "receipt.json")); e == nil {
				result, e := hostruntime.VerifyRecoveredCheckpointColdLaunchHistory(ctx, ownerPath)
				if e != nil || route.Owner != route.OperationID || route.OperationID != result.Command.Cold.Identity.OperationID || route.CommandSHA256 != result.ColdCommandSHA256 || strings.TrimSuffix(d.Name(), ".json") != route.OperationID {
					return ErrRecoveryRequired
				}
				return nil
			} else if !os.IsNotExist(e) {
				return e
			}
			if _, e := os.Lstat(filepath.Join(ownerPath, "checkpoint-cold-disposal", "receipt.json")); e == nil {
				result, e := hostruntime.VerifyDisposedCheckpointColdHistory(ctx, ownerPath)
				if e != nil || route.Owner != route.OperationID || route.OperationID != result.Command.Cold.Identity.OperationID || route.CommandSHA256 != result.ColdCommandSHA256 || strings.TrimSuffix(d.Name(), ".json") != route.OperationID {
					return ErrRecoveryRequired
				}
				return nil
			} else if !os.IsNotExist(e) {
				return e
			}
			terminal := filepath.Join(fleetDir, route.Owner, "persistent", route.OperationID+".stopped.json")
			if e = rootPath(terminal, false); e != nil {
				return e
			}
			st, e = os.Stat(terminal)
			if e != nil || st.Size() > 1<<20 {
				return ErrRecoveryRequired
			}
			b, e = os.ReadFile(terminal)
			if e != nil {
				return e
			}
			var stopped hostruntime.PersistentStatus
			if json.Unmarshal(b, &stopped) != nil || !stopped.ValidObservation() || stopped.State != "stopped" || !stopped.Evidence.CleanupVerified || stopped.OperationID != route.OperationID || stopped.CommandSHA256 != route.CommandSHA256 {
				return ErrRecoveryRequired
			}
			return nil
		}
		if filepath.Base(filepath.Dir(path)) == "guest-exec" && strings.HasSuffix(d.Name(), ".terminal.json") {
			return hostruntime.VerifyExecTerminalMetadata(path)
		}
		if !strings.HasSuffix(d.Name(), ".intent.json") && !strings.HasSuffix(d.Name(), ".started.json") && !strings.HasSuffix(d.Name(), ".stop-intent.json") {
			return nil
		}
		parent := filepath.Base(filepath.Dir(path))
		name := d.Name()
		id := strings.Split(name, ".")[0]
		if !regexpOperation.MatchString(id) {
			return ErrRecoveryRequired
		}
		read := func(file string, value any) error {
			if e := rootPath(file, false); e != nil {
				return e
			}
			st, e := os.Stat(file)
			if e != nil || st.Size() > 1<<20 {
				return ErrRecoveryRequired
			}
			b, e := os.ReadFile(file)
			if e != nil {
				return e
			}
			return json.Unmarshal(b, value)
		}
		if parent == "persistent" {
			if history, e := checkpointHistory(filepath.Dir(filepath.Dir(path))); e != nil {
				return e
			} else if history != nil {
				var original hostruntime.PersistentStatus
				op, ok := history.Operations[id]
				if !ok || read(path, &original) != nil || original.OperationID != id || original.CommandSHA256 != op.CommandSHA256 || original.ProfileSHA256 != op.ProfileSHA256 || !original.StartedAt.Equal(op.StartedAt) {
					return ErrRecoveryRequired
				}
				return nil
			}
			var original, stopped hostruntime.PersistentStatus
			if read(path, &original) != nil || read(filepath.Join(filepath.Dir(path), id+".stopped.json"), &stopped) != nil || !stopped.ValidObservation() || stopped.State != "stopped" || !stopped.Evidence.CleanupVerified || stopped.OperationID != id || original.OperationID != id || stopped.CommandSHA256 != original.CommandSHA256 || stopped.ProfileSHA256 != original.ProfileSHA256 {
				return ErrRecoveryRequired
			}
			return nil
		}
		if parent == "guest-exec" {
			var intent struct {
				Version           int       `json:"version"`
				ExecID            string    `json:"exec_id"`
				CommandSHA256     string    `json:"command_sha256"`
				StartOperationID  string    `json:"start_operation_id"`
				StartedAt         time.Time `json:"started_at"`
				RetainUntil       time.Time `json:"retain_until"`
				RequestWindowUnix int64     `json:"request_window_unix,omitempty"`
			}
			var result guestexec.Result
			var stopped hostruntime.PersistentStatus
			if read(path, &intent) != nil || (intent.Version != 1 && intent.Version != 2) || (intent.Version == 1 && intent.RequestWindowUnix != 0) || (intent.Version == 2 && intent.RequestWindowUnix < 1577836800) || intent.ExecID != id || !regexpOperation.MatchString(intent.StartOperationID) || !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(intent.CommandSHA256) || intent.StartedAt.IsZero() || !intent.RetainUntil.After(intent.StartedAt) {
				return ErrRecoveryRequired
			}
			resultPath := filepath.Join(filepath.Dir(path), id+".result.json")
			expiredPath := filepath.Join(filepath.Dir(path), id+".expired.json")
			_, resultErr := os.Lstat(resultPath)
			_, expiredErr := os.Lstat(expiredPath)
			expired := expiredErr == nil
			if expired {
				var tombstone guestexec.Result
				if read(expiredPath, &tombstone) != nil || tombstone.Version != 1 || tombstone.ExecID != id || tombstone.CommandSHA256 != intent.CommandSHA256 || tombstone.Status != "rejected" || tombstone.ErrorCode != "result_expired" || !tombstone.StartedAt.Equal(intent.StartedAt) || !tombstone.CompletedAt.Equal(intent.RetainUntil) || time.Now().Before(intent.RetainUntil) || tombstone.ExitCode != nil || tombstone.TimedOut || tombstone.Canceled || tombstone.Truncated || len(tombstone.Stdout)+len(tombstone.Stderr) != 0 {
					return ErrRecoveryRequired
				}
			} else if !os.IsNotExist(expiredErr) {
				return ErrRecoveryRequired
			}
			if resultErr == nil {
				if read(resultPath, &result) != nil || result.Version != 1 || result.ExecID != id || result.CommandSHA256 != intent.CommandSHA256 || result.Status != "completed" || result.ErrorCode != "" || result.ExitCode == nil || *result.ExitCode < -1 || *result.ExitCode > 255 || !result.StartedAt.Equal(intent.StartedAt) || result.CompletedAt.Before(intent.StartedAt) || len(result.Stdout)+len(result.Stderr) > guestexec.MaxOutputBytes {
					return ErrRecoveryRequired
				}
			} else if !expired || !os.IsNotExist(resultErr) {
				return ErrRecoveryRequired
			}

			if history, e := checkpointHistory(filepath.Dir(filepath.Dir(path))); e != nil {
				return e
			} else if history != nil {
				op, ok := history.Operations[intent.StartOperationID]
				if !ok || intent.StartedAt.Before(op.StartedAt) || intent.StartedAt.After(op.ExitedAt) || (resultErr == nil && result.CompletedAt.After(op.ExitedAt)) {
					return ErrRecoveryRequired
				}
				return nil
			}
			terminal := filepath.Join(filepath.Dir(filepath.Dir(path)), "persistent", intent.StartOperationID+".stopped.json")
			if read(terminal, &stopped) != nil || !stopped.ValidObservation() || stopped.State != "stopped" || !stopped.Evidence.CleanupVerified || stopped.OperationID != intent.StartOperationID || intent.StartedAt.Before(stopped.StartedAt) || stopped.StoppedAt == nil || intent.StartedAt.After(*stopped.StoppedAt) || (resultErr == nil && result.CompletedAt.After(*stopped.StoppedAt)) {
				return ErrRecoveryRequired
			}
			return nil
		}
		if parent == "persistent-deletions" {
			var intent, receipt hostruntime.DeleteReceipt
			if read(path, &intent) != nil || read(filepath.Join(filepath.Dir(path), id+".receipt.json"), &receipt) != nil || !receipt.Valid() || !reflect.DeepEqual(intent, receipt) || receipt.OriginalOperationID != id {
				return ErrRecoveryRequired
			}
			return nil
		}

		if parent == "operations" {
			var r hostruntime.Receipt
			if read(filepath.Join(filepath.Dir(path), id+".receipt.json"), &r) != nil || r.OperationID != id || !r.Evidence.CleanupVerified || r.Scope != "linux_smoke_only" || r.CompletedAt.IsZero() {
				return ErrRecoveryRequired
			}
			return nil
		}
		// Deletion/restart/unknown intents are not treated as terminal by suffix alone.
		return ErrRecoveryRequired
	})
}

var regexpOperation = regexp.MustCompile(`^[a-f0-9]{32}$`)
