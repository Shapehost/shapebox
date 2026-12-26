package nodeteardown

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/teardownproof"
	"golang.org/x/sys/unix"
)

// Keep the production planner and DATA descriptor through both disclosure
// reads. Neither a successful comparison nor a saved observer permits apply.
func TestColdInstallationObserver(t *testing.T) {
	for _, name := range []string{
		"stable", "wrong_installation", "missing_plan", "plan_replaced", "lock_lost", "lock_replaced",
		"failed_observation", "no_observation", "review_error", "late_journal", "late_workspace", "late_cancel",
	} {
		t.Run(name, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			const install = "/etc/source/installation.json"
			const node = "0123456789abcdef0123456789abcdef"
			const workspace = fxData + "/runtime"
			f := newFixture(t, fixtureOptions{workspace: true})
			mount, err := statxMountID(unix.AT_FDCWD, f.host(fxData))
			must(err)
			f.ip.Snapshot.MountID = strconv.FormatUint(mount, 10)
			f.live(func(h *liveHost) { h.MountID = f.ip.Snapshot.MountID })
			f.ip = serviceinstall.SealPlan(f.ip)
			raw, err := json.MarshalIndent(f.ip, "", "  ")
			must(err)
			raw = append(raw, '\n')
			ip, err := serviceinstall.ParsePlan(raw)
			must(err)
			f.complete()
			f.enroll(node)
			f.mkdir(workspace, 0700, 0, 0)
			f.mkdir(workspace+"/paired-snapshots", 0700, 0, 0)
			f.mkdir(workspace+"/snapshot-restores", 0700, 0, 0)
			f.write(install, raw, 0400, 0, 0)
			f.env.Lock = func(path string) (io.Closer, error) { return serviceinstall.LockInstallData(f.host(path)) }
			d := Decision{Version: DecisionVersion, Kind: DecisionKind, Use: UseLabDrill, Hostname: "td-host",
				MachineIDHash: fxMachine, InstallPlanDigest: ip.Digest, Enrollment: EnrollmentEnrolled, NodeID: node,
				WorkloadTeardown: WorkloadTeardownCompleted, Reason: "disposable fixture", DecidedBy: "reviewer", Reference: "cold"}
			in := Input{InstallPlan: ip, InstallPlanFileSHA256: FileSHA256(raw), Decision: &d, DecisionSHA256: FileSHA256(dvJSON(t, d))}
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			before, err := Build(ctx, f.env, in)
			must(err)
			identity, ok := originalDataDigest(ip, before.Host)
			if !ok || before.Applicable || !hasUnattributed(before, workspace+"/paired-snapshots", ReasonInventoryRequired) {
				t.Fatal("expected blocked installation", before.Unattributed)
			}
			original := teardownproof.Installation{NodeID: node, DataIdentity: identity, PlanDigest: ip.Digest,
				PlanFile: FileSHA256(raw), Intent: before.Install.IntentSHA256, Complete: before.Install.CompleteSHA256}
			if name == "wrong_installation" {
				original.DataIdentity[0] ^= 1
			}
			if name == "missing_plan" {
				must(os.Remove(f.host(install)))
			}
			var held *os.File
			var saved func(context.Context) (teardownproof.Installation, error)
			var empty teardownproof.Installation
			after, err := buildWithLockedReview(ctx, f.env, in, func(p *planner, host Host, rebuild func() bool) error {
				result := p.withColdInstallation(ctx, host, install, original, rebuild, func(step context.Context, observe func(context.Context) (teardownproof.Installation, error)) error {
					if saved != nil || observe == nil || !checkpointLive(step) {
						t.Fatal("missing or repeated review")
					}
					saved = observe
					if name == "no_observation" {
						return nil
					}
					got, err := observe(step)
					if err != nil || got != original {
						t.Fatal("first observation", err)
					}
					next, stop := context.WithCancel(step)
					defer stop()
					switch name {
					case "plan_replaced":
						f.write(install+".new", raw, 0400, 0, 0)
						must(os.Rename(f.host(install+".new"), f.host(install)))
					case "lock_lost", "lock_replaced":
						must(unix.Flock(int(p.env.heldData.Fd()), unix.LOCK_UN))
						if name == "lock_replaced" {
							held, err = serviceinstall.LockInstallData(f.host(fxData))
							must(err)
							p.env.heldData = held
						}
					case "failed_observation":
						stop()
					}
					got, err = observe(next)
					switch name {
					case "plan_replaced", "lock_lost", "lock_replaced", "failed_observation":
						if !errors.Is(err, errInventoryPreview) || got != empty {
							t.Fatal("returned evidence after failure", err)
						}
						// A caller swallowing the error cannot rescue this review.
						return nil
					}
					if err != nil || got != original {
						t.Fatal("second observation", err)
					}
					switch name {
					case "late_journal":
						f.write(fxData+"/service-install/complete.json", []byte("{}"), 0600, 0, 0)
					case "late_workspace":
						f.mkdir(workspace+"/foreign", 0700, 0, 0)
					case "late_cancel":
						cancel()
					case "review_error":
						return errors.New("disclosure refused")
					}
					return nil
				})
				if held != nil {
					must(held.Close())
				}
				if saved != nil {
					// Even while the original planner is still active the observer expires.
					if got, err := saved(ctx); !errors.Is(err, errInventoryPreview) || got != empty {
						t.Fatal("observer outlived review")
					}
				}
				return result
			})
			if (saved == nil) != (name == "wrong_installation" || name == "missing_plan") {
				t.Fatal("unexpected admission to disclosure", err)
			}
			if name == "stable" {
				if err != nil || after.Applicable || after.Digest != before.Digest {
					t.Fatal("comparison changed the blocked plan", err)
				}
			} else if !errors.Is(err, errInventoryPreview) || after.Digest != "" || after.Applicable {
				t.Fatal("unsafe review returned a plan", err)
			}
			lock, err := f.env.Lock(fxData)
			must(err)
			must(lock.Close())
		})
	}
}
