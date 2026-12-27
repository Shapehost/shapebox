//go:build integration

package nodeteardown

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/teardownproof"
	"github.com/shapehost/shapebox/internal/teardownproof/jointtest"
	"golang.org/x/sys/unix"
)

// Capture completion before enrollment under a separate DATA lock.
// Hold the review lock across all subsequent SQL observations.
func TestTeardownEnrolledDirectoryChild(t *testing.T) {
	runEnrolledDirectoryChild(t, false)
}

func TestTeardownColdDirectoryChild(t *testing.T) {
	runEnrolledDirectoryChild(t, true)
}

func runEnrolledDirectoryChild(t *testing.T, cold bool) {
	t.Helper()
	if os.Getenv("SHAPEBOX_TEST_ISOLATED_TEARDOWN") != "1" {
		t.Skip("requires isolated joint fixture")
	}
	requireRoot(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	scanner := bufio.NewScanner(os.Stdin)
	receive := func() string {
		t.Helper()
		if !scanner.Scan() {
			t.Fatal("missing directory review input", scanner.Err())
		}
		var s string
		must(json.Unmarshal(scanner.Bytes(), &s))
		return s
	}
	node := receive()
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
	f.env.Lock = func(data string) (io.Closer, error) { return serviceinstall.LockInstallData(f.host(data)) }
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()

	const install = "/etc/source/installation.json"
	var path string
	if cold {
		f.write(install, raw, 0400, 0, 0)
		path = f.host(install)
	}
	expected, baseline := jointOriginalInstallation(t, ctx, f, node, raw, path)
	_, err = fmt.Printf("%s%s\n", jointtest.Prefix, dvJSON(t, baseline))
	must(err)
	if receive() != "enrolled" {
		t.Fatal("missing enrollment confirmation")
	}
	f.enroll(node)
	if cold {
		const workspace = fxData + "/runtime"
		f.mkdir(workspace, 0700, 0, 0)
		f.mkdir(workspace+"/paired-snapshots", 0700, 0, 0)
		f.mkdir(workspace+"/snapshot-restores", 0700, 0, 0)
	} else {
		drillTwoWorkspace(f)
	}
	decision := Decision{
		Version: DecisionVersion, Kind: DecisionKind, Use: UseLabDrill, Hostname: "td-host", MachineIDHash: fxMachine,
		InstallPlanDigest: ip.Digest, Enrollment: EnrollmentEnrolled, NodeID: node, WorkloadTeardown: WorkloadTeardownCompleted,
		Reason: "disposable fixture", DecidedBy: "reviewer", Reference: "test",
	}
	rawDecision := dvJSON(t, decision)
	in := Input{InstallPlan: ip, InstallPlanFileSHA256: FileSHA256(raw), Decision: &decision, DecisionSHA256: FileSHA256(rawDecision)}
	before, err := Build(ctx, f.env, in)
	must(err)
	if before.Applicable == cold || before.Install != expected.Journal {
		t.Fatal("installation changed after enrollment", before.Unattributed)
	}
	if cold {
		jointColdDirectory(t, ctx, f, in, before, install, raw, baseline, receive)
		return
	}
	retain := false
	stable, refused := 0, 0
	plan, err := buildForReview(ctx, f.env, in, nil, func(p *planner, host Host, revalidate func() bool) error {
		// The planner's final revalidation is single-use. Rebuild under its
		// held descriptor on each read and reserve that check for the end.
		locked := p.env
		locked.Lock = nil
		rebuild := func() bool {
			next, err := Build(ctx, locked, in)
			return err == nil && next.Applicable && next.Digest == before.Digest
		}
		drift := false
		send := func() {
			t.Helper()
			observed, valid := p.compareOriginalInstallation(raw, expected, host, rebuild)
			if !p.installationLockMatches(host) || valid == drift {
				t.Fatal("unexpected locked installation result", valid, drift)
			}
			if drift {
				if observed != (teardownproof.Installation{}) {
					t.Fatal("partial installation after journal drift")
				}
				refused++
			} else {
				if observed != baseline {
					t.Fatal("review differs from original installation")
				}
				stable++
			}
			_, err := fmt.Printf("%s%s\n", jointtest.Prefix, dvJSON(t, observed))
			must(err)
		}
		for {
			switch receive() {
			case "observe":
				send()
			case "retain":
				if drift || stable < 2 || !revalidate() || !p.installationLockMatches(host) {
					t.Fatal("expected stable installation before fixture teardown")
				}
				retain = true
				return nil
			case "drift":
				if drift || stable < 2 || !p.installationLockMatches(host) {
					t.Fatal("unexpected journal change")
				}
				must(os.WriteFile(f.host(fxData+"/service-install/complete.json"), []byte("{}"), 0600))
				drift = true
			case "done":
				if refused < 2 || revalidate() || !p.installationLockMatches(host) {
					t.Fatal("expected final locked reconstruction to refuse changed journal")
				}
				return nil
			default:
				t.Fatal("unexpected directory review command")
			}
		}
	})
	if retain {
		if err != nil || refused != 0 || !reflect.DeepEqual(plan, Plan{}) {
			t.Fatal("unexpected preview result before fixture teardown", err)
		}
		jointRetainedDirectory(t, ctx, f, in, before, raw, rawDecision, expected, baseline, receive)
		return
	}
	if err != errInventoryPreview || refused < 2 || ctx.Err() != nil || !reflect.DeepEqual(plan, Plan{}) {
		t.Fatal("changed installation exposed a plan or skipped review", err)
	}
	lock, err := f.env.Lock(fxData)
	must(err)
	must(lock.Close())
}

// Only this disposable lab fixture creates an archive. Its workspace is
// synthetic. The comparison links the original installation to a historical
// disclosure, without treating that disclosure as permission to tear down.
func jointRetainedDirectory(t *testing.T, ctx context.Context, f *fixture, in Input, before Plan, raw, rawDecision []byte, expected installationObservation, baseline teardownproof.Installation, receive func() string) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	send := func(v any) {
		t.Helper()
		_, err := fmt.Printf("%s%s\n", jointtest.Prefix, dvJSON(t, v))
		must(err)
	}
	if f.root == "/" || f.root == "" || f.env.Root != f.root || in.Decision.Use != UseLabDrill {
		t.Fatal("expected disposable teardown fixture")
	}
	env := f.env
	env.Systemctl = (&applyFixture{fixture: f}).systemctl
	plan, err := Build(ctx, env, in)
	must(err)
	if !plan.Applicable || plan.Digest != before.Digest || plan.Install != expected.Journal || plan.CP.NodeID != baseline.NodeID {
		t.Fatal("changed fixture plan")
	}
	planned, err := Encode(plan)
	must(err)
	digest := FileSHA256(planned)
	applied, err := Apply(ctx, env, ApplyInput{Input: in, PlanBytes: planned, PlanSHA256: digest, Confirm: plan.Host.Hostname})
	must(err)
	journal := fxData + "/" + JournalDirName + "/" + digest
	if applied.Status != StatusApplied || applied.Receipt == nil || applied.ReceiptPath != journal+"/receipt.json" {
		t.Fatal("missing committed fixture receipt")
	}
	stored, err := os.ReadFile(f.host(journal + "/plan.json"))
	must(err)
	b, err := os.ReadFile(f.host(applied.ReceiptPath))
	must(err)
	r, err := DecodeReceipt(b)
	must(err)
	if !bytes.Equal(stored, planned) || r.PlanSHA256 != digest || r.PlanDigest != plan.Digest ||
		r.Host != plan.Host || r.Install != expected.Journal || r.CP != plan.CP {
		t.Fatal("fixture journal differs from original installation")
	}
	report, err := Verify(ctx, env, b)
	must(err)
	root, err := openFS(f.root, 0)
	must(err)
	defer root.close()
	pin := retainedPin{PlanSHA256: digest, ReceiptSHA256: FileSHA256(b)}
	pins := []retainedPin{pin}
	history := retainedObservation{
		Journals: []retainedJournal{{digest, stored, b}}, Anchors: r.Anchors, Targets: map[string]Identity{},
	}
	for _, a := range r.Archived {
		history.Targets[a.To] = a.Identity
	}
	inputs := []retainedInstallation{{expected: expected, plan: raw, decision: rawDecision}}
	original, ok := originalObservation(ctx, env, root, plan.Host, pins, history, inputs)
	if !ok || original.NodeID != baseline.NodeID || original.InstallPlanSHA256 != baseline.PlanDigest || !reflect.DeepEqual(original.Report, report) {
		t.Fatal("fixture original verification mismatch")
	}
	verifier, key, err := ed25519.GenerateKey(nil)
	must(err)
	proof := retainedOriginalFixture(t, original, key)
	// Pin the verified fixture output before the independent callback.
	want := teardownproof.RetainedRequest{
		Index: 0, Count: 1, PlanSHA256: digest, ReceiptSHA256: pin.ReceiptSHA256, Installation: baseline,
	}
	send(want)
	if receive() != "pinned" {
		t.Fatal("missing original fixture pin")
	}
	witness, signer, err := ed25519.GenerateKey(nil)
	must(err)
	signatures, checks := 0, 0
	responder := retainedWitnessResponder{
		host: plan.Host, prior: pins, key: [32]byte(witness), verifier: [32]byte(verifier),
		publisher: retainedPublisherFixture(func(context.Context, Host) ([]retainedPin, error) { return pins, nil }),
		observe: func(context.Context) (retainedWitnessSnapshot, error) {
			return retainedWitnessSnapshot{Committed: true, Pins: pins, Originals: []retainedOriginalProof{proof}, History: history}, nil
		},
		sign: func(_ context.Context, msg []byte) ([]byte, error) {
			signatures++
			return ed25519.Sign(signer, msg), nil
		},
	}
	check := func(step context.Context, request teardownproof.RetainedRequest) bool {
		checks++
		if step.Err() != nil || signatures != 1 || checks != 1 || request != want {
			t.Fatal("unexpected retained request")
		}
		fd, err := os.Open(f.host(fxData))
		must(err)
		defer fd.Close()
		if err := unix.Flock(int(fd.Fd()), unix.LOCK_SH|unix.LOCK_NB); err != unix.EWOULDBLOCK {
			t.Fatal("missing DATA lock during retained comparison", err)
		}
		send(request)
		return receive() == "accepted"
	}
	client := retainedWitness{key: witness, fetch: responder.reply}
	if !client.reviewLocked(ctx, env, root, plan.Host, pins, history, inputs, check) || checks != 1 || signatures != 2 {
		t.Fatal("incomplete retained review", checks, signatures)
	}
	lock, err := env.Lock(fxData)
	must(err)
	must(lock.Close())
	send("reviewed")
}

// Keep the blocked planner's original DATA lock and installer descriptor
// through the SQL predecessor and successor checks in the parent process.
func jointColdDirectory(t *testing.T, ctx context.Context, f *fixture, in Input, before Plan, install string, raw []byte, baseline teardownproof.Installation, receive func() string) {
	t.Helper()
	if !hasUnattributed(before, fxData+"/runtime/paired-snapshots", ReasonInventoryRequired) {
		t.Fatal("expected blocked paired inventory")
	}
	drift, done := false, false
	stable, refused := 0, 0
	plan, err := buildWithLockedReview(ctx, f.env, in, func(p *planner, host Host, rebuild func() bool) error {
		return p.withColdInstallation(ctx, host, install, baseline, rebuild, func(step context.Context, observe func(context.Context) (teardownproof.Installation, error)) error {
			for {
				command := receive()
				if !checkpointLive(step) || !p.installationLockMatches(host) {
					t.Fatal("lost original review lock or deadline")
				}
				switch command {
				case "observe":
					got, err := observe(step)
					if drift {
						if err != errInventoryPreview || got != (teardownproof.Installation{}) {
							t.Fatal("replacement plan yielded installation evidence", err)
						}
						refused++
					} else {
						if err != nil || got != baseline {
							t.Fatal("changed original installation", err)
						}
						stable++
					}
					if _, err := fmt.Printf("%s%s\n", jointtest.Prefix, dvJSON(t, got)); err != nil {
						t.Fatal(err)
					}
				case "drift":
					if drift || stable < 2 {
						t.Fatal("unexpected plan exchange")
					}
					f.write(install+".new", raw, 0400, 0, 0)
					if err := os.Rename(f.host(install+".new"), f.host(install)); err != nil {
						t.Fatal(err)
					}
					drift = true
				case "done":
					done = true
					return nil
				default:
					t.Fatal("unexpected cold review command")
				}
			}
		})
	})
	if !done || stable < 2 || ctx.Err() != nil {
		t.Fatal("incomplete cold review", err)
	}
	if drift {
		if refused == 0 || err != errInventoryPreview || !reflect.DeepEqual(plan, Plan{}) {
			t.Fatal("changed plan escaped final review", err)
		}
	} else if err != nil || plan.Applicable || plan.Digest != before.Digest {
		t.Fatal("changed blocked plan", err)
	}
	lock, err := f.env.Lock(fxData)
	if err != nil {
		t.Fatal(err)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
}
