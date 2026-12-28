package nodeteardown

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/teardownproof"
	"golang.org/x/sys/unix"
)

// Assemble two disposable fixture outputs on one DATA inode. This tests
// read-only review of a complete pair. The real planner must still refuse
// the second teardown while the first fixture's records are present.
func TestRetainedPairLocked(t *testing.T) {
	runRetainedPairLocked(t, nil)
}

type retainedPairHooks struct {
	node    func() string
	handoff func(teardownproof.Installation)
	record  func(teardownproof.RetainedRequest)
	review  func(*testing.T, teardownproof.RetainedRequest) bool
}

func runRetainedPairLocked(t *testing.T, hooks *retainedPairHooks) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ctx := t.Context()
	f := &applyFixture{fixture: newFixtureAt(t, fixtureOptions{enable: true}, t.TempDir(), fxData)}
	root, err := openFS(f.root, 0)
	must(err)
	defer root.close()
	id, err := statxMountID(unix.AT_FDCWD, f.host(fxData))
	must(err)
	f.ip.Snapshot.MountID = strconv.FormatUint(id, 10)
	f.live(func(h *liveHost) { h.MountID = f.ip.Snapshot.MountID })
	f.env.Systemctl = f.systemctl
	f.env.Lock = func(name string) (io.Closer, error) { return serviceinstall.LockInstallData(f.host(name)) }
	verifierPub, verifierKey, err := ed25519.GenerateKey(nil)
	must(err)
	witnessPub, witnessKey, err := ed25519.GenerateKey(nil)
	must(err)

	var host Host
	var originals []retainedInstallation
	saved := retainedWitnessSnapshot{Committed: true, History: retainedObservation{Targets: map[string]Identity{}}}
	journals := f.host(fxData + "/" + JournalDirName)
	stage := t.TempDir()
	const count = 2
	for i, node := range [count]string{fxNodeID, "node-second"} {
		if hooks != nil {
			node = hooks.node()
		}
		f.ip.CreatedAt = f.ip.CreatedAt.Add(time.Minute)
		f.ip.Snapshot.ObservedAt = f.ip.CreatedAt
		f.ip = serviceinstall.SealPlan(f.ip)
		raw, err := json.MarshalIndent(f.ip, "", "  ")
		must(err)
		raw = append(raw, '\n')
		f.complete()
		f.enroll(node)
		d := Decision{Version: DecisionVersion, Kind: DecisionKind, Use: UseLabDrill, Hostname: "td-host", MachineIDHash: fxMachine,
			InstallPlanDigest: f.ip.Digest, Enrollment: EnrollmentEnrolled, NodeID: node, WorkloadTeardown: WorkloadTeardownCompleted,
			Reason: "disposable fixture", DecidedBy: "reviewer", Reference: "pair-" + node}
		decision := dvJSON(t, d)
		in := Input{InstallPlan: f.ip, InstallPlanFileSHA256: FileSHA256(raw), Decision: &d, DecisionSHA256: FileSHA256(decision)}
		if i == 1 {
			blocked, err := Build(ctx, f.env, in)
			must(err)
			if blocked.Applicable || !hasUnattributed(blocked, fxData+"/"+JournalDirName, ReasonTeardownJournalPresent) {
				t.Fatal("prior journal did not block teardown")
			}
			for _, a := range saved.History.Anchors {
				if !hasUnattributed(blocked, a.Path, ReasonForeignAnchor) {
					t.Fatal("prior anchor did not block teardown")
				}
			}
			// Isolate the first synthetic output only while generating
			// the second. Both directories belong to this test.
			for k, a := range saved.History.Anchors {
				must(os.Rename(f.host(a.Path), filepath.Join(stage, strconv.Itoa(k))))
			}
			must(os.Rename(journals, filepath.Join(stage, "journals")))
		}
		plan, err := Build(ctx, f.env, in)
		must(err)
		if !plan.Applicable || (i == 1 && host != plan.Host) {
			t.Fatal("unexpected disposable plan", plan.Unattributed)
		}
		host = plan.Host
		identity, ok := originalDataDigest(f.ip, host)
		if !ok {
			t.Fatal("missing original DATA identity")
		}
		originals = append(originals, retainedInstallation{
			expected: installationObservation{NodeID: node, Journal: plan.Install, DataIdentity: identity},
			plan:     raw, decision: decision,
		})
		if hooks != nil {
			hooks.handoff(originals[i].expected.localInstallation())
		}
		planned, err := Encode(plan)
		must(err)
		digest := FileSHA256(planned)
		result, err := Apply(ctx, f.env, ApplyInput{Input: in, PlanBytes: planned, PlanSHA256: digest, Confirm: host.Hostname})
		must(err)
		if result.Status != StatusApplied || result.Receipt == nil {
			t.Fatal(result.Status)
		}
		if i == 1 {
			for k, a := range saved.History.Anchors {
				must(os.Rename(filepath.Join(stage, strconv.Itoa(k)), f.host(a.Path)))
			}
			first := saved.Pins[0].PlanSHA256
			must(os.Rename(filepath.Join(stage, "journals", first), filepath.Join(journals, first)))
		}
		b, err := os.ReadFile(filepath.Join(journals, digest, "receipt.json"))
		must(err)
		r, err := DecodeReceipt(b)
		must(err)
		stored, err := os.ReadFile(filepath.Join(journals, digest, "plan.json"))
		must(err)
		if !bytes.Equal(stored, planned) || r.Install != plan.Install || r.CP.NodeID != node || r.PlanSHA256 != digest {
			t.Fatal("unexpected fixture journal")
		}
		saved.Pins = append(saved.Pins, retainedPin{digest, FileSHA256(b)})
		saved.History.Journals = append(saved.History.Journals, retainedJournal{digest, stored, b})
		saved.History.Anchors = append(saved.History.Anchors, r.Anchors...)
		for _, x := range r.Archived {
			saved.History.Targets[x.To] = x.Identity
		}
		if i == 1 {
			// A valid final receipt must not hide a missing or substituted
			// earlier installation. Refuse before probing the current units.
			for _, fault := range []string{"missing", "plan", "decision", "data", "current_decision"} {
				t.Run("original_"+fault, func(t *testing.T) {
					inputs := slices.Clone(originals)
					switch fault {
					case "missing":
						inputs = inputs[1:]
					case "plan":
						inputs[0].plan = inputs[1].plan
					case "decision":
						inputs[0].decision = inputs[1].decision
					case "data":
						inputs[0].expected.DataIdentity[0] ^= 1
					case "current_decision":
						inputs[1].decision = inputs[0].decision
					}
					probe := f.env
					probe.Units = func(context.Context, string) (serviceinstall.ServiceState, error) {
						t.Fatal("unit probe before original inputs matched")
						return serviceinstall.ServiceState{}, nil
					}
					bad, ok := originalObservation(t.Context(), probe, root, host, saved.Pins, saved.History, inputs)
					if ok || bad.Report.Status != "" || bad.NodeID != "" || len(bad.Prefix) != 0 {
						t.Fatal("issued candidate for inconsistent original inputs")
					}
				})
			}
		}
		statement, ok := originalObservation(ctx, f.env, root, host, saved.Pins, saved.History, originals)
		if !ok || statement.NodeID != node || !slices.Equal(statement.Prefix, saved.Pins) {
			t.Fatal("original verification failed", node)
		}
		saved.Originals = append(saved.Originals, retainedOriginalFixture(t, statement, verifierKey))
		if hooks != nil {
			hooks.record(teardownproof.RetainedRequest{
				Index: i, Count: count, PlanSHA256: saved.Pins[i].PlanSHA256, ReceiptSHA256: saved.Pins[i].ReceiptSHA256,
				Installation: originals[i].expected.localInstallation(),
			})
		}
	}

	snapshotFiles := func(t *testing.T) ([]retainedJournalStamp, map[string]retainedArchiveStamp) {
		t.Helper()
		var records []retainedJournalStamp
		var archives map[string]retainedArchiveStamp
		if !withRetainedLock(t.Context(), f.env, root, host, saved.History, func(ctx context.Context, fs *fsys, data int, held func() bool, o retainedObservation) bool {
			records = inspectRetainedJournals(ctx, data, host, saved.Pins, o)
			archives = inspectRetainedArchives(ctx, f.env, fs, host, saved.Pins, o)
			return held() && records != nil && archives != nil
		}) {
			t.Fatal("cannot read both fixture histories")
		}
		return records, archives
	}
	before, anchors := snapshotFiles(t)
	// Cancel inside the original DATA descriptor lookup, after the
	// context check on entry to held. Exercise the full local review
	// without requesting any extra SQL disclosures in the joint fixture.
	for _, tc := range []struct {
		name string
		want int
	}{
		{"before_second_disclosure", 1},
		{"final_lock", 2},
	} {
		t.Run("cancel_"+tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			body, err := json.Marshal(retainedStatement{Host: host, Pins: saved.Pins})
			if err != nil {
				t.Fatal(err)
			}
			calls, reviews := 0, 0
			client := retainedWitness{key: witnessPub, fetch: func(_ context.Context, _ Host, nonce [32]byte) ([]byte, []byte, error) {
				calls++
				msg := append([]byte(retainedWitnessDomain), nonce[:]...)
				return body, ed25519.Sign(witnessKey, append(msg, body...)), nil
			}}
			check := func(_ context.Context, request teardownproof.RetainedRequest) bool {
				if request.Index != reviews || calls != 1 {
					t.Fatal("unexpected disclosure order")
				}
				reviews++
				return true
			}
			lookup := mountIDAt
			defer func() { mountIDAt = lookup }()
			data, checks := -1, 0
			mountIDAt = func(fd int, entry string) (uint64, error) {
				id, err := lookup(fd, entry)
				if err == nil && calls == tc.want && reviews == tc.want {
					// The journal walk finishes by checking its root by
					// name under DATA. The next held check closes that
					// walk. The following one gates disclosure or success.
					if entry == JournalDirName {
						data = fd
					} else if entry == "" && fd == data {
						checks++
						if checks == 2 {
							cancel()
						}
					}
				}
				return id, err
			}
			ok := client.reviewDiskLocked(ctx, f.env, root, host, saved.Pins, saved.History.Anchors, saved.History.Targets, originals, check)
			mountIDAt = lookup
			if ok || checks != 2 || ctx.Err() != context.Canceled || calls != tc.want || reviews != tc.want {
				t.Fatalf("accepted=%v DATA checks=%d witness calls=%d disclosures=%d", ok, checks, calls, reviews)
			}
			after, current := snapshotFiles(t)
			if !slices.Equal(before, after) || !maps.Equal(anchors, current) {
				t.Fatal("canceled review changed retained records")
			}
		})
	}
	for _, fault := range []string{"short_prefix", "wrong_receipt", "swapped_pins", "missing_target"} {
		t.Run(fault, func(t *testing.T) {
			pins := slices.Clone(saved.Pins)
			a := saved.History.Anchors
			targets := maps.Clone(saved.History.Targets)
			inputs := originals
			switch fault {
			case "short_prefix":
				pins = pins[:1]
				a = a[:4]
				inputs = inputs[:1]
				r, err := DecodeReceipt(saved.History.Journals[0].Receipt)
				if err != nil {
					t.Fatal(err)
				}
				clear(targets)
				for _, x := range r.Archived {
					targets[x.To] = x.Identity
				}
				seed := retainedObservation{Journals: []retainedJournal{{Name: pins[0].PlanSHA256}}, Anchors: a, Targets: targets}
				if !withRetainedLock(t.Context(), f.env, root, host, seed, func(ctx context.Context, _ *fsys, data int, held func() bool, o retainedObservation) bool {
					return readRetainedPrefix(ctx, data, host, pins, o, held) == nil
				}) {
					t.Fatal("prefix reader accepted an extra journal or lost its lease")
				}
			case "wrong_receipt":
				pins[1].ReceiptSHA256 = FileSHA256([]byte("other"))
			case "swapped_pins":
				pins[0], pins[1] = pins[1], pins[0]
			case "missing_target":
				for name := range targets {
					delete(targets, name)
					break
				}
			}
			client := retainedWitness{key: witnessPub, fetch: func(context.Context, Host, [32]byte) ([]byte, []byte, error) {
				t.Fatal("unexpected witness call")
				return nil, nil, nil
			}}
			if client.reviewDiskLocked(t.Context(), f.env, root, host, pins, a, targets, inputs, func(context.Context, teardownproof.RetainedRequest) bool {
				t.Fatal("unexpected disclosure")
				return false
			}) {
				t.Fatal("accepted inconsistent disk history")
			}
		})
	}
	for _, tc := range []struct {
		name                string
		signatures, reviews int
	}{
		{"originals", 2, 2},
		{"swapped records", 0, 0},
		{"second refused", 1, 2},
		{"missing proof", 0, 0},
		{"first refused", 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inputs := slices.Clone(originals)
			snapshot := saved
			switch tc.name {
			case "swapped records":
				inputs[0], inputs[1] = inputs[1], inputs[0]
			case "missing proof":
				snapshot.Originals = snapshot.Originals[:1]
			}
			assertLocked := func() {
				t.Helper()
				fd, err := os.Open(f.host(fxData))
				if err != nil {
					t.Fatal(err)
				}
				defer fd.Close()
				if err := unix.Flock(int(fd.Fd()), unix.LOCK_SH|unix.LOCK_NB); err != unix.EWOULDBLOCK {
					t.Fatal("missing exclusive DATA lock", err)
				}
			}
			signatures, reviews, observations, heads := 0, 0, 0, 0
			w := retainedWitnessResponder{
				host: host, prior: saved.Pins, key: [32]byte(witnessPub), verifier: [32]byte(verifierPub),
				publisher: retainedPublisherFixture(func(_ context.Context, h Host) ([]retainedPin, error) {
					assertLocked()
					heads++
					if h != host {
						t.Fatal("wrong publisher host")
					}
					return saved.Pins, nil
				}),
				observe: func(context.Context) (retainedWitnessSnapshot, error) {
					assertLocked()
					observations++
					return snapshot, nil
				},
				sign: func(_ context.Context, msg []byte) ([]byte, error) {
					assertLocked()
					signatures++
					return ed25519.Sign(witnessKey, msg), nil
				},
			}
			check := func(step context.Context, request teardownproof.RetainedRequest) bool {
				assertLocked()
				if step.Err() != nil || signatures != 1 || reviews >= len(originals) ||
					request.Index != reviews || request.Count != len(originals) ||
					request.PlanSHA256 != saved.Pins[reviews].PlanSHA256 || request.ReceiptSHA256 != saved.Pins[reviews].ReceiptSHA256 ||
					request.Installation != originals[reviews].expected.localInstallation() {
					t.Fatal("wrong disclosure order or identity")
				}
				reviews++
				want := !(reviews == 1 && tc.name == "first refused" || reviews == 2 && tc.name == "second refused")
				if hooks == nil {
					return want
				}
				accepted := hooks.review(t, request)
				assertLocked()
				if accepted != want {
					t.Fatalf("unexpected disclosure result for position %d: %v", request.Index, accepted)
				}
				return accepted
			}
			client := retainedWitness{key: witnessPub, fetch: w.reply}
			got := client.reviewDiskLocked(t.Context(), f.env, root, host, saved.Pins, saved.History.Anchors, saved.History.Targets, inputs, check)
			wantHeads, wantObservations := 4*tc.signatures, 2*tc.signatures
			if tc.name == "missing proof" {
				wantHeads, wantObservations = 1, 1
			}
			if got != (tc.name == "originals") || reviews != tc.reviews || signatures != tc.signatures ||
				heads != wantHeads || observations != wantObservations {
				t.Fatalf("accepted=%v disclosures=%d signatures=%d head reads=%d observations=%d", got, reviews, signatures, heads, observations)
			}
			lock, err := serviceinstall.LockInstallData(f.host(fxData))
			if err != nil {
				t.Fatal("leaked DATA lock", err)
			}
			lock.Close()
			after, current := snapshotFiles(t)
			if !slices.Equal(before, after) || !maps.Equal(anchors, current) {
				t.Fatal("review changed retained records")
			}
		})
	}
	// Only mutate the disposable fixture after every read-only review and
	// comparison of its original stamps has completed.
	t.Run("second_receipt_replaced", func(t *testing.T) {
		if !withRetainedLock(t.Context(), f.env, root, host, saved.History, func(ctx context.Context, _ *fsys, data int, held func() bool, o retainedObservation) bool {
			first := readRetainedPrefix(ctx, data, host, saved.Pins, o, held)
			if len(first) != 7 || inspectRetainedAfterRead(ctx, data, host, saved.Pins, o, first) == nil {
				return false
			}
			path := filepath.Join(journals, saved.Pins[1].PlanSHA256, "receipt.json")
			if err := os.WriteFile(path+".tmp", o.Journals[1].Receipt, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(path+".tmp", path); err != nil {
				t.Fatal(err)
			}
			fresh := readRetainedPrefix(ctx, data, host, saved.Pins, o, held)
			if len(fresh) != 7 || fresh[6].inode == first[6].inode || inspectRetainedAfterRead(ctx, data, host, saved.Pins, o, fresh) == nil {
				return false
			}
			// Isolate the receipt from its parent directory's ctime change.
			fresh[6] = first[6]
			return inspectRetainedAfterRead(ctx, data, host, saved.Pins, o, fresh) == nil
		}) {
			t.Fatal("second receipt identity was not checked")
		}
	})
	// These local checks consume no additional SQL exchanges in the
	// joint fixture. Replace equal bytes while the first disclosure is
	// pending. Detect drift before disclosing the other installation.
	for _, tc := range []struct{ name, path string }{
		{"next_receipt", filepath.Join(journals, saved.Pins[1].PlanSHA256, "receipt.json")},
		{"first_owner", f.host(saved.History.Anchors[0].Path + "/" + AnchorOwnerName)},
	} {
		t.Run("during_first_"+tc.name, func(t *testing.T) {
			body, err := json.Marshal(retainedStatement{Host: host, Pins: saved.Pins})
			if err != nil {
				t.Fatal(err)
			}
			calls, reviews := 0, 0
			client := retainedWitness{key: witnessPub, fetch: func(_ context.Context, _ Host, nonce [32]byte) ([]byte, []byte, error) {
				calls++
				msg := append([]byte(retainedWitnessDomain), nonce[:]...)
				return body, ed25519.Sign(witnessKey, append(msg, body...)), nil
			}}
			check := func(_ context.Context, request teardownproof.RetainedRequest) bool {
				reviews++
				if reviews != 1 || request.Index != 0 || calls != 1 {
					t.Fatal("continued disclosure after local replacement")
				}
				raw, err := os.ReadFile(tc.path)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(tc.path+".tmp", raw, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(tc.path+".tmp", tc.path); err != nil {
					t.Fatal(err)
				}
				return true
			}
			if client.reviewDiskLocked(t.Context(), f.env, root, host, saved.Pins, saved.History.Anchors, saved.History.Targets, originals, check) ||
				calls != 1 || reviews != 1 {
				t.Fatalf("expected refusal after first disclosure, witness calls=%d reviews=%d", calls, reviews)
			}
			// A fresh walk must still accept the exact contents and take
			// the lock again. Only the mid-review identity changed.
			snapshotFiles(t)
		})
	}
}
