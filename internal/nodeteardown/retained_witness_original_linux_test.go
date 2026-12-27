package nodeteardown

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"maps"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/teardownproof"
	"golang.org/x/sys/unix"
)

// Recreate installation fixture paths only under the test root. This is not
// permission to install over a retained archive. Build must still block the
// second teardown. Host facts, systemd and the two signing keys are fixtures.
func TestRetainedWitnessOriginalVerify(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ctx := t.Context()
	f := &applyFixture{fixture: newFixture(t, fixtureOptions{enable: true})}
	root, err := openFS(f.root, 0)
	must(err)
	defer root.close()
	id, err := statxMountID(unix.AT_FDCWD, f.host(fxData))
	must(err)
	f.ip.Snapshot.MountID = strconv.FormatUint(id, 10)
	f.live(func(h *liveHost) { h.MountID = f.ip.Snapshot.MountID })
	f.env.Systemctl = f.systemctl
	f.env.Lock = func(name string) (io.Closer, error) { return serviceinstall.LockInstallData(f.host(name)) }
	install := func(node string) (Input, []byte) {
		t.Helper()
		f.ip = serviceinstall.SealPlan(f.ip)
		raw, err := json.MarshalIndent(f.ip, "", "  ")
		must(err)
		raw = append(raw, '\n')
		ip, err := serviceinstall.ParsePlan(raw)
		must(err)
		f.complete()
		f.enroll(node)
		d := Decision{Version: DecisionVersion, Kind: DecisionKind, Use: UseLabDrill, Hostname: "td-host", MachineIDHash: fxMachine,
			InstallPlanDigest: ip.Digest, Enrollment: EnrollmentEnrolled, NodeID: node, WorkloadTeardown: WorkloadTeardownCompleted,
			Reason: "disposable fixture", DecidedBy: "reviewer", Reference: "test-" + node}
		return Input{InstallPlan: ip, InstallPlanFileSHA256: FileSHA256(raw), Decision: &d, DecisionSHA256: FileSHA256(dvJSON(t, d))}, raw
	}
	initial, installBytes := install(fxNodeID)
	decisionBytes := dvJSON(t, initial.Decision)
	plan, err := Build(ctx, f.env, initial)
	must(err)
	// Retain the original installation pins before any teardown or path reuse.
	identity, valid := originalDataDigest(initial.InstallPlan, plan.Host)
	if !valid {
		t.Fatal("missing original DATA identity")
	}
	expected := installationObservation{NodeID: fxNodeID, Journal: plan.Install, DataIdentity: identity}
	planned, err := Encode(plan)
	must(err)
	applied, err := Apply(ctx, f.env, ApplyInput{Input: initial, PlanBytes: planned, PlanSHA256: FileSHA256(planned), Confirm: plan.Host.Hostname})
	must(err)
	if applied.Status != StatusApplied || applied.Receipt == nil {
		t.Fatal(applied.Status)
	}

	// The bytes verified and attested must be the ones committed in the
	// original DATA journal, without reconstructing a successful report.
	journal := fxData + "/" + JournalDirName + "/" + FileSHA256(planned)
	rawPlan, err := os.ReadFile(f.host(journal + "/plan.json"))
	must(err)
	rawReceipt, err := os.ReadFile(f.host(journal + "/receipt.json"))
	must(err)
	r, err := DecodeReceipt(rawReceipt)
	must(err)
	if applied.ReceiptPath != journal+"/receipt.json" || !bytes.Equal(rawPlan, planned) ||
		r.PlanSHA256 != FileSHA256(rawPlan) || r.PlanDigest != plan.Digest || r.Host != plan.Host ||
		r.Install.PlanDigest != initial.InstallPlan.Digest || r.Install.InstallPlanFileSHA256 != initial.InstallPlanFileSHA256 ||
		r.CP.NodeID != fxNodeID || r.CP.Verification != VerificationCPUnverified || r.CP.DecisionSHA256 != initial.DecisionSHA256 {
		t.Fatal("original receipt provenance mismatch")
	}
	// A receipt and a full check count cannot stand in for a successful
	// original verification. Simulate one unit still present before reuse.
	incomplete := f.env
	incomplete.Units = func(c context.Context, name string) (serviceinstall.ServiceState, error) {
		if name == serviceinstall.HelperUnitName {
			return serviceinstall.ServiceState{LoadState: "loaded", ActiveState: "inactive"}, nil
		}
		return f.env.Units(c, name)
	}
	failed, err := Verify(ctx, incomplete, rawReceipt)
	if err == nil || failed.Status != "failed" || !slices.Equal(failed.Problems, []string{"unit_present:" + serviceinstall.HelperUnitName}) {
		t.Fatalf("unexpected incomplete verification: %+v, %v", failed, err)
	}
	report, err := Verify(ctx, f.env, rawReceipt)
	must(err)
	if report.Status != StatusVerified || report.Problems == nil || len(report.Problems) != 0 || len(r.Anchors) != 4 ||
		failed.Checked != report.Checked || report.Checked != len(r.Anchors)+len(r.Archived)+len(r.Units)+1 {
		t.Fatalf("unexpected original verification: %+v", report)
	}
	t.Logf("original Verify checked %d objects (%d anchors, %d destinations, %d units, 1 runtime directory)", report.Checked, len(r.Anchors), len(r.Archived), len(r.Units))
	pins := []retainedPin{{PlanSHA256: FileSHA256(rawPlan), ReceiptSHA256: FileSHA256(rawReceipt)}}
	local := retainedObservation{Journals: []retainedJournal{{pins[0].PlanSHA256, rawPlan, rawReceipt}}, Anchors: r.Anchors, Targets: map[string]Identity{}}
	for _, a := range r.Archived {
		local.Targets[a.To] = a.Identity
	}
	verifierPub, verifierKey, err := ed25519.GenerateKey(nil)
	must(err)
	witnessPub, witnessKey, err := ed25519.GenerateKey(nil)
	must(err)
	originals := []retainedInstallation{{expected: expected, plan: installBytes, decision: decisionBytes}}
	if bad, ok := originalObservation(ctx, incomplete, root, plan.Host, pins, local, originals); ok || bad.Report.Status != "" {
		t.Fatal("attested failed verification")
	}
	t.Run("journal changed during original verification", func(t *testing.T) {
		changed := false
		probe := f.env
		probe.Units = func(ctx context.Context, name string) (serviceinstall.ServiceState, error) {
			if !changed {
				fd, err := os.Open(f.host(fxData))
				if err != nil {
					t.Fatal(err)
				}
				defer fd.Close()
				if err := unix.Flock(int(fd.Fd()), unix.LOCK_SH|unix.LOCK_NB); err != unix.EWOULDBLOCK {
					t.Fatal("missing lock", err)
				}
				path := f.host(journal + "/receipt.json")
				if err := os.WriteFile(path+".replacement", rawReceipt, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(path+".replacement", path); err != nil {
					t.Fatal(err)
				}
				changed = true
			}
			return f.env.Units(ctx, name)
		}
		bad, ok := originalObservation(ctx, probe, root, plan.Host, pins, local, originals)
		if !changed || ok || bad.Report.Status != "" {
			t.Fatal("missed receipt replacement")
		}
	})
	original, ok := originalObservation(ctx, f.env, root, plan.Host, pins, local, originals)
	if !ok || original.Host != plan.Host || original.NodeID != fxNodeID || original.InstallPlanSHA256 != initial.InstallPlan.Digest || !slices.Equal(original.Prefix, pins) || original.Report.Checked != report.Checked {
		t.Fatal("original observation does not match applied teardown")
	}
	proof := retainedOriginalFixture(t, original, verifierKey)
	saved := retainedWitnessSnapshot{Committed: true, Pins: slices.Clone(pins), Originals: []retainedOriginalProof{proof}, History: retainedObservation{
		Journals: []retainedJournal{{pins[0].PlanSHA256, bytes.Clone(rawPlan), bytes.Clone(rawReceipt)}},
		Anchors:  slices.Clone(r.Anchors), Targets: maps.Clone(local.Targets),
	}}

	anchors, targets := slices.Clone(local.Anchors), maps.Clone(local.Targets)
	check := func(t *testing.T, s retainedWitnessSnapshot, want bool, fault string) {
		t.Helper()
		reads, signatures, disclosures := 0, 0, 0
		step, cancel := context.WithCancel(t.Context())
		defer cancel()
		replaceReceipt := func() {
			t.Helper()
			path := f.host(journal + "/receipt.json")
			if err := os.WriteFile(path+".new", rawReceipt, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(path+".new", path); err != nil {
				t.Fatal(err)
			}
		}
		assertLocked := func() {
			fd, err := os.Open(f.host(fxData))
			if err != nil {
				t.Fatal(err)
			}
			defer fd.Close()
			if err := unix.Flock(int(fd.Fd()), unix.LOCK_SH|unix.LOCK_NB); err != unix.EWOULDBLOCK {
				t.Fatal("missing exclusive DATA lock", err)
			}
		}
		w := retainedWitnessResponder{
			host: plan.Host, prior: slices.Clone(pins), key: [32]byte(witnessPub), verifier: [32]byte(verifierPub),
			publisher: retainedPublisherFixture(func(_ context.Context, host Host) ([]retainedPin, error) {
				assertLocked()
				if host != plan.Host {
					t.Fatal("wrong head scope")
				}
				return pins, nil
			}),
			observe: func(context.Context) (retainedWitnessSnapshot, error) {
				assertLocked()
				reads++
				return s, nil
			},
			sign: func(_ context.Context, msg []byte) ([]byte, error) {
				assertLocked()
				signatures++
				if (signatures == 1 && fault == "replacement at first signature") ||
					(signatures == 2 && fault == "replacement at second signature") {
					replaceReceipt()
				}
				return ed25519.Sign(witnessKey, msg), nil
			},
		}
		client := retainedWitness{key: witnessPub, fetch: w.reply}
		var disclose teardownproof.RetainedDisclosureCheck = func(ctx context.Context, request teardownproof.RetainedRequest) bool {
			assertLocked()
			disclosures++
			if ctx.Err() != nil || signatures != 1 || reads != 2 || request.Index != 0 || request.Count != 1 ||
				request.PlanSHA256 != pins[0].PlanSHA256 || request.ReceiptSHA256 != pins[0].ReceiptSHA256 ||
				request.Installation != expected.localInstallation() {
				t.Fatal("wrong original disclosure request or phase")
			}
			switch fault {
			case "refused disclosure":
				return false
			case "replacement during disclosure":
				replaceReceipt()
			case "cancelled during disclosure":
				cancel()
			}
			return true
		}
		if fault == "missing disclosure" {
			disclose = nil
		}
		got := client.reviewOriginalLocked(step, f.env, root, plan.Host, pins[0], anchors, targets, expected, installBytes, decisionBytes, disclose)
		wantReads, wantSignatures, wantDisclosures := 1, 0, 0
		switch fault {
		case "missing disclosure":
			wantReads = 0
		case "replacement at first signature":
			wantReads, wantSignatures = 2, 1
		case "refused disclosure", "replacement during disclosure", "cancelled during disclosure":
			wantReads, wantSignatures, wantDisclosures = 2, 1, 1
		case "replacement at second signature", "":
			wantReads, wantSignatures, wantDisclosures = 4, 2, 1
		}
		if got != want || reads != wantReads || signatures != wantSignatures || disclosures != wantDisclosures {
			t.Fatalf("accepted=%v reads=%d signatures=%d disclosures=%d", got, reads, signatures, disclosures)
		}
		lock, err := serviceinstall.LockInstallData(f.host(fxData))
		if err != nil {
			t.Fatal("leaked DATA lock", err)
		}
		lock.Close()
	}
	t.Run("failed original", func(t *testing.T) {
		bad := original
		bad.Report = failed
		candidate := saved
		candidate.Originals = []retainedOriginalProof{retainedOriginalFixture(t, bad, verifierKey)}
		check(t, candidate, false, "invalid proof")
	})
	t.Run("before reuse", func(t *testing.T) { check(t, saved, true, "") })

	// A second fixture installation uses the same service paths but has
	// a different plan and enrollment. Verify correctly sees live paths.
	f.ip.CreatedAt = f.ip.CreatedAt.Add(time.Minute)
	f.ip.Snapshot.ObservedAt = f.ip.CreatedAt
	next, nextBytes := install("node-second")
	if next.InstallPlan.Digest == initial.InstallPlan.Digest {
		t.Fatal("fixture reused install plan")
	}
	repeated, err := Verify(ctx, f.env, rawReceipt)
	if err == nil || repeated.Status != "failed" || repeated.Checked != report.Checked ||
		!slices.Contains(repeated.Problems, "still_present:"+fxData+"/service-install") ||
		!slices.Contains(repeated.Problems, "still_present:"+fxData+"/service-agent") ||
		!slices.Contains(repeated.Problems, "unit_present:"+serviceinstall.HelperUnitName) {
		t.Fatalf("old receipt did not detect reused paths: %+v, %v", repeated, err)
	}
	if bad, ok := originalObservation(ctx, f.env, root, plan.Host, pins, local, originals); ok || bad.Report.Status != "" {
		t.Fatal("reconstructed original verification after reuse")
	}
	blocked, err := Build(ctx, f.env, next)
	must(err)
	if blocked.Applicable || blocked.CP.NodeID != next.Decision.NodeID || !hasUnattributed(blocked, fxData+"/"+JournalDirName, ReasonTeardownJournalPresent) {
		t.Fatalf("second installation escaped retention fence: %+v", blocked.Unattributed)
	}
	for _, a := range r.Anchors {
		if !hasUnattributed(blocked, a.Path, ReasonForeignAnchor) {
			t.Fatal("missing prior archive blocker", a.Path)
		}
	}
	fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
	must(err)
	defer unix.Close(fd)
	for _, name := range []string{fxData + "/service-agent/identity.json", fxData + "/service-install/complete.json", serviceinstall.TeardownConfigRoot + "/ticket"} {
		_, err = unix.InotifyAddWatch(fd, f.host(name), unix.IN_OPEN|unix.IN_ACCESS|unix.IN_MODIFY|unix.IN_MOVE_SELF|unix.IN_DELETE_SELF)
		must(err)
	}
	// Discard the original journal buffers on the reader side. The
	// witness keeps its own copy. Only the independent pins and archive
	// identities cross the reinstall boundary into local collection.
	local = retainedObservation{}
	read := func(ctx context.Context) (retainedObservation, bool) {
		return readRetainedOriginal(ctx, f.env, root, plan.Host, pins[0], anchors, targets)
	}
	for _, name := range []string{"busy DATA", "cancelled", "extra journal", "plan drift", "receipt drift", "wrong target", "protected inode"} {
		t.Run(name, func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			c, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch name {
			case "busy DATA":
				lock, err := serviceinstall.LockInstallData(f.host(fxData))
				must(err)
				defer lock.Close()
			case "cancelled":
				cancel()
			case "extra journal":
				path := f.host(fxData + "/" + JournalDirName + "/extra")
				must(os.Mkdir(path, 0700))
				defer func() { must(os.Remove(path)) }()
			case "plan drift", "receipt drift":
				file, data := "plan.json", rawPlan
				if name == "receipt drift" {
					file, data = "receipt.json", rawReceipt
				}
				path := f.host(journal + "/" + file)
				altered := bytes.Clone(data)
				altered[len(data)/2] ^= 1
				must(os.WriteFile(path, altered, 0600))
				defer func() { must(os.WriteFile(path, data, 0600)) }()
			case "protected inode":
				// Reserve the receipt inode as an archive payload. Even a
				// byte-perfect journal match must not open it in this case.
				file := f.host(journal + "/receipt.json")
				var st unix.Stat_t
				must(unix.Stat(file, &st))
				path := r.Archived[0].To
				old := targets[path]
				alias := old
				alias.Device, alias.Inode = uint64(st.Dev), st.Ino
				targets[path] = alias
				defer func() { targets[path] = old }()
				watch, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
				must(err)
				defer unix.Close(watch)
				_, err = unix.InotifyAddWatch(watch, file, unix.IN_OPEN|unix.IN_ACCESS)
				must(err)
				defer func() {
					if _, err := unix.Read(watch, make([]byte, 4096)); err != unix.EAGAIN {
						t.Error("opened reserved inode", err)
					}
				}()
			case "wrong target":
				path := r.Archived[0].To
				old := targets[path]
				delete(targets, path)
				defer func() { targets[path] = old }()
			}
			if o, ok := read(c); ok || o.Journals != nil || o.Anchors != nil || o.Targets != nil {
				t.Fatal("invalid readback exposed history")
			}
		})
	}
	local, ok = read(ctx)
	if !ok || len(local.Journals) != 1 || !bytes.Equal(local.Journals[0].Plan, rawPlan) || !bytes.Equal(local.Journals[0].Receipt, rawReceipt) {
		t.Fatal("unable to recover the pinned original journal after reinstall")
	}
	// Both installations used this DATA inode. Only the first has a completed
	// teardown, and the second must never inherit its retained receipt.
	nextIdentity, valid := originalDataDigest(next.InstallPlan, plan.Host)
	successor := installationObservation{NodeID: next.Decision.NodeID, Journal: blocked.Install, DataIdentity: nextIdentity}
	if !valid || nextIdentity != identity || !successor.matchesRetainedPlan(plan.Host, nextBytes) ||
		!retainedDecisionMatches(blocked.CP, plan.Host, blocked.Install.PlanDigest, dvJSON(t, next.Decision)) {
		t.Fatal("expected a valid second installation on the original DATA directory")
	}
	first := retainedInstallation{expected: expected, plan: installBytes, decision: decisionBytes}
	second := retainedInstallation{expected: successor, plan: nextBytes, decision: dvJSON(t, next.Decision)}
	for _, tc := range []struct {
		name   string
		inputs []retainedInstallation
		want   bool
		calls  int
	}{
		{"chain original", []retainedInstallation{first}, true, 2},
		{"chain successor", []retainedInstallation{second}, false, 0},
		{"chain mixed", []retainedInstallation{first, second}, false, 0},
		{"chain longer", []retainedInstallation{first}, false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			head := slices.Clone(pins)
			if tc.name == "chain longer" {
				head = append(head, retainedPin{FileSHA256([]byte("next plan")), FileSHA256([]byte("next receipt"))})
			}
			body, err := json.Marshal(retainedStatement{Host: plan.Host, Pins: head})
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			client := retainedWitness{key: witnessPub, fetch: func(_ context.Context, h Host, nonce [32]byte) ([]byte, []byte, error) {
				calls++
				if h != plan.Host {
					t.Fatal("wrong witness host")
				}
				data, err := os.Open(f.host(fxData))
				if err != nil {
					t.Fatal(err)
				}
				defer data.Close()
				if err := unix.Flock(int(data.Fd()), unix.LOCK_SH|unix.LOCK_NB); err != unix.EWOULDBLOCK {
					t.Fatal("missing exclusive DATA lock", err)
				}
				msg := append([]byte(retainedWitnessDomain), nonce[:]...)
				return body, ed25519.Sign(witnessKey, append(msg, body...)), nil
			}}
			reviews := 0
			compare := func(step context.Context, request teardownproof.RetainedRequest) bool {
				reviews++
				if calls != 1 || step.Err() != nil || request.Index != 0 || request.Count != 1 ||
					request.PlanSHA256 != pins[0].PlanSHA256 || request.ReceiptSHA256 != pins[0].ReceiptSHA256 ||
					request.Installation != expected.localInstallation() {
					t.Fatal("unexpected installation disclosure")
				}
				return true
			}
			got := client.reviewLocked(t.Context(), f.env, root, plan.Host, pins, local, tc.inputs, compare)
			if got != tc.want || calls != tc.calls || reviews > 1 || (reviews == 1) != tc.want {
				t.Fatalf("accepted=%v challenges=%d disclosures=%d", got, calls, reviews)
			}
			lock, err := serviceinstall.LockInstallData(f.host(fxData))
			if err != nil {
				t.Fatal("leaked DATA lock", err)
			}
			lock.Close()
		})
	}
	// No locally supplied observation enters the signed comparison.
	for _, field := range []string{"node", "intent", "completion", "DATA", "plan", "file", "other plan bytes", "next decision", "decision reference", "decision whitespace", "missing decision"} {
		t.Run("original "+field, func(t *testing.T) {
			wrong, raw, decision := expected, installBytes, decisionBytes
			switch field {
			case "node":
				wrong.NodeID = next.Decision.NodeID
			case "intent":
				wrong.Journal.IntentSHA256 = FileSHA256([]byte("other intent"))
			case "completion":
				wrong.Journal.CompleteSHA256 = FileSHA256([]byte("other completion"))
			case "DATA":
				wrong.DataIdentity[0] ^= 1
			case "plan":
				wrong.Journal.PlanDigest = next.InstallPlan.Digest
			case "file":
				wrong.Journal.InstallPlanFileSHA256 = next.InstallPlanFileSHA256
			case "other plan bytes":
				raw = nextBytes
			case "next decision":
				decision = dvJSON(t, next.Decision)
			case "decision reference":
				changed := *initial.Decision
				changed.Reference += "-other"
				decision = dvJSON(t, changed)
			case "decision whitespace":
				decision = append(bytes.Clone(decisionBytes), '\n')
			case "missing decision":
				decision = nil
			}
			client := retainedWitness{key: witnessPub, fetch: func(context.Context, Host, [32]byte) ([]byte, []byte, error) {
				t.Fatal("mismatched installation reached witness")
				return nil, nil, nil
			}}
			disclose := func(context.Context, teardownproof.RetainedRequest) bool {
				t.Fatal("mismatched installation reached disclosure")
				return false
			}
			if client.reviewOriginalLocked(t.Context(), f.env, root, plan.Host, pins[0], anchors, targets, wrong, raw, decision, disclose) {
				t.Fatal("accepted mismatched installation")
			}
		})
	}
	for _, fault := range []string{"replacement at first signature", "replacement at second signature",
		"missing disclosure", "refused disclosure", "replacement during disclosure", "cancelled during disclosure"} {
		t.Run(fault, func(t *testing.T) { check(t, saved, false, fault) })
	}
	t.Run("after reuse", func(t *testing.T) { check(t, saved, true, "") })
	for _, name := range []string{"missing proof", "unsigned original", "failed recheck", "second installation"} {
		t.Run(name, func(t *testing.T) {
			candidate := saved
			candidate.Originals = slices.Clone(saved.Originals)
			bad := original
			switch name {
			case "missing proof":
				candidate.Originals = nil
			case "unsigned original":
				candidate.Originals[0].Signature = nil
			case "failed recheck":
				bad.Report = repeated
				candidate.Originals[0] = retainedOriginalFixture(t, bad, verifierKey)
			case "second installation":
				bad.NodeID, bad.InstallPlanSHA256 = next.Decision.NodeID, next.InstallPlan.Digest
				candidate.Originals[0] = retainedOriginalFixture(t, bad, verifierKey)
			}
			check(t, candidate, false, "invalid proof")
		})
	}
	if n, err := unix.Read(fd, make([]byte, 8192)); err != unix.EAGAIN || n > 0 {
		t.Fatal("review touched reused files", n, err)
	}
	after, err := Build(ctx, f.env, next)
	must(err)
	if after.Applicable || after.Digest != blocked.Digest {
		t.Fatal("history review changed the second teardown plan")
	}
}
