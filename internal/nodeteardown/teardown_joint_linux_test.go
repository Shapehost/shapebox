//go:build integration

package nodeteardown

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/teardownproof"
	"github.com/shapehost/shapebox/internal/teardownproof/jointtest"
	"golang.org/x/sys/unix"
)

// Unlike the local comparator fixture, this child has neither a signing
// key nor a witness key. The only terminal digests come from the workspace.
func TestTeardownJointOrdinaryComparator(t *testing.T) {
	jointComparator(t, jointOrdinary)
}

func TestTeardownJointPairedComparator(t *testing.T) {
	jointComparator(t, jointPaired)
}

func TestTeardownJointWarmComparator(t *testing.T) {
	jointComparator(t, jointWarm)
}

func TestTeardownJointMixedComparator(t *testing.T) {
	jointComparator(t, jointMixed)
}

func TestTeardownJointMixedAssignmentComparator(t *testing.T) {
	jointComparator(t, jointMixedAssignment)
}

type jointHistory int

const (
	jointOrdinary jointHistory = iota
	jointPaired
	jointWarm
	jointMixed
	jointMixedAssignment
)

func jointComparator(t *testing.T, history jointHistory) {
	t.Helper()
	// Assignment-backed histories use the one-process witness exchange.
	mixed := history == jointMixedAssignment
	paired, warm := history != jointOrdinary && !mixed, history == jointWarm || history == jointMixed
	raw := os.Getenv("SHAPEBOX_TEST_JOINT_LOCAL")
	if raw == "" || os.Getenv("SHAPEBOX_TEST_ISOLATED_TEARDOWN") != "1" {
		t.Skip("requires joint fixture")
	}
	requireRoot(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	var input struct {
		Request                    hostruntime.RecoveryInventoryRequest
		Public, Challenge, Receipt string
		ProbeOnly                  bool
	}
	must(json.Unmarshal([]byte(raw), &input))
	if input.ProbeOnly && history != jointPaired {
		t.Fatal("issuer probes require a cold pair")
	}
	q := input.Request
	wantOwners := 1
	if paired {
		wantOwners = 2
	}
	if history == jointMixed {
		wantOwners = 4
	}
	if mixed {
		wantOwners = 3
	}
	if len(q.Owners) != wantOwners {
		t.Fatal("unexpected joint owner count")
	}
	phase, dir := os.Getenv("SHAPEBOX_TEST_JOINT_PHASE"), os.Getenv("SHAPEBOX_TEST_JOINT_DIR")
	limit := 45 * time.Second
	// Only the second cold phase runs all 438 enrollment challenges
	// alongside the 221 issuer challenges. Keep each custody call bounded.
	if history == jointPaired && phase == "second" {
		limit = 90 * time.Second
	}
	ctx, cancel := context.WithTimeout(t.Context(), limit)
	defer cancel()
	if paired {
		requirePairedScratch(t)
		if (phase != "first" && phase != "second") || dir == "" {
			t.Fatal("missing reviewer handoff")
		}
	} else if phase != "" || dir != "" {
		t.Fatal("unexpected reviewer handoff")
	}
	f := jointInstall(t, q, input.Public, warm, dir, phase)
	ip := f.ip
	ws := q.FleetProfile.Workspace
	graph, err := hostruntime.InspectTeardownInventory(ctx, q)
	must(err)
	root, err := os.Open(ws)
	must(err)
	defer root.Close()
	generation, err := hostruntime.VerifyAcceptedQualificationGenerationAt(ctx, root, q.FleetProfile, q.NodeID, input.Public, input.Challenge, input.Receipt)
	must(err)
	if generation != q.OldGeneration.SHA256() {
		t.Fatal("unexpected qualification")
	}
	decision := Decision{Version: DecisionVersion, Kind: DecisionKind, Use: UseLabDrill, Hostname: "td-host", MachineIDHash: q.OldGeneration.MachineIDHash, InstallPlanDigest: ip.Digest, Enrollment: EnrollmentEnrolled, NodeID: q.NodeID, WorkloadTeardown: WorkloadTeardownCompleted, Reason: "disposable fixture", DecidedBy: "reviewer", Reference: "test"}
	local := inventoryObservation{NodeID: q.NodeID, Hostname: decision.Hostname, MachineIDHash: decision.MachineIDHash, InstallPlanSHA256: ip.Digest, AcceptedGenerationSHA256: generation, Decision: dvJSON(t, decision)}
	if !paired {
		terminals, err := inventoryTerminals(ctx, root)
		must(err)
		if len(terminals) != len(q.Owners) {
			t.Fatal("unexpected local inventory")
		}
		for i, terminal := range terminals {
			if terminal.OwnerOperationID != q.Owners[i].OwnerOperationID {
				t.Fatal("terminal differs from independent owner")
			}
			local.Owners = append(local.Owners, inventoryOwnerEvidence{Owner: q.Owners[i], HeadOperationID: terminal.HeadOperationID, GenerationSHA256: generation, StopSHA256: terminal.StopSHA256, DeleteSHA256: terminal.DeleteSHA256})
		}
	}
	installBytes := jointInstallBytes(t, ip)
	in := Input{InstallPlan: ip, InstallPlanFileSHA256: sum(installBytes), Decision: &decision, DecisionSHA256: sum(local.Decision)}
	var ordinaryInstallPath string
	if !paired {
		reviewDir := t.TempDir()
		must(os.Chmod(reviewDir, 0700))
		ordinaryInstallPath = jointInstallPath(t, reviewDir)
		must(WritePlanFile(ordinaryInstallPath, installBytes, ForbiddenOutputRoots(q.Root.AllowedParent.Path)))
	}
	before, err := Build(ctx, f.env, in)
	must(err)
	obj, found := objectOf(before, ws)
	if history == jointOrdinary && (!before.Applicable || !found || obj.Attribution != AttributionDrainVerifiedRetained) {
		t.Fatal("unexpected baseline", before.Unattributed)
	}

	send := func(v any) { t.Helper(); _, err := fmt.Printf("%s%s\n", jointtest.Prefix, dvJSON(t, v)); must(err) }
	// Reopen with separate flags so stalled replies cannot indefinitely
	// retain DATA. Keep the same scanner through the service handoff.
	var replies *os.File
	inputPipe := os.Stdin
	if history == jointPaired && phase == "second" {
		replies, err = os.OpenFile("/proc/self/fd/0", os.O_RDONLY|unix.O_NONBLOCK, 0)
		must(err)
		defer replies.Close()
		end, _ := ctx.Deadline()
		must(replies.SetReadDeadline(end))
		inputPipe = replies
	}
	scanner := bufio.NewScanner(inputPipe)
	scanner.Buffer(nil, 1<<20)
	receive := func(v any) {
		t.Helper()
		if !scanner.Scan() {
			t.Fatal("missing SQL response", scanner.Err())
		}
		must(json.Unmarshal(scanner.Bytes(), v))
	}
	digest, ok := originalDataDigest(ip, before.Host)
	if !ok {
		t.Fatal("invalid original installation identity")
	}
	originalInstall := teardownproof.Installation{NodeID: q.NodeID, PlanDigest: ip.Digest, PlanFile: before.Install.InstallPlanFileSHA256,
		Intent: before.Install.IntentSHA256, Complete: before.Install.CompleteSHA256, DataIdentity: digest}
	send(originalInstall)
	var baseline jointtest.OrdinaryBaseline
	candidatePlan := before
	if mixed {
		if before.Applicable || len(before.Unattributed) != 2 {
			t.Fatal("expected blocked snapshot and restore journals")
		}
		// Supply the fixture's independent request before seeing any SQL claims.
		candidateEnv := f.env
		candidateEnv.Inventory = ProductionEnvironment().Inventory
		candidateEnv.InventoryRequest = &q
		candidateEnv.InventoryRequestSHA256 = sum(dvJSON(t, q))
		candidatePlan, err = Build(ctx, candidateEnv, in)
		must(err)
		if !candidatePlan.Applicable {
			t.Fatal("mixed candidate remains blocked", candidatePlan.Unattributed)
		}
	}
	if !paired {
		raw, err := Encode(candidatePlan)
		must(err)
		baseline.Plan = sha256.Sum256(raw)
		baseline.Request = sha256.Sum256(dvJSON(t, q))
		graphBytes, err := hex.DecodeString(graph.SHA256())
		must(err)
		baseline.Graph = [32]byte(graphBytes)
		send(baseline)
	}
	var client initialClientPin
	if paired && !warm {
		client = initialClientPin(jointClientPin(t, ctx, f, q.NodeID))
		send(client)
	}
	var supplied jointtest.Review
	var recordPin [32]byte
	if phase == "second" {
		var recovered struct {
			Review jointtest.Review
			Record string
		}
		receive(&recovered)
		if len(recovered.Record) != hex.EncodedLen(len(recordPin)) {
			t.Fatal("wrong review pin size")
		}
		if _, err := hex.Decode(recordPin[:], []byte(recovered.Record)); err != nil {
			t.Fatal("invalid review pin")
		}
		supplied = recovered.Review
	} else {
		receive(&supplied)
	}
	signed := supplied.Signed
	originalBody, originalSignature := bytes.Clone(signed.Body), bytes.Clone(signed.Signature)
	// The SQL signer may already be in the next Unix second. This unverified
	// timestamp can only delay the fixture before it acquires DATA. The real
	// verifier still checks the exact signed bytes against the Linux clock.
	var stamp struct{ IssuedAt int64 }
	must(json.Unmarshal(signed.Body, &stamp))
	if delay := time.Until(time.Unix(stamp.IssuedAt, 0)); delay > 0 {
		if delay > 5*time.Second {
			t.Fatalf("SQL signing clock leads by %v", delay)
		}
		t.Logf("waiting %v for SQL issuance", delay)
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	checkpoint := dvJSON(t, supplied.Head)
	authority := inventoryAuthority{Qualification: inventoryQualification{QualificationChallengeID: input.Challenge, ExecutionPublicKey: input.Public},
		PublicKey: supplied.Key[:], Actor: supplied.Actor, PlatformAdmin: true, NodeID: q.NodeID, InstallPlanSHA256: ip.Digest,
		Challenge: supplied.Challenge, Snapshot: supplied.Snapshot, ExportSHA256: supplied.ExportSHA256, OrdinaryAssignments: supplied.Head}
	other, err := os.Open(q.Root.AllowedParent.Path)
	must(err)
	defer other.Close()
	locked := func() {
		t.Helper()
		if unix.Flock(int(other.Fd()), unix.LOCK_SH|unix.LOCK_NB) != unix.EWOULDBLOCK {
			t.Fatal("lost DATA lock")
		}
	}
	reads, checkpoints, locks, builds, drains := 0, 0, 0, 0, 0
	env := f.env
	env.Lock = func(path string) (io.Closer, error) { locks++; return f.env.Lock(path) }
	env.Facts = func(ctx context.Context, plan serviceinstall.Plan) (HostFacts, error) {
		locked()
		builds++
		return f.env.Facts(ctx, plan)
	}
	env.Drain = func(ctx context.Context, profile hostruntime.Profile) error {
		locked()
		drains++
		return f.env.Drain(ctx, profile)
	}
	if paired {
		if supplied.Head != (teardownproof.AssignmentHead{}) || len(supplied.Witness) != 0 {
			t.Fatal("paired source and fork must be attributable from journals alone")
		}
		capture, forkPositions := checkJointPairs(t, ctx, root, graph, q.Owners, signed, warm)
		blockers := []Unattributed{{Object: ws + "/paired-snapshots", Reason: ReasonInventoryRequired}, {Object: ws + "/snapshot-restores", Reason: ReasonInventoryRequired}}
		if before.Applicable || !slices.Equal(before.Unattributed, blockers) {
			t.Fatal("unexpected paired baseline", before.Unattributed)
		}
		// Exercise the same signed SQL history in every case. Only the
		// independently observed terminals or the authority refresh vary.
		type comparison struct {
			name                 string
			reads, checks, walks int
		}
		cases := []comparison{
			{"stable", 3, 1, 3},
			// Eighteen extra rebuilds. The reordered receipt stops one rebuild
			// before its scan, so explicitly test that scan in isolation too.
			{"fresh comparison", 3, 19, 21},
			{"crossed deletion receipts", 1, 0, 0},
			{"authority drift", 3, 0, 2},
		}
		total := 17
		if !warm {
			// Reject a client replacement after one rebuild, then require
			// both rebuilds again for a new successful challenge.
			// The qualified comparison requires another pair of walks.
			cases[1].checks += 6
			cases[1].walks += 5
			total += 3
		}
		if warm {
			cases = append(cases,
				comparison{"shutdown evidence only", 1, 0, 0},
				comparison{"inner deletion only", 1, 0, 0},
				comparison{"owner substituted for resume", 1, 0, 0})
		}
		if history == jointMixed {
			cases = append(cases, comparison{"crossed fork terminals", 1, 0, 0})
		}
		cases = append(cases, comparison{"replayed refresh", 1, 0, 0}, comparison{"admin demoted", 2, 0, 1})
		refreshKey, err := hex.DecodeString(os.Getenv("SHAPEBOX_TEST_REFRESH_KEY"))
		must(err)
		var previous jointtest.PairedRefreshResponse
		var candidate Plan
		var retained pairedPlanEvidence
		var acceptance hostruntime.QualificationProvenanceAcceptance
		refreshes := 0
		if phase == "first" {
			cases = cases[:1]
		} else {
			cases = cases[1:]
			if input.ProbeOnly {
				// Three ordinary walks and one rebuild, then one rebuild
				// and one walk on either side of the plan challenge.
				cases = []comparison{{"fresh comparison", 3, 3, 5}}
			}
			refreshes = 3
		}
		for _, tc := range cases {
			name := tc.name
			locks, builds, drains, reads = 0, 0, 0, 0
			checks := 0
			review := inventoryReview{observe: func(context.Context) (inventoryAuthority, error) {
				locked()
				reads++
				current := authority
				if name == "authority drift" && reads == 3 {
					current.Disabled = true
				}
				return current, nil
			}}
			if name == "stable" || name == "fresh comparison" || name == "replayed refresh" || name == "admin demoted" {
				review.pairedRefresh = &pairedInventoryRevalidation{expected: supplied.PairedRefresh, key: refreshKey,
					fetch: func(ctx context.Context, nonce [32]byte) (teardownproof.PairedRevalidation, []byte, error) {
						locked()
						if name == "replayed refresh" {
							return previous.Observation, previous.Signature, nil
						}
						refreshes++
						if nonce == [32]byte{} || ctx.Err() != nil || refreshes > total {
							t.Fatal("invalid paired challenge", refreshes)
						}
						send(jointtest.Challenge{Nonce: nonce, Refresh: true})
						var response jointtest.PairedRefreshResponse
						receive(&response)
						if len(response.Signature) == 0 {
							return teardownproof.PairedRevalidation{}, nil, errInventoryPreview
						}
						previous = response
						return response.Observation, response.Signature, nil
					}}
			}
			var result pairedInventoryReview
			plan, err := buildWithLockedReview(ctx, env, in, func(p *planner, host Host, revalidate func() bool) error {
				locked()
				if host != before.Host || !slices.Equal(p.unattributed, blockers) {
					t.Fatal("wrong locked plan")
				}
				observed := local
				observed.Owners = jointPairedTerminals(t, p, host, root, q, graph, authority.Qualification, input.Receipt, capture)
				if warm {
					source, inner := jointWarmSource(t, p, ws, graph, capture, observed.Owners)
					switch name {
					case "shutdown evidence only":
						source.StopSHA256 = capture.ShutdownEvidenceSHA256
					case "inner deletion only":
						source.DeleteSHA256 = inner
					case "owner substituted for resume":
						source.HeadOperationID = source.Owner.OwnerOperationID
					}
				}
				var err error
				if name == "crossed deletion receipts" {
					a, b := &observed.Owners[0], &observed.Owners[1]
					if a.DeleteSHA256 == b.DeleteSHA256 {
						t.Fatal("expected distinct deletion receipts")
					}
					a.DeleteSHA256, b.DeleteSHA256 = b.DeleteSHA256, a.DeleteSHA256
				}
				if name == "crossed fork terminals" {
					a, b := &observed.Owners[forkPositions[0]], &observed.Owners[forkPositions[1]]
					if a.StopSHA256 == b.StopSHA256 || a.DeleteSHA256 == b.DeleteSHA256 {
						t.Fatal("expected distinct fork terminals")
					}
					a.StopSHA256, b.StopSHA256 = b.StopSHA256, a.StopSHA256
					a.DeleteSHA256, b.DeleteSHA256 = b.DeleteSHA256, a.DeleteSHA256
				}
				result, err = p.reviewPairedInventoryLocked(signed, review, observed, host, func() bool {
					locked()
					checks++
					return revalidate()
				})
				locked()
				if name == "fresh comparison" {
					must(err)
					if retained != (pairedPlanEvidence{}) || candidate.Digest != "" {
						t.Fatal("review state leaked across reload")
					}
					refuseRecord := func(raw []byte, pin [32]byte, original teardownproof.Installation) {
						t.Helper()
						plan, review, err := p.reopenPairedRecord(raw, pin, original)
						if err == nil || !reflect.DeepEqual(plan, Plan{}) || review != (pairedPlanEvidence{}) || refreshes != 6 {
							t.Fatal("invalid reload exposed a result")
						}
					}
					record := readPairedRecord(t, dir)
					wrong := recordPin
					wrong[0] ^= 1
					refuseRecord(record, wrong, originalInstall)
					forged := bytes.Clone(record)
					forged[pairedRecordOffset-1] ^= 1
					refuseRecord(forged, sha256.Sum256(forged), originalInstall)
					replaced := originalInstall
					replaced.DataIdentity[0] ^= 1
					refuseRecord(record, recordPin, replaced)
					candidate, retained, err = p.reopenPairedRecord(record, recordPin, originalInstall)
					must(err)
					// A self-consistent record and digest with a different DATA
					// identity must fail before the first plan-specific challenge.
					wrongEvidence, err := result.planEvidence(candidate, replaced)
					must(err)
					wrongRecord, err := encodePairedRecord(candidate, wrongEvidence)
					must(err)
					refuseRecord(wrongRecord, sha256.Sum256(wrongRecord), replaced)
					var accepted jointtest.PairedRefreshResponse
					var acceptedNonce [32]byte
					fetch := func(ctx context.Context, nonce [32]byte, binding teardownproof.PairedPlan) (teardownproof.PairedRevalidation, []byte, error) {
						locked()
						refreshes++
						if refreshes < 7 || refreshes > total-2 || input.ProbeOnly && refreshes != 7 || ctx.Err() != nil {
							t.Fatal("plan challenge order")
						}
						send(jointtest.Challenge{Nonce: nonce, Refresh: true, Plan: &binding})
						receive(&accepted)
						acceptedNonce = nonce
						return accepted.Observation, accepted.Signature, nil
					}
					installPath := dir + "/install.json"
					recordPath := dir + "/record/review"
					suppliedPin := wrong
					confirm := func() error {
						if !warm {
							return p.confirmEnrolledPairedPlan(ctx, host, installPath, recordPath, suppliedPin, originalInstall, client, *review.pairedRefresh, authority, fetch)
						}
						return p.confirmPairedPlan(ctx, host, installPath, recordPath, suppliedPin, originalInstall, *review.pairedRefresh, authority, fetch)
					}
					if input.ProbeOnly {
						suppliedPin = recordPin
						must(confirm())
						locked()
						if refreshes != 7 || !slices.Equal(p.unattributed, blockers) {
							t.Fatal("incomplete issuer probe or changed blockers")
						}
						return nil
					}
					if confirm() != errInventoryPreview || refreshes != 6 {
						t.Fatal("wrong review pin reached authority")
					}
					suppliedPin = recordPin
					savedRecord := recordPath + ".original"
					must(os.Rename(recordPath, savedRecord))
					if confirm() != errInventoryPreview || refreshes != 6 {
						t.Fatal("missing review reached authority")
					}
					writeReplacement := func(raw []byte) {
						t.Helper()
						locked()
						must(WritePlanFile(recordPath, raw, ForbiddenOutputRoots(host.DataDir)))
						if !bytes.Equal(readPairedRecord(t, dir), raw) {
							t.Fatal("replacement changed review bytes")
						}
					}
					// Give each replacement its own matching whole-file pin.
					validInstall := originalInstall
					for _, tc := range []struct {
						name         string
						raw          []byte
						installation teardownproof.Installation
					}{
						{"forged commitment", forged, validInstall},
						{"wrong DATA identity", wrongRecord, replaced},
					} {
						writeReplacement(tc.raw)
						suppliedPin = sha256.Sum256(tc.raw)
						originalInstall = tc.installation
						if confirm() != errInventoryPreview || refreshes != 6 {
							t.Fatal(tc.name, "reached authority")
						}
						must(os.Remove(recordPath))
					}
					must(os.Rename(savedRecord, recordPath))
					suppliedPin = recordPin
					originalInstall = validInstall
					scope := p.pairedOutput
					p.pairedOutput = nil
					if confirm() == nil || refreshes != 6 {
						t.Fatal("detached review reached authority")
					}
					p.pairedOutput = scope
					// Replace the record during the first rebuild. Even identical
					// bytes must not carry the original descriptor into a challenge.
					rebuild := scope.rebuild
					scope.rebuild = func() bool {
						if !rebuild() {
							t.Fatal("first review rebuild failed")
						}
						must(os.Rename(recordPath, savedRecord))
						writeReplacement(record)
						return true
					}
					priorChecks, priorDrains := checks, drains
					refusal := confirm()
					scope.rebuild = rebuild
					locked()
					must(os.Rename(savedRecord, recordPath))
					if refusal != errInventoryPreview || refreshes != 6 || checks != priorChecks+1 || drains != priorDrains+2 {
						t.Fatal("wrong pre-challenge refusal boundary", refusal, refreshes, checks-priorChecks, drains-priorDrains)
					}
					// A semantically identical plan encoded differently must fail
					// before consuming any authority challenge.
					originalPath := installPath
					installPath = dir + "/compact.json"
					must(WritePlanFile(installPath, dvJSON(t, ip), ForbiddenOutputRoots(host.DataDir)))
					if confirm() != errInventoryPreview || refreshes != 6 {
						t.Fatal("compact plan reached authority")
					}
					installPath = originalPath
					// Only this disposable child owns the fleet. A new, unassigned
					// owner must stop the check before any request is sent.
					extra := ws + "/fleet/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
					must(os.Mkdir(extra, 0700))
					if confirm() != errInventoryPreview || refreshes != 6 {
						t.Fatal("unreviewed owner reached plan challenge")
					}
					must(os.Remove(extra))
					must(confirm())
					liveFetch := fetch
					// Neither the last successful plan response nor a lost connection
					// can establish authority for a new check under the same DATA lock.
					for _, offline := range []bool{false, true} {
						calls := 0
						fetch = func(ctx context.Context, nonce [32]byte, binding teardownproof.PairedPlan) (teardownproof.PairedRevalidation, []byte, error) {
							locked()
							calls++
							if nonce == acceptedNonce || nonce == [32]byte{} || binding != retained.binding || ctx.Err() != nil {
								t.Fatal("wrong follow-up challenge")
							}
							if offline {
								return teardownproof.PairedRevalidation{}, nil, io.ErrUnexpectedEOF
							}
							return accepted.Observation, accepted.Signature, nil
						}
						if confirm() != errInventoryPreview || calls != 1 || refreshes != 7 {
							t.Fatal("invalid follow-up plan check", offline)
						}
					}
					// Return the genuine fresh signature after introducing drift.
					// Neither the response nor a stable root can excuse it.
					fetch = func(ctx context.Context, nonce [32]byte, binding teardownproof.PairedPlan) (teardownproof.PairedRevalidation, []byte, error) {
						reply, sig, err := liveFetch(ctx, nonce, binding)
						must(err)
						locked()
						must(os.Mkdir(extra, 0700))
						return reply, sig, nil
					}
					if confirm() != errInventoryPreview || refreshes != 8 {
						t.Fatal("new fleet owner across signed response accepted")
					}
					locked()
					must(os.Remove(extra))
					fetch = liveFetch
					must(confirm())
					if refreshes != 9 {
						t.Fatal("restored fleet did not obtain a new signature")
					}
					// Reorder only the fixture's final deletion timestamp.
					// Membership, terminal receipts, inode and bytes stay put.
					journal, err := hostruntime.VerifyDeletedSnapshotHistoryAt(ctx, root)
					must(err)
					if len(journal) == 0 {
						t.Fatal("missing snapshot journal")
					}
					receipt := ws + "/paired-snapshots/" + journal[0].Capture.SnapshotID + ".deleted.json"
					var st unix.Stat_t
					must(unix.Lstat(receipt, &st))
					stamp := func(mt unix.Timespec) {
						locked()
						must(unix.UtimesNanoAt(unix.AT_FDCWD, receipt, []unix.Timespec{st.Atim, mt}, unix.AT_SYMLINK_NOFOLLOW))
					}
					fetch = func(ctx context.Context, nonce [32]byte, binding teardownproof.PairedPlan) (teardownproof.PairedRevalidation, []byte, error) {
						reply, sig, err := liveFetch(ctx, nonce, binding)
						must(err)
						stamp(unix.Timespec{Sec: 1})
						if !scope.root.terminalsUnchanged(ctx, scope.terminals) {
							t.Fatal("journal drift changed fleet terminals")
						}
						return reply, sig, nil
					}
					priorChecks, priorDrains = checks, drains
					refusal = confirm()
					// The initial scan succeeded. The second rebuild must
					// refuse before another scan. Check the same history
					// independently while the timestamp is still changed.
					if checks != priorChecks+2 || drains != priorDrains+3 || scope.repeat() || drains != priorDrains+4 {
						t.Fatal("wrong journal refusal boundary", checks-priorChecks, drains-priorDrains)
					}
					stamp(st.Mtim)
					if refusal != errInventoryPreview || refreshes != 10 {
						t.Fatal("reordered snapshot history accepted", refusal, refreshes)
					}
					fetch = liveFetch
					must(confirm())
					if refreshes != 11 {
						t.Fatal("restored journal did not obtain a new signature")
					}
					// Replace the name with an identical private file during
					// a valid response. Only the original descriptor may pass.
					saved := installPath + ".original"
					fetch = func(ctx context.Context, nonce [32]byte, binding teardownproof.PairedPlan) (teardownproof.PairedRevalidation, []byte, error) {
						reply, sig, err := liveFetch(ctx, nonce, binding)
						must(err)
						locked()
						must(os.Rename(installPath, saved))
						must(WritePlanFile(installPath, jointInstallBytes(t, ip), ForbiddenOutputRoots(host.DataDir)))
						raw, err := ReadProtectedFile(installPath, maxConfigFile)
						must(err)
						if sum(raw) != originalInstall.PlanFile {
							t.Fatal("replacement changed plan bytes")
						}
						return reply, sig, nil
					}
					refusal = confirm()
					locked()
					must(os.Rename(saved, installPath))
					if refusal != errInventoryPreview || refreshes != 12 {
						t.Fatal("replacement accepted", refusal, refreshes)
					}
					fetch = liveFetch
					must(confirm())
					if refreshes != 13 {
						t.Fatal("restored original plan was not confirmed")
					}
					// The reviewed bytes still match the witness pin, but the
					// response must not authorize a replacement file.
					fetch = func(ctx context.Context, nonce [32]byte, binding teardownproof.PairedPlan) (teardownproof.PairedRevalidation, []byte, error) {
						reply, sig, err := liveFetch(ctx, nonce, binding)
						must(err)
						locked()
						must(os.Rename(recordPath, savedRecord))
						writeReplacement(record)
						return reply, sig, nil
					}
					priorChecks, priorDrains = checks, drains
					refusal = confirm()
					locked()
					must(os.Rename(savedRecord, recordPath))
					if refusal != errInventoryPreview || refreshes != 14 || checks != priorChecks+1 || drains != priorDrains+2 {
						t.Fatal("wrong review replacement refusal boundary", refusal, refreshes, checks-priorChecks, drains-priorDrains)
					}
					fetch = liveFetch
					must(confirm())
					if refreshes != 15 {
						t.Fatal("restored review did not obtain a new signature")
					}
					if !warm {
						client.Certificate[0] ^= 1
						if confirm() != errInventoryPreview || refreshes != 15 {
							t.Fatal("foreign client reached authority")
						}
						client.Certificate[0] ^= 1
						identity := p.layout.State + "/identity.json"
						savedIdentity := identity + ".original"
						fetch = func(ctx context.Context, nonce [32]byte, binding teardownproof.PairedPlan) (teardownproof.PairedRevalidation, []byte, error) {
							reply, sig, err := liveFetch(ctx, nonce, binding)
							must(err)
							locked()
							raw, err := os.ReadFile(identity)
							must(err)
							defer clear(raw)
							must(os.Rename(identity, savedIdentity))
							f.write(identity, raw, 0600, int(serviceinstall.UID), int(serviceinstall.GID))
							return reply, sig, nil
						}
						priorChecks, priorDrains = checks, drains
						refusal = confirm()
						locked()
						must(os.Rename(savedIdentity, identity))
						if refusal != errInventoryPreview || refreshes != 16 || checks != priorChecks+1 || drains != priorDrains+2 {
							t.Fatal("replaced client identity accepted", refusal, refreshes)
						}
						fetch = liveFetch
						must(confirm())
						if refreshes != 17 {
							t.Fatal("restored client did not obtain a new signature")
						}
						if supplied.Qualified == nil {
							t.Fatal("missing cold qualification")
						}
						locked()
						scope := p.pairedOutput
						acceptance = scope.acceptance

						qualified := func() error {
							return p.confirmQualifiedPairedPlan(ctx, host, installPath, recordPath, suppliedPin, originalInstall, *review.pairedRefresh, authority, func(step context.Context, purpose teardownproof.QualifiedPurpose, nonce [32]byte, binding teardownproof.PairedPlan, got teardownproof.QualifiedClient) (teardownproof.PairedRevalidation, []byte, error) {
								locked()
								if got != *supplied.Qualified || refreshes != 17 || step.Err() != nil {
									t.Fatal("unexpected qualified challenge")
								}
								refreshes++
								send(jointtest.Challenge{Nonce: nonce, Refresh: true, Plan: &binding, Qualified: &got, Purpose: purpose})
								var response jointtest.PairedRefreshResponse
								receive(&response)
								return response.Observation, response.Signature, nil
							})
						}
						// Even the real service-written file needs a fresh review when
						// its inode differs from the one in the blocked plan.
						priorChecks = checks
						func() {
							restore := exchangeJointQualified(t, identity, *supplied.Qualified, scope.acceptance)
							defer restore()
							if qualified() != errInventoryPreview || refreshes != 17 || checks != priorChecks+1 {
								t.Fatal("qualified replacement refusal boundary", refreshes, checks-priorChecks)
							}
						}()
						locked()
						restore := stageJointQualified(t, identity, *supplied.Qualified, scope.acceptance)
						defer restore()
						// Removing the signed helper record must stop the read before
						// a plan challenge, even with a matching client and SQL pin.
						acceptedPath := ws + "/qualification-provenance/" + input.Challenge + ".accepted.json"
						missing := acceptedPath + ".held"
						must(os.Rename(acceptedPath, missing))
						refusal = qualified()
						must(os.Rename(missing, acceptedPath))
						if refusal != errInventoryPreview || refreshes != 17 {
							t.Fatal("missing acceptance reached issuer")
						}
						scope.acceptance.Epoch++
						if qualified() != errInventoryPreview || refreshes != 17 {
							t.Fatal("changed acceptance reached issuer")
						}
						scope.acceptance.Epoch--
						if confirm() != errInventoryPreview || refreshes != 17 {
							t.Fatal("qualified identity accepted as initial")
						}
						must(qualified())
						locked()
						if refreshes != 18 {
							t.Fatal("missing qualified comparison")
						}

					}
				}
				if !slices.Equal(p.unattributed, blockers) {
					t.Fatal("changed planner blockers")
				}
				return err
			})
			must(unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB))
			must(unix.Flock(int(other.Fd()), unix.LOCK_UN))
			if ctx.Err() != nil || locks != 1 || reads != tc.reads || checks != tc.checks || builds != 1+tc.checks || drains != builds+tc.walks {
				t.Fatal("incomplete joint paired review", name, err, locks, reads, checks, builds, drains)
			}
			if name == "stable" {
				if err != nil || !reflect.DeepEqual(plan, before) || !reflect.DeepEqual(result.signed, signed) ||
					result.preview.Version != 2 || !slices.Equal(result.preview.Owners, q.Owners) || result.preview.ExportSHA256 != sum(originalBody) ||
					result.requestSHA256 != sum(dvJSON(t, q)) || result.graphSHA256 != graph.SHA256() || result.checkpointSHA256 != "" {
					t.Fatal("paired joint evidence mismatch", err)
				}
				// Independently supply the existing synthetic request to the
				// normal read-only planner. The preview never exports one.
				candidateEnv := f.env
				candidateEnv.Inventory = ProductionEnvironment().Inventory
				candidateEnv.InventoryRequest = &q
				candidateEnv.InventoryRequestSHA256 = sum(dvJSON(t, q))
				candidate, err = Build(ctx, candidateEnv, in)
				if err != nil || !result.matchesPlan(candidate) || result.matchesPlan(plan) {
					t.Fatal("review and independent planner evidence disagree", err, candidate.Unattributed)
				}
				// Even this independently rebuilt, applicable v1 plan cannot
				// authorize an inventory-backed teardown.
				encoded, err := Encode(candidate)
				must(err)
				candidateEnv.Systemctl = func(context.Context, string, ...string) error {
					t.Fatal("unexpected service mutation")
					return nil
				}
				checked, err := Apply(ctx, candidateEnv, ApplyInput{Input: in, PlanBytes: encoded, PlanSHA256: FileSHA256(encoded), Confirm: candidate.Host.Hostname, Check: true})
				var refusal *Refusal
				if !errors.As(err, &refusal) || refusal.Reason != RefusalInventoryAuthorityRequired || refusal.Path != ws || checked.Status != "" {
					t.Fatal("inventory plan passed check without fresh authority", err)
				}
				retained, err = result.planEvidence(candidate, originalInstall)
				must(err)
				for _, change := range []string{"body", "signature", "approval", "administrator", "successor", "response key", "no refresh"} {
					altered := result
					switch change {
					case "body":
						altered.signed.Body = bytes.Clone(signed.Body)
						altered.signed.Body[0] ^= 1
					case "signature":
						altered.signed.Signature = bytes.Clone(signed.Signature)
						altered.signed.Signature[0] ^= 1
					case "approval":
						altered.pairedAuthority.ApprovalSHA256 = graph.SHA256()
					case "administrator":
						altered.pairedAuthority.SecondAdmin = "other"
					case "successor":
						altered.pairedAuthority.Successor.Hash[0] ^= 1
					case "response key":
						altered.responseKey[0] ^= 1
					case "no refresh":
						altered.responseKey = [32]byte{}
					}
					if got, failure := altered.planEvidence(candidate, originalInstall); failure == nil && got == retained {
						t.Fatal("accepted changed review", change)
					}
				}
				checkPairedRecord(t, candidate, retained)
				raw, err := encodePairedRecord(candidate, retained)
				must(err)
				recordPin = sha256.Sum256(raw)
				writePairedRecord(t, ctx, dir, raw)
			} else if name == "fresh comparison" {
				if err != nil || !reflect.DeepEqual(plan, before) {
					t.Fatal("fresh comparison changed blocked plan", err)
				}
			} else if err != errInventoryPreview || !reflect.DeepEqual(plan, Plan{}) || !reflect.DeepEqual(result, pairedInventoryReview{}) {
				t.Fatal("paired refusal exposed evidence", name, err)
			}
			if name == "fresh comparison" && !warm && !input.ProbeOnly {
				locks, builds, drains = 0, 0, 0
				unlocked := func() {
					t.Helper()
					must(unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB))
					must(unix.Flock(int(other.Fd()), unix.LOCK_UN))
				}
				next := jointFreshReview{
					env: env, in: in, before: before, request: q, authority: authority,
					refresh: *review.pairedRefresh, signed: signed, original: originalInstall,
					client: *supplied.Qualified, acceptance: acceptance,
					dir: dir, oldPin: recordPin, oldPlan: retained.binding,
					locked: locked, unlocked: unlocked, lockCount: func() int { return locks },
					send: send, receive: receive, replies: replies,
				}
				receive(&next.transport)
				if !bytes.Equal(scanner.Bytes(), dvJSON(t, next.transport)) {
					t.Fatal("invalid service transport selection")
				}
				if next.transport.Direct {
					deadline, _ := ctx.Deadline()
					next.output = jointServiceWriter(t, deadline)
					defer next.output.Close()
					next.send = func(v any) {
						t.Helper()
						_, err := fmt.Fprintf(next.output, "%s%s\n", jointtest.Prefix, dvJSON(t, v))
						must(err)
					}
					next.receive = func(v any) {
						t.Helper()
						receive(v)
						if !bytes.Equal(scanner.Bytes(), dvJSON(t, v)) {
							t.Fatal("invalid service frame")
						}
					}
				}
				next.compare(t, ctx)
				// Two additional locks separate the final comparison from
				// input substitutions and from restoration. Host checks bracket it.
				if locks != 13 || builds != 22 || drains != 33 {
					t.Fatal("incomplete service identity review", locks, builds, drains)
				}
				unlocked()
				t.Log("retained review reacquired DATA independently after record creation and released it after every attempt")
			}
			after, err := Build(ctx, f.env, in)
			if err != nil || !reflect.DeepEqual(after, before) {
				t.Fatal("blocked plan changed after joint review", name, err)
			}
		}
		if phase == "first" {
			if refreshes != 3 || !bytes.Equal(signed.Body, originalBody) || !bytes.Equal(signed.Signature, originalSignature) {
				t.Fatal("invalid initial review")
			}
			commitment, err := retained.authority.PlanCommitment(retained.binding)
			must(err)
			send(struct{ Record, Commitment string }{
				hex.EncodeToString(recordPin[:]), hex.EncodeToString(commitment[:]),
			})
			return
		}
		if input.ProbeOnly {
			total = 7
		}
		if refreshes != total {
			t.Fatal("unexpected paired refresh count", refreshes)
		}
		if !bytes.Equal(signed.Body, originalBody) || !bytes.Equal(signed.Signature, originalSignature) {
			t.Fatal("SQL export changed")
		}
		send(jointtest.Done{ExportSHA256: sum(originalBody)})
		return
	}
	refreshKey, err := hex.DecodeString(os.Getenv("SHAPEBOX_TEST_REFRESH_KEY"))
	must(err)
	witnessLimit := 9
	if mixed {
		witnessLimit = 10
	}
	refreshes := 0
	challenges := map[[32]byte]bool{}
	var last jointtest.Response
	review := inventoryReview{
		revalidation: &inventoryRevalidation{expected: supplied.Revalidation, key: refreshKey,
			fetch: func(ctx context.Context, nonce [32]byte) (teardownproof.Revalidation, []byte, error) {
				locked()
				refreshes++
				if nonce == [32]byte{} || refreshes > 7 || ctx.Err() != nil {
					t.Fatal("unexpected refresh", refreshes)
				}
				send(jointtest.Challenge{Nonce: nonce, Refresh: true})
				var r jointtest.RefreshResponse
				receive(&r)
				if len(r.Signature) == 0 {
					return teardownproof.Revalidation{}, nil, errInventoryPreview
				}
				return r.Observation, r.Signature, nil
			},
		},
		observe: func(context.Context) (inventoryAuthority, error) { locked(); reads++; return authority, nil },
		witness: &inventoryWitness{key: supplied.Witness, checkpointSHA256: sum(checkpoint),
			readCheckpoint: func(_ context.Context, b []byte) (int, error) {
				locked()
				checkpoints++
				return bytes.NewReader(checkpoint).ReadAt(b, 0)
			},
			fetch: func(_ context.Context, node string, nonce [32]byte) (teardownproof.AssignmentAnchor, []byte, error) {
				locked()
				if node != q.NodeID || nonce == [32]byte{} || challenges[nonce] || len(challenges) >= witnessLimit {
					t.Fatal("unexpected challenge")
				}
				challenges[nonce] = true
				send(jointtest.Challenge{Nonce: nonce})
				var response jointtest.Response
				receive(&response)
				last = jointtest.Response{Tip: response.Tip, Signature: bytes.Clone(response.Signature)}
				return response.Tip, response.Signature, nil
			},
		},
	}
	req := ordinaryAssignmentReview{installPath: ordinaryInstallPath, original: originalInstall, signed: signed, review: review, local: local, generation: q.OldGeneration, receipt: input.Receipt}
	released := func() {
		t.Helper()
		must(unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB))
		must(unix.Flock(int(other.Fd()), unix.LOCK_UN))
	}
	var first ordinaryAssignmentEvidence
	if mixed {
		first = jointMixedReview(t, ctx, env, in, req, candidatePlan, q.FleetProfile, authority.Qualification, nil)
	} else {
		first, err = req.preview(ctx, env, in)
	}
	must(err)
	released()
	pin, err := supplied.Revalidation.PlanCommitment(first.plan)
	must(err)
	if pin != first.commitment || first.plan.Plan != baseline.Plan || first.plan.Request != baseline.Request || first.plan.Graph != baseline.Graph ||
		first.plan.Signature != sha256.Sum256(originalSignature) || locks != 1 || builds != 2 || drains != 5 || reads != 3 || checkpoints != 4 || refreshes != 3 || len(challenges) != 3 {
		t.Fatal("incomplete assignment plan preview", locks, builds, drains, reads, checkpoints, refreshes, len(challenges))
	}
	recordPath := ordinaryInstallPath + ".review"
	encoded, err := supplied.Revalidation.EncodeAssignmentRecord(first.plan)
	must(err)
	save := func(path string, data []byte) {
		t.Helper()
		must(WritePlanFile(path, data, ForbiddenOutputRoots(q.Root.AllowedParent.Path)))
	}
	save(recordPath, encoded)
	send(first.commitment)
	var ordinaryRecordPin [32]byte
	receive(&ordinaryRecordPin)
	if ordinaryRecordPin != sha256.Sum256(encoded) {
		t.Fatal("independent assignment record mismatch")
	}
	bound, boundLimit := 0, 7
	if mixed {
		boundLimit = 8
	}
	fetch := func(ctx context.Context, nonce [32]byte, plan teardownproof.AssignmentPlan) (teardownproof.Revalidation, []byte, error) {
		locked()
		bound++
		if ctx.Err() != nil || nonce == [32]byte{} || plan != first.plan || bound > boundLimit {
			t.Fatal("unexpected assignment plan challenge")
		}
		send(jointtest.OrdinaryChallenge{Nonce: nonce, Plan: plan})
		var response jointtest.RefreshResponse
		receive(&response)
		return response.Observation, response.Signature, nil
	}
	record := ordinaryAssignmentRecord{path: recordPath, pin: ordinaryRecordPin, fetch: fetch}
	if mixed {
		if jointMixedReview(t, ctx, env, in, req, candidatePlan, q.FleetProfile, authority.Qualification, &record) != first {
			t.Fatal("mixed assignment commitment changed")
		}
	} else {
		must(req.confirm(ctx, env, in, record))
	}
	released()
	if locks != 2 || builds != 4 || drains != 10 || reads != 6 || checkpoints != 8 || refreshes != 3 || bound != 3 || len(challenges) != 6 {
		t.Fatal("incomplete assignment plan confirmation", locks, builds, drains, reads, checkpoints, refreshes, bound, len(challenges))
	}
	send(first.commitment)

	if mixed {
		selected, err := Encode(candidatePlan)
		must(err)
		request := ApplyInput{Input: in, PlanBytes: selected, PlanSHA256: FileSHA256(selected), Confirm: candidatePlan.Host.Hostname}
		comparison := mixedApplyReview{review: req, record: record}
		// The witness and both SQL responders must remain idle when
		// the independently retained record pin differs.
		wrong := comparison
		wrong.record.pin[0] ^= 1
		if compareSelectedInventoryBeforeApply(ctx, env, request, nil, nil, &wrong) != errInventoryPreview ||
			locks != 3 || reads != 6 || checkpoints != 8 || refreshes != 3 || bound != 3 || len(challenges) != 6 {
			t.Fatal("mixed record substitution reached authority")
		}
		released()
		must(compareSelectedInventoryBeforeApply(ctx, env, request, nil, nil, &comparison))
		released()
		if locks != 4 || reads != 9 || checkpoints != 12 || refreshes != 3 || bound != 6 || len(challenges) != 9 {
			t.Fatal("incomplete mixed pre-apply comparison", locks, reads, checkpoints, refreshes, bound, len(challenges))
		}
		send(first.commitment)
		// After one more complete walk SQL demotes the second administrator.
		// Refuse before contacting the witness again, even with intact files.
		if compareSelectedInventoryBeforeApply(ctx, env, request, nil, nil, &comparison) != errInventoryPreview || ctx.Err() != nil ||
			locks != 5 || reads != 11 || checkpoints != 14 || refreshes != 3 || bound != 8 || len(challenges) != 10 {
			t.Fatal("mixed authority change failed to stop review", locks, reads, checkpoints, refreshes, bound, len(challenges))
		}
		released()
		after, err := Build(ctx, f.env, in)
		if err != nil || !reflect.DeepEqual(after, before) || !bytes.Equal(signed.Body, originalBody) || !bytes.Equal(signed.Signature, originalSignature) {
			t.Fatal("mixed review changed blocked plan or export", err)
		}
		send(jointtest.Done{ExportSHA256: sum(originalBody)})
		return
	}

	// A pre-apply observation must neither acquire nor release the caller's lock.
	selected, err := Encode(before)
	must(err)
	request := ApplyInput{Input: in, PlanBytes: selected, PlanSHA256: FileSHA256(selected), Confirm: before.Host.Hostname}
	if req.checkBeforeApply(ctx, env, request, record) != errInventoryPreview {
		t.Fatal("accepted implicit lock")
	}
	shared := f.env
	shared.Lock, shared.heldData = nil, other
	shared.FilesystemUUID = func(int) (string, error) {
		t.Fatal("shared lock reached host observation")
		return "", errInventoryPreview
	}
	must(unix.Flock(int(other.Fd()), unix.LOCK_SH|unix.LOCK_NB))
	if req.checkBeforeApply(ctx, shared, request, record) != errInventoryPreview {
		t.Fatal("accepted shared DATA lock")
	}
	must(unix.Flock(int(other.Fd()), unix.LOCK_UN))
	caller, err := f.env.Lock(q.Root.AllowedParent.Path)
	must(err)
	held := env
	held.Lock = nil
	held.heldData = caller.(*os.File)
	// Even a canonical plan with a matching file hash must be the one
	// independently rebuilt under this lock before contacting either authority.
	alternate := before
	alternate.CP.DecisionSHA256 = FileSHA256([]byte("other decision"))
	alternate.Digest = alternate.digest()
	different, err := Encode(alternate)
	must(err)
	localBuilds := 0
	for _, field := range []string{"check", "resume", "empty confirmation", "empty plan", "oversize plan", "plan hash", "confirmation", "rehashed plan"} {
		bad := request
		switch field {
		case "check":
			bad.Check = true
		case "resume":
			bad.ownJournal = bad.PlanSHA256
		case "empty confirmation":
			bad.Confirm = ""
		case "empty plan":
			bad.PlanBytes, bad.PlanSHA256 = nil, FileSHA256(nil)
		case "oversize plan":
			bad.PlanBytes = make([]byte, MaxPlanBytes+1)
			bad.PlanSHA256 = FileSHA256(bad.PlanBytes)
		case "plan hash":
			bad.PlanSHA256 = FileSHA256(different)
		case "confirmation":
			bad.Confirm += "-other"
			localBuilds++
		case "rehashed plan":
			bad.PlanBytes, bad.PlanSHA256 = different, FileSHA256(different)
			localBuilds++
		}
		if err := req.checkBeforeApply(ctx, held, bad, record); err != errInventoryPreview || ctx.Err() != nil ||
			locks != 2 || builds != 4+localBuilds || drains != 10+localBuilds || reads != 6 || checkpoints != 8 || refreshes != 3 || bound != 3 || len(challenges) != 6 {
			t.Fatal("wrong ordinary pre-apply refusal boundary", field, err, locks, builds, drains, reads, checkpoints, refreshes, bound, len(challenges))
		}
		locked()
	}
	must(caller.Close())
	released()
	comparison := ordinaryApplyReview{review: req, record: record}
	if compareInventoryBeforeApply(ctx, env, request, nil, nil) != errInventoryPreview ||
		compareInventoryBeforeApply(ctx, env, request, &comparison, &pairedApplyReview{}) != errInventoryPreview || locks != 2 {
		t.Fatal("missing or ambiguous history acquired DATA")
	}
	// Run against the same valid inputs as the positive comparison below.
	// These local refusals must not spend any SQL or witness challenges.
	for _, fault := range []string{"late pin", "replacement lock"} {
		probe := f.env
		selected := comparison
		if fault == "late pin" {
			selected.record.pin = [32]byte{}
		}
		var acquired *os.File
		replaced := false
		probe.Lock = func(path string) (io.Closer, error) {
			if acquired != nil {
				t.Fatal("comparison requested another DATA lock", fault)
			}
			lock, err := f.env.Lock(path)
			must(err)
			acquired = lock.(*os.File)
			// An absent pin may be refused even before this callback.
			// Restoring it here must never repair the original selection.
			if fault == "late pin" {
				selected.record.pin = ordinaryRecordPin
			}
			return acquired, nil
		}
		probe.Facts = func(step context.Context, plan serviceinstall.Plan) (HostFacts, error) {
			locked()
			if fault == "replacement lock" && !replaced {
				// Keep the same descriptor number, directory inode and mount.
				// Only the open file description owning the flock changes.
				fd := int(acquired.Fd())
				next, err := os.Open(q.Root.AllowedParent.Path)
				must(err)
				defer next.Close()
				must(unix.Flock(fd, unix.LOCK_UN))
				must(unix.Flock(int(next.Fd()), unix.LOCK_EX|unix.LOCK_NB))
				must(unix.Dup3(int(next.Fd()), fd, unix.O_CLOEXEC))
				replaced = true
				locked()
			}
			return f.env.Facts(step, plan)
		}
		if fault == "replacement lock" {
			probe.Drain = func(context.Context, hostruntime.Profile) error {
				t.Fatal("replacement lock reached drain")
				return errInventoryPreview
			}
		}
		selected.review.review.observe = func(context.Context) (inventoryAuthority, error) {
			t.Fatal("invalid selection reached authority", fault)
			return inventoryAuthority{}, errInventoryPreview
		}
		if err := compareInventoryBeforeApply(ctx, probe, request, &selected, nil); err != errInventoryPreview ||
			ctx.Err() != nil || fault == "replacement lock" && !replaced ||
			reads != 6 || checkpoints != 8 || refreshes != 3 || bound != 3 || len(challenges) != 6 {
			t.Fatal("wrong local comparison refusal", fault, err, replaced)
		}
		released()
	}
	t.Log("ordinary comparison refused late record pin and replacement DATA lock before authority")
	must(compareInventoryBeforeApply(ctx, env, request, &comparison, nil))
	released()
	if locks != 3 || builds != 8+localBuilds || drains != 15+localBuilds || reads != 9 || checkpoints != 12 || refreshes != 3 || bound != 6 || len(challenges) != 9 {
		t.Fatal("incomplete pre-apply review", locks, builds, drains, reads, checkpoints, refreshes, bound, len(challenges))
	}
	send(first.commitment)

	// Even a consistent commitment cannot move approval to another installation.
	changed := first.plan
	changed.Complete[0] ^= 1
	otherBytes, err := supplied.Revalidation.EncodeAssignmentRecord(changed)
	must(err)
	otherRecord := ordinaryAssignmentRecord{path: recordPath + ".other", pin: sha256.Sum256(otherBytes), fetch: fetch}
	save(otherRecord.path, otherBytes)
	refuse := func(input ordinaryAssignmentRecord, attempt, observations, replies int) {
		t.Helper()
		if err := req.confirm(ctx, env, in, input); err != errInventoryPreview || ctx.Err() != nil ||
			locks != 3+attempt || builds != 8+localBuilds+attempt || drains != 15+localBuilds+attempt || reads != 9+observations || checkpoints != 12+observations || refreshes != 3 || bound != 6+replies || len(challenges) != 9 {
			t.Fatal("wrong record refusal boundary", attempt, err, locks, builds, drains, reads, checkpoints, refreshes, bound, len(challenges))
		}
		released()
	}
	refuse(otherRecord, 1, 0, 0)
	wrongPin := record
	wrongPin.pin = otherRecord.pin
	refuse(wrongPin, 2, 0, 0)
	// Replacing a retained file during signed confirmation invalidates
	// its descriptor even if both the bytes and digest remain unchanged.
	replacement := recordPath + ".replacement"
	save(replacement, encoded)
	record.fetch = func(ctx context.Context, nonce [32]byte, plan teardownproof.AssignmentPlan) (teardownproof.Revalidation, []byte, error) {
		observation, sig, err := fetch(ctx, nonce, plan)
		message, encodeErr := supplied.Revalidation.PlanMessage(plan, nonce)
		if err != nil || observation != supplied.Revalidation || encodeErr != nil || !ed25519.Verify(refreshKey, message, sig) {
			t.Fatal("missing replacement challenge response", err)
		}
		must(os.Rename(replacement, recordPath))
		return observation, sig, nil
	}
	refuse(record, 3, 1, 1)
	locks, builds, drains, reads, checkpoints, refreshes = 0, 0, 0, 0, 0, 0
	witnessLimit = 5
	challenges = map[[32]byte]bool{}
	got, err := previewOrdinaryInventoryIn(ctx, env, in, signed, review, local, q.OldGeneration, input.Receipt)
	if err != nil || locks != 1 || builds != 2 || drains != 5 || reads != 3 || checkpoints != 4 || len(challenges) != 3 {
		t.Fatal("incomplete joint review", err, locks, builds, drains, reads, checkpoints, len(challenges))
	}
	must(unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB))
	must(unix.Flock(int(other.Fd()), unix.LOCK_UN))
	if !bytes.Equal(got.signed.Body, originalBody) || !bytes.Equal(got.signed.Signature, originalSignature) ||
		!slices.Equal(got.preview.Owners, q.Owners) || got.preview.ExportSHA256 != sum(originalBody) || got.checkpointSHA256 != sum(checkpoint) ||
		got.requestSHA256 != sum(dvJSON(t, q)) || got.graphSHA256 != graph.SHA256() {
		t.Fatal("joint evidence mismatch")
	}
	// Replay the last genuine witness response against a new challenge.
	// Keep the accepted SQL body, authority, checkpoint and journals intact.
	stale := *review.witness
	attempts := 0
	stale.fetch = func(_ context.Context, node string, nonce [32]byte) (teardownproof.AssignmentAnchor, []byte, error) {
		locked()
		attempts++
		if attempts != 1 || nonce == [32]byte{} || challenges[nonce] || node != q.NodeID || last.Tip != supplied.Head.Anchor {
			t.Fatal("expected one fresh replay challenge")
		}
		return last.Tip, last.Signature, nil
	}
	rejected, err := previewOrdinaryInventoryIn(ctx, env, in, signed, inventoryReview{observe: review.observe, witness: &stale, revalidation: review.revalidation}, local, q.OldGeneration, input.Receipt)
	if err != errInventoryPreview || !reflect.DeepEqual(rejected, pairedInventoryReview{}) || attempts != 1 || ctx.Err() != nil ||
		locks != 2 || builds != 3 || drains != 6 || reads != 4 || checkpoints != 5 {
		t.Fatal("replay did not refuse before the first local comparison", err, attempts, locks, builds, drains, reads, checkpoints)
	}
	must(unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB))
	must(unix.Flock(int(other.Fd()), unix.LOCK_UN))
	// Use a genuine fourth SQL witness response. Substitute only the local
	// deletion digest, leaving the workspace, SQL signature and head alone.
	forged := local
	forged.Owners = slices.Clone(local.Owners)
	forged.Owners[0].DeleteSHA256 = sum([]byte("substituted local deletion"))
	if forged.Owners[0] == local.Owners[0] {
		t.Fatal("missing terminal substitution")
	}
	rejected, err = previewOrdinaryInventoryIn(ctx, env, in, signed, review, forged, q.OldGeneration, input.Receipt)
	if err != errInventoryPreview || !reflect.DeepEqual(rejected, pairedInventoryReview{}) || ctx.Err() != nil ||
		locks != 3 || builds != 4 || drains != 7 || reads != 5 || checkpoints != 6 || len(challenges) != 4 {
		t.Fatal("substituted local terminal did not refuse after a fresh challenge", err, locks, builds, drains, reads, checkpoints, len(challenges))
	}
	must(unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB))
	must(unix.Flock(int(other.Fd()), unix.LOCK_UN))
	// The parent demotes the second approver or restores a disk hold.
	// The next refresh must fail before asking the witness again.
	rejected, err = previewOrdinaryInventoryIn(ctx, env, in, signed, review, local, q.OldGeneration, input.Receipt)
	if err != errInventoryPreview || !reflect.DeepEqual(rejected, pairedInventoryReview{}) || ctx.Err() != nil || refreshes != 7 || len(challenges) != 5 || reads != 7 || locks != 4 {
		t.Fatal("authority change did not stop the next walk", err, refreshes, len(challenges), reads, locks)
	}
	must(unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB))
	must(unix.Flock(int(other.Fd()), unix.LOCK_UN))
	if !bytes.Equal(signed.Body, originalBody) || !bytes.Equal(signed.Signature, originalSignature) {
		t.Fatal("SQL export changed during refusal checks")
	}
	// Plant only disposable journal names after all original comparisons.
	// Each must stop preflight at the first host check, before any drain.
	journal := f.host(before.Host.DataDir + "/" + JournalDirName)
	must(os.Mkdir(journal, 0700))
	for _, name := range []string{request.PlanSHA256 + ".creating", request.PlanSHA256, "foreign"} {
		path := journal + "/" + name
		must(os.Mkdir(path, 0700))
		l, b, d, n := locks, builds, drains, reads
		if compareInventoryBeforeApply(ctx, env, request, &comparison, nil) != errInventoryPreview || locks != l+1 || builds != b+1 || drains != d || reads != n {
			t.Fatal("journal did not stop comparison before planner", name, locks, builds, drains, reads)
		}
		released()
		must(os.Remove(path))
	}
	must(os.Remove(journal))
	send(jointtest.Done{ExportSHA256: got.preview.ExportSHA256})
}

// Require one distinct source and one local fork per snapshot, regardless
// of the order in which the journals and SQL enumerate them. The locked
// review still authenticates the signed bytes.
func checkJointPairs(t *testing.T, ctx context.Context, root *os.File, graph hostruntime.RecoveryGraph, owners []hostruntime.RecoveryOwnerClaim, signed inventoryExport, warm bool) (hostruntime.SnapshotCommand, []int) {
	t.Helper()
	history, err := hostruntime.VerifyDeletedSnapshotHistoryAt(ctx, root)
	forks := hostruntime.RebootRestoreBindings(graph)
	if err != nil || len(history) != len(owners)/2 || len(forks) != len(history) {
		t.Fatal("unexpected capture or fork count", err)
	}
	var claims inventoryClaims
	if json.Unmarshal(signed.Body, &claims) != nil || claims.Paired == nil {
		t.Fatal("missing SQL paired evidence")
	}
	index, ok := pairedIndex(*claims.Paired, owners)
	if !ok || len(index.snapshots) != len(history) || len(index.restores) != len(forks) {
		t.Fatal("wrong SQL paired evidence shape")
	}
	var forkPositions []int
	sources := map[string]hostruntime.RecoveryOwnerClaim{}
	for i, owner := range owners {
		id := owner.OwnerOperationID
		if restore, found := forks[id]; found {
			if restore.Import() || restore.OperationID != id || index.restores[id] != restore {
				t.Fatal("SQL evidence differs from local fork")
			}
			forkPositions = append(forkPositions, i)
			delete(index.restores, id)
		} else {
			sources[id] = owner
		}
	}
	if len(index.restores) != 0 || len(sources) != len(history) {
		t.Fatal("missing distinct source or fork")
	}
	var resumed hostruntime.SnapshotCommand
	for _, item := range history {
		c := item.Capture
		source, found := sources[c.DiskOwnerOperationID]
		if !found || source.MachineID != c.SourceMachineID || source.ProjectID != c.ProjectID {
			t.Fatal("unexpected capture source")
		}
		delete(sources, c.DiskOwnerOperationID)
		if c.SourceStartOperationID != c.DiskOwnerOperationID {
			if resumed.DiskOwnerOperationID != "" {
				t.Fatal("multiple resumed sources")
			}
			resumed = c
		}
		snapshot := inventorySnapshotProof{Binding: item.Binding, CaptureSHA256: c.SHA256(), DeleteSHA256: item.Delete.SHA256()}
		if index.snapshots[c.SnapshotID] != snapshot {
			t.Fatal("SQL evidence differs from local capture")
		}
		delete(index.snapshots, c.SnapshotID)
		matches := 0
		for _, fork := range forks {
			if fork.SnapshotID == c.SnapshotID && fork.ManifestSHA256 == item.Binding.ManifestSHA256 {
				matches++
			}
		}
		if matches != 1 {
			t.Fatal("expected exactly one fork of each captured manifest")
		}
	}
	if (resumed.DiskOwnerOperationID != "") != warm {
		t.Fatal("unexpected capture incarnation")
	}
	return resumed, forkPositions
}

// Read the source and fork from the planner's pinned workspace. Do not
// select terminal records using identities from the SQL review.
func jointPairedTerminals(t *testing.T, p *planner, host Host, root *os.File, q hostruntime.RecoveryInventoryRequest, graph hostruntime.RecoveryGraph, selection inventoryQualification, receipt string, capture hostruntime.SnapshotCommand) []inventoryOwnerEvidence {
	t.Helper()
	pin, err := p.pinPairedRoot(host, q.FleetProfile.Workspace)
	if err != nil {
		t.Fatal(err)
	}
	defer pin.close()
	owners, err := pin.journalEvidence(p.ctx, q.FleetProfile, q.NodeID, selection, receipt)
	if err != nil || len(owners) != len(q.Owners) || !pairedOwnerResultsMatch(owners, graph) {
		t.Fatal("local terminals do not match the paired graph", err)
	}
	// The final read must discover an owner missing from the prior
	// observation even if every supplied terminal is still intact.
	all, err := inventoryTerminals(p.ctx, root)
	if err != nil || len(all) < 2 || !pairedTerminalsMatch(q.NodeID, q.OldGeneration.SHA256(), owners, all) || !pin.terminalsUnchanged(p.ctx, all) {
		t.Fatal("inconsistent local terminals", err)
	}
	if pin.terminalsUnchanged(p.ctx, all[:len(all)-1]) {
		t.Fatal("accepted a partial terminal set at final revalidation")
	}
	for i, item := range owners {
		head := item.Owner.OwnerOperationID
		if head == capture.DiskOwnerOperationID {
			head = capture.SourceStartOperationID
		}
		if item.Owner != q.Owners[i] || item.HeadOperationID != head {
			t.Fatal("expected captured source head and original restored fork")
		}
	}
	return owners
}

// The resumed operation supplies the stop, but its original disk owner
// retains the cleanup. Only the complete cleanup result can attest deletion.
func jointWarmSource(t *testing.T, p *planner, ws string, graph hostruntime.RecoveryGraph, capture hostruntime.SnapshotCommand, owners []inventoryOwnerEvidence) (*inventoryOwnerEvidence, string) {
	t.Helper()
	owner, head := capture.DiskOwnerOperationID, capture.SourceStartOperationID
	var source *inventoryOwnerEvidence
	for i := range owners {
		if owners[i].Owner.OwnerOperationID == owner {
			source = &owners[i]
		}
	}
	if source == nil || source.HeadOperationID != head || head == owner || source.Owner.MachineID != capture.SourceMachineID {
		t.Fatal("missing warm capture source")
	}
	completed := hostruntime.RebootCheckpointDeletedOwnerRecordPath(owner, "completed.json")
	stopped := "fleet/" + owner + "/persistent-checkpoints/" + head + ".checkpoint-stopped.json"
	if !slices.Contains(graph.Edges, hostruntime.RecoveryGraphEdge{Kind: "command_parent", From: completed, To: stopped}) {
		t.Fatal("cleanup not linked to the checkpoint stop")
	}
	raw, ok := p.rootRecord(ws+"/"+completed, 512<<10, 0600)
	var cleanup hostruntime.CheckpointCleanupResult
	if !ok || sum(raw) != source.DeleteSHA256 || json.Unmarshal(raw, &cleanup) != nil || !cleanup.ValidFor(cleanup.Command) {
		t.Fatal("invalid source cleanup")
	}
	c := cleanup.Command
	if c.DiskOwnerOperationID != owner || c.StartOperationID != head || c.StartCommandSHA256 != capture.SourceStartCommandSHA256 ||
		c.MachineID != capture.SourceMachineID || len(c.Checkpoints) != 1 {
		t.Fatal("cleanup does not cover the single resumed source")
	}
	inner := sum(dvJSON(t, cleanup.Deleted))
	if inner == source.DeleteSHA256 || source.StopSHA256 == capture.ShutdownEvidenceSHA256 {
		t.Fatal("expected full cleanup result and stopped status")
	}
	return source, inner
}
