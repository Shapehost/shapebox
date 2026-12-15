//go:build integration

package nodeteardown

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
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

type jointHistory int

const (
	jointOrdinary jointHistory = iota
	jointPaired
	jointWarm
)

func jointComparator(t *testing.T, history jointHistory) {
	t.Helper()
	paired, warm := history != jointOrdinary, history == jointWarm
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
	}
	must(json.Unmarshal([]byte(raw), &input))
	q := input.Request
	if (!paired && len(q.Owners) != 1) || (paired && len(q.Owners) != 2) {
		t.Fatal("unexpected joint owner count")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	f := composedInstall(t, q, input.Public, warm)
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
		terminals, err := ordinaryTerminals(ctx, root)
		must(err)
		if len(terminals) != 1 || terminals[0].OwnerOperationID != q.Owners[0].OwnerOperationID {
			t.Fatal("unexpected local inventory")
		}
		terminal := terminals[0]
		local.Owners = []inventoryOwnerEvidence{{Owner: q.Owners[0], HeadOperationID: terminal.HeadOperationID, GenerationSHA256: generation, StopSHA256: terminal.StopSHA256, DeleteSHA256: terminal.DeleteSHA256}}
	}
	in := Input{InstallPlan: ip, InstallPlanFileSHA256: sum(dvJSON(t, ip)), Decision: &decision, DecisionSHA256: sum(local.Decision)}
	before, err := Build(ctx, f.env, in)
	must(err)
	obj, found := objectOf(before, ws)
	if !paired && (!before.Applicable || !found || obj.Attribution != AttributionDrainVerifiedRetained) {
		t.Fatal("unexpected baseline", before.Unattributed)
	}

	send := func(v any) { t.Helper(); _, err := fmt.Printf("%s%s\n", jointtest.Prefix, dvJSON(t, v)); must(err) }
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(nil, 1<<20)
	receive := func(v any) {
		t.Helper()
		if !scanner.Scan() {
			t.Fatal("missing SQL response", scanner.Err())
		}
		must(json.Unmarshal(scanner.Bytes(), v))
	}
	send(jointtest.Plan{Digest: ip.Digest})
	var supplied jointtest.Review
	receive(&supplied)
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
		capture := checkJointPair(t, ctx, root, graph, signed, warm)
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
			{"crossed deletion receipts", 1, 0, 0},
			{"authority drift", 3, 0, 2},
		}
		if warm {
			cases = append(cases,
				comparison{"shutdown evidence only", 1, 0, 0},
				comparison{"inner deletion only", 1, 0, 0},
				comparison{"owner substituted for resume", 1, 0, 0})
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
			var result pairedInventoryReview
			plan, err := buildWithLockedReview(ctx, env, in, func(p *planner, host Host, revalidate func() bool) error {
				locked()
				if host != before.Host || !slices.Equal(p.unattributed, blockers) {
					t.Fatal("wrong locked plan")
				}
				observed := local
				observed.Owners = jointPairedTerminals(t, p, host, q, graph, authority.Qualification, input.Receipt, capture)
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
				result, err = p.reviewPairedInventoryLocked(signed, review, observed, host, func() bool {
					locked()
					checks++
					return revalidate()
				})
				locked()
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
			} else if err != errInventoryPreview || !reflect.DeepEqual(plan, Plan{}) || !reflect.DeepEqual(result, pairedInventoryReview{}) {
				t.Fatal("paired refusal exposed evidence", name, err)
			}
			after, err := Build(ctx, f.env, in)
			if err != nil || !reflect.DeepEqual(after, before) {
				t.Fatal("blocked plan changed after joint review", name, err)
			}
		}
		if !bytes.Equal(signed.Body, originalBody) || !bytes.Equal(signed.Signature, originalSignature) {
			t.Fatal("SQL export changed")
		}
		send(jointtest.Done{ExportSHA256: sum(originalBody)})
		return
	}
	challenges := map[[32]byte]bool{}
	var last jointtest.Response
	review := inventoryReview{
		observe: func(context.Context) (inventoryAuthority, error) { locked(); reads++; return authority, nil },
		witness: &inventoryWitness{key: supplied.Witness, checkpointSHA256: sum(checkpoint),
			readCheckpoint: func(_ context.Context, b []byte) (int, error) {
				locked()
				checkpoints++
				return bytes.NewReader(checkpoint).ReadAt(b, 0)
			},
			fetch: func(_ context.Context, node string, nonce [32]byte) (teardownproof.AssignmentAnchor, []byte, error) {
				locked()
				if node != q.NodeID || nonce == [32]byte{} || challenges[nonce] || len(challenges) >= 4 {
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
	rejected, err := previewOrdinaryInventoryIn(ctx, env, in, signed, inventoryReview{observe: review.observe, witness: &stale}, local, q.OldGeneration, input.Receipt)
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
	if !bytes.Equal(signed.Body, originalBody) || !bytes.Equal(signed.Signature, originalSignature) {
		t.Fatal("SQL export changed during refusal checks")
	}
	send(jointtest.Done{ExportSHA256: got.preview.ExportSHA256})
}

// Verify the exact one-capture and one-fork fixture shape independently of
// the SQL projection. The locked review still authenticates the signed bytes.
func checkJointPair(t *testing.T, ctx context.Context, root *os.File, graph hostruntime.RecoveryGraph, signed inventoryExport, warm bool) hostruntime.SnapshotCommand {
	t.Helper()
	history, err := hostruntime.VerifyDeletedSnapshotHistoryAt(ctx, root)
	forks := hostruntime.RebootRestoreBindings(graph)
	if err != nil || len(history) != 1 || len(forks) != 1 {
		t.Fatal("expected one capture and one fork", err)
	}
	item := history[0]
	if (item.Capture.SourceStartOperationID != item.Capture.DiskOwnerOperationID) != warm {
		t.Fatal("unexpected capture incarnation")
	}
	var claims inventoryClaims
	if json.Unmarshal(signed.Body, &claims) != nil || claims.Paired == nil || len(claims.Paired.Snapshots) != 1 || len(claims.Paired.Restores) != 1 {
		t.Fatal("wrong SQL paired evidence shape")
	}
	snapshot := inventorySnapshotProof{Binding: item.Binding, CaptureSHA256: item.Capture.SHA256(), DeleteSHA256: item.Delete.SHA256()}
	restore := claims.Paired.Restores[0]
	if claims.Paired.Snapshots[0] != snapshot || restore.Import() || restore.SnapshotID != item.Binding.SnapshotID ||
		restore.ManifestSHA256 != item.Binding.ManifestSHA256 || restore.OperationID == item.Capture.DiskOwnerOperationID ||
		forks[restore.OperationID] != restore {
		t.Fatal("SQL evidence differs from local capture or fork")
	}
	return item.Capture
}

// Read the source and fork from the planner's pinned workspace. Do not
// select terminal records using identities from the SQL review.
func jointPairedTerminals(t *testing.T, p *planner, host Host, q hostruntime.RecoveryInventoryRequest, graph hostruntime.RecoveryGraph, selection inventoryQualification, receipt string, capture hostruntime.SnapshotCommand) []inventoryOwnerEvidence {
	t.Helper()
	pin, err := p.pinPairedRoot(host, q.FleetProfile.Workspace)
	if err != nil {
		t.Fatal(err)
	}
	defer pin.close()
	owners, err := pin.journalEvidence(p.ctx, q.FleetProfile, q.NodeID, selection, receipt)
	if err != nil || len(owners) != 2 || !pairedOwnerResultsMatch(owners, graph) {
		t.Fatal("local terminals do not match the paired graph", err)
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
