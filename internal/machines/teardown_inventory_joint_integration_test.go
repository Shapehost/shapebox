//go:build integration

package machines

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/qualificationtest"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"github.com/shapehost/shapebox/internal/teardownproof"
	"github.com/shapehost/shapebox/internal/teardownproof/jointtest"
)

// The opt-in wrapper runs the Linux fixture on disposable storage. Keep the
// SQL settings here. Detached approval and assignment witness processes
// receive no database settings.
func TestTeardownJointOrdinaryInventory(t *testing.T) {
	child := jointInventoryChild(t)
	t.Run("single", func(t *testing.T) { jointInventory(t, child, jointtest.Start{}) })
	t.Run("restart", func(t *testing.T) { jointInventory(t, child, jointtest.Start{Restart: true}) })
}

func TestTeardownJointMixedAssignmentInventory(t *testing.T) {
	jointInventory(t, jointInventoryChild(t), jointtest.Start{Fork: true}, jointtest.Start{})
}

func checkJointChallengePurpose(t *testing.T) {
	plan, client := new(teardownproof.PairedPlan), new(teardownproof.QualifiedClient)
	for _, want := range []teardownproof.QualifiedPurpose{teardownproof.QualifiedReview, teardownproof.QualifiedPreApply} {
		c := jointtest.Challenge{Plan: plan, Qualified: client, Refresh: true, Purpose: want}
		if !c.MatchesPurpose(want) || c.MatchesPurpose("") {
			t.Fatal("wrong qualified challenge selection", want)
		}
		for _, bad := range []teardownproof.QualifiedPurpose{"", "unknown", teardownproof.QualifiedReview, teardownproof.QualifiedPreApply} {
			changed := c
			changed.Purpose = bad
			if bad != want && changed.MatchesPurpose(want) || bad == "unknown" && changed.MatchesPurpose(bad) {
				t.Fatal("accepted substituted purpose", want, bad)
			}
		}
		noPlan, noClient, noRefresh := c, c, c
		noPlan.Plan, noClient.Qualified, noRefresh.Refresh = nil, nil, false
		if noPlan.MatchesPurpose(want) || noClient.MatchesPurpose(want) || noRefresh.MatchesPurpose(want) || noClient.MatchesPurpose("") {
			t.Fatal("accepted incomplete qualified challenge", want)
		}
	}
}

func TestTeardownJointPairedInventory(t *testing.T) {
	t.Run("challenge_purpose", checkJointChallengePurpose)
	child := jointInventoryChild(t)
	// The additional fault probes exceed one key's replay budget. Run
	// the complete Linux exchange on a separate database and export.
	t.Run("detached", func(t *testing.T) { jointInventoryRun(t, child, jointDetached, jointtest.Start{Fork: true}) })
	t.Run("extended", func(t *testing.T) { jointInventory(t, child, jointtest.Start{Fork: true}) })

	// Each probe gets a fresh disclosure, database and set of detached
	// witnesses. No authority can change keys to extend its replay budget.
	t.Run("selector_custody", func(t *testing.T) {
		jointInventoryRun(t, child, jointSelectorCustody, jointtest.Start{Fork: true, ProbeOnly: true})
	})
	t.Run("qualified_issuer", func(t *testing.T) {
		jointInventoryRun(t, child, jointQualifiedIssuer, jointtest.Start{Fork: true, ProbeOnly: true})
	})
}

func TestTeardownJointWarmInventory(t *testing.T) {
	jointInventory(t, jointInventoryChild(t), jointtest.Start{Fork: true, Warm: true})
}

func TestTeardownJointFourOwnerInventory(t *testing.T) {
	jointInventory(t, jointInventoryChild(t), jointtest.Start{Fork: true}, jointtest.Start{Fork: true, Warm: true})
}

func jointInventoryChild(t *testing.T) string {
	t.Helper()
	child := os.Getenv("SHAPEBOX_TEST_INVENTORY_CHILD")
	if child == "" {
		t.Skip("requires isolated Linux inventory fixture")
	}
	if !filepath.IsAbs(child) {
		t.Fatal("expected absolute inventory fixture path")
	}
	return child
}

// Use the client challenge key and confirmed retry heartbeat. The issuer will
// recheck the selected row and sequence in each witnessed SQL comparison.
func jointQualifiedClient(t *testing.T, ctx context.Context, enrolled enrolledTeardownNode, saved jointQualificationState) teardownproof.QualifiedClient {
	t.Helper()
	requestKey := saved.key
	status, err := enrolled.nodes.QualificationStatus(ctx, enrolled.cert, requestKey)
	if err != nil || !status.Found || status.RetiredAt != nil || status.Challenge == nil || status.Accepted == nil {
		t.Fatal("missing cold qualification", err)
	}
	challenge, accepted := status.Challenge, status.Accepted
	client := teardownproof.QualifiedClient{
		NodeID: challenge.NodeID, Certificate: enrolled.pin.Certificate, RequestKeySHA256: sha256.Sum256([]byte(requestKey)), Sequence: saved.heartbeat.Sequence, Epoch: challenge.Epoch,
		ChallengeID: challenge.ID, GenerationSHA256: challenge.GenerationSHA256, ReceiptSHA256: accepted.ReceiptSHA256,
		IssuedMicros: challenge.IssuedAt.UnixMicro(), ExpiresMicros: challenge.ExpiresAt.UnixMicro(),
		AcceptedMicros: accepted.AcceptedAt.UnixMicro(), ValidUntilMicros: accepted.ValidUntil.UnixMicro(),
	}
	if _, err := hex.Decode(client.CSR[:], []byte(enrolled.pin.CSRSHA256)); err != nil {
		t.Fatal(err)
	}

	if !client.Valid() || client.NodeID != enrolled.pin.NodeID || client.ChallengeID != enrolled.pin.ChallengeID || client.GenerationSHA256 != enrolled.pin.GenerationSHA256 || client.ReceiptSHA256 != enrolled.pin.ReceiptSHA256 {
		t.Fatal("qualification differs from original enrollment")
	}
	return client
}

// The signed file still holds the original plan commitment. Independently
// bind that plan and the SQL client before seeing the qualified challenge.
// Reopen the original files on both sides of each issuer comparison.
func jointQualifiedCustody(t *testing.T, ctx context.Context, record [32]byte, observation teardownproof.PairedRevalidation, reviewed teardownproof.PairedPlan, client teardownproof.QualifiedClient, read pairedPlanCustody) (jointCustody, pairedPlanCustody) {
	t.Helper()
	original, err := observation.PlanCommitment(reviewed)
	if err != nil {
		t.Fatal(err)
	}
	retained, err := observation.QualifiedPlanCommitment(reviewed, client)
	if err != nil || retained == original {
		t.Fatal("invalid qualified plan commitment", err)
	}
	if current, err := read(ctx); err != nil || current != original {
		t.Fatal("unverified original plan commitment", err)
	}
	qualified := writeJointCustody(t, ctx, observation, record, retained)
	if qualified.reload(t, ctx, true) != record {
		t.Fatal("wrong qualified record")
	}
	readQualified := qualified.commitmentFor(record)
	return qualified, func(ctx context.Context) ([32]byte, error) {
		current, err := read(ctx)
		if err != nil || current != original {
			return [32]byte{}, ErrConflict
		}
		return readQualified(ctx)
	}
}

func jointInventory(t *testing.T, child string, starts ...jointtest.Start) {
	t.Helper()
	jointInventoryRun(t, child, jointFull, starts...)
}

type jointInventoryMode uint8

const (
	jointFull jointInventoryMode = iota
	jointDetached
	jointSelectorCustody
	jointQualifiedIssuer
)

func jointInventoryRun(t *testing.T, child string, mode jointInventoryMode, starts ...jointtest.Start) {
	jointInventoryWithLogin(t, child, mode, nil, starts...)
}

type jointHTTPSLogin func(context.Context, *sql.DB, [2]string, [2]ed25519.PrivateKey) (auth.Principal, [2]TeardownFixtureDelivery, TeardownSessionCollector)

// RunTeardownJointHTTPSQualifiedInventory uses a fresh cold disclosure.
// Only the external integration test imports the HTTPS server and clients.
func RunTeardownJointHTTPSQualifiedInventory(t *testing.T, login jointHTTPSLogin) {
	t.Helper()
	if login == nil {
		t.Fatal("missing HTTPS administrators")
	}
	jointInventoryWithLogin(t, jointInventoryChild(t), jointQualifiedIssuer, login, jointtest.Start{Fork: true, ProbeOnly: true})
}

// Use a separate export and witness budget for the complete service walk.
// This time the child keeps the original DATA lock during pre-apply.
func RunTeardownJointHTTPSLockedInventory(t *testing.T, login jointHTTPSLogin) {
	t.Helper()
	if login == nil {
		t.Fatal("missing HTTPS administrators")
	}
	jointInventoryWithLogin(t, jointInventoryChild(t), jointDetached, login, jointtest.Start{Fork: true})
}

// A detached snapshot witness needs the approved successor before the
// post-commit read. Copy only signatures accepted by the live session round.
// The collector must finish before the witness can see the approval pair.
func jointHTTPSCollector(collect TeardownSessionCollector, pins teardownExportPins, signed teardownSignedReview, approved **approvedTeardownExport) TeardownSessionCollector {
	return func(ctx context.Context, statement []byte, submit func(context.Context, auth.Principal, []byte) error) error {
		if *approved != nil {
			return ErrConflict
		}
		var mu sync.Mutex
		var signatures [2][]byte
		err := collect(ctx, statement, func(step context.Context, actor auth.Principal, sig []byte) error {
			if err := submit(step, actor, sig); err != nil {
				return err
			}
			i := 0
			if actor.User.ID == pins.SecondAdmin {
				i = 1
			}
			mu.Lock()
			signatures[i] = bytes.Clone(sig)
			mu.Unlock()
			return nil
		})
		if err != nil {
			return err
		}
		mu.Lock()
		defer mu.Unlock()
		*approved, err = pins.verify(teardownAssignmentReview{inventory: signed}, signatures)
		return err
	}
}

func jointInventoryWithLogin(t *testing.T, child string, mode jointInventoryMode, login jointHTTPSLogin, starts ...jointtest.Start) {
	detachedCold := mode == jointDetached
	probeOnly := mode == jointSelectorCustody || mode == jointQualifiedIssuer
	if probeOnly && (len(starts) != 1 || starts[0] != (jointtest.Start{Fork: true, ProbeOnly: true})) {
		t.Fatal("cold probes require a single paired disclosure")
	}
	f, readerRole, pool, readerURL := assignmentReaderLogin(t)
	cold := len(starts) == 1 && starts[0].Fork && !starts[0].Warm
	limit := 2 * time.Minute
	if cold && mode == jointFull {
		// The extended run continues through both sets of issuer faults
		// after the Linux child exits. Its deadline stays at two minutes.
		limit = 3 * time.Minute
	}
	ctx, cancel := context.WithTimeout(t.Context(), limit)
	defer cancel()
	fixture := "TestTeardownJointOrdinaryFixture"
	var args []string
	mixedAssignment := len(starts) == 2 && starts[0] == (jointtest.Start{Fork: true}) && starts[1] == (jointtest.Start{})
	if mixedAssignment {
		fixture = "TestTeardownJointMixedAssignmentFixture"
		args = []string{"mixed-assignment"}
	} else if len(starts) == 2 && starts[0] == (jointtest.Start{Fork: true}) && starts[1] == (jointtest.Start{Fork: true, Warm: true}) {
		fixture = "TestTeardownJointFourOwnerFixture"
		args = []string{"four"}
	} else if len(starts) != 1 {
		t.Fatal("unexpected joint inventory sequence")
	} else if starts[0].Warm {
		fixture = "TestTeardownJointWarmFixture"
		args = []string{"warm"}
	} else if starts[0].Fork {
		fixture = "TestTeardownJointPairedFixture"
		args = []string{"paired"}
	}
	if starts[0].Fork && !mixedAssignment && (f.OwnerURL == "" || readerURL == "") {
		t.Fatal("paired responder requires disposable PostgreSQL URLs")
	}
	// Pin the disposable refresh key before receiving any inventory messages.
	refreshKey, refreshSigner, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	send, receive, finish, boundPipes := openJointFixturePipes(t, child, fixture, refreshKey, args...)
	var q jointtest.Qualification
	prior := machinesDatabase
	machinesDatabase = func(*testing.T) (*sql.DB, context.Context) { return f.Owner, ctx }
	defer func() { machinesDatabase = prior }()
	db := f.Owner
	var s *Store
	var cert *x509.Certificate
	var template Template
	var enrolled enrolledTeardownNode
	var savedQualification jointQualificationState
	if cold {
		enrolled, q, savedQualification = jointTicketNode(t, ctx, db, send, receive)
		s, cert, template = enrolled.store, enrolled.cert, enrolled.template
	} else {
		receive(&q)
		if q.NodeID != "node-a" || q.Public == "" || !q.Receipt.ValidQualificationEvidence() {
			t.Fatal("invalid Linux qualification")
		}
		s, _, _, _ = admissionFixture(t)
		auditSigner(t, s)
		template, cert = jointInventoryNode(t, ctx, s, db, q)
	}
	observe := func(c Command, state, key string) hostruntime.PersistentStatus {
		t.Helper()
		var status hostruntime.PersistentStatus
		receive(&status)
		if status.State != state || !status.ValidObservation() || status.OperationID != c.OperationID || status.CommandSHA256 != c.SHA256() {
			t.Fatalf("invalid or unbound %s status from Linux", state)
		}
		// PostgreSQL requires ObservedAt to follow both helper timestamps.
		// The wrapper can run in a VM a few milliseconds ahead of this
		// process. Wait for the clock rather than adjusting journal evidence.
		at := status.StartedAt
		if status.StoppedAt != nil {
			at = *status.StoppedAt
		}
		waitForLinuxTime(t, ctx, state, at)
		report := RuntimeObservation{ReportKey: strings.Repeat(key, 32), OperationID: c.OperationID, CommandSHA256: c.SHA256(), ObservedAt: time.Now().UTC(), Status: status}
		got, replayed, err := s.ObserveRuntime(ctx, cert, report)
		if err != nil || replayed || !got.Applied || got.ObservedState != state {
			t.Fatalf("observe %s at %s (Linux %s): %+v %v", state, report.ObservedAt, at, got, err)
		}
		return status
	}
	runToStop := func(c Command) hostruntime.PersistentStatus {
		t.Helper()
		// CompleteResume already applied the running observation.
		if c.CheckpointResume == nil {
			observe(c, "running", "3")
		}
		stop, replayed, err := s.Stop(ctx, "operator", execProject, c.MachineID, "stop-"+c.OperationID)
		if err != nil || replayed || stop.CreateOperationID != c.OperationID {
			t.Fatal("request stop", err)
		}
		auth, err := s.AuthorizeStop(ctx, cert, c.OperationID, c.SHA256())
		if err != nil || auth.StopOperationID != stop.OperationID {
			t.Fatal("authorize stop", err)
		}
		send(jointtest.Stop{OperationID: stop.OperationID})
		stopped := observe(c, "stopped", "4")
		result := StopResult{StopOperationID: stop.OperationID, CommandSHA256: c.SHA256(), Status: stopped}
		done, replayed, err := s.CompleteStop(ctx, cert, result)
		if err != nil || replayed || !done.ComputeReleased || !done.ReservationsHeld {
			t.Fatal("complete stop", err)
		}
		return stopped
	}

	remove := func(c Command) string {
		t.Helper()
		if c.CheckpointResume != nil {
			return jointWarmCleanupDigest(t, ctx, s, cert, c, send, receive)
		}
		d, replay, err := s.Delete(ctx, "operator", execProject, c.MachineID, "delete-"+c.OperationID)
		if err != nil || replay {
			t.Fatal("request delete", err)
		}
		deletion, err := s.AuthorizeDelete(ctx, cert, c.OperationID, c.SHA256())
		if err != nil || deletion.DeleteOperationID != d.OperationID {
			t.Fatal("authorize delete", err)
		}
		send(jointtest.Delete{OperationID: d.OperationID})
		var receipt hostruntime.DeleteReceipt
		receive(&receipt)
		if done, replayed, err := s.CompleteDelete(ctx, cert, receipt); err != nil || replayed || !done.ResourcesReleased {
			t.Fatal("complete delete", done, err)
		}
		return checkpointDeletedDigest(receipt)
	}

	// Each round releases its machines and snapshot before admitting the next.
	// Keep the same qualification and history until one final node review.
	var first, head Command
	var want teardownproof.Terminal
	var pairs []jointPairEvidence
	for i, start := range starts {
		var client *jointCommandClient
		if cold {
			client = &jointCommandClient{certificate: enrolled.pin.Certificate, send: send, receive: receive}
		}
		first = jointInventoryCreate(t, ctx, s, cert, q, template.ID, fmt.Sprintf("initial-%d", i), client)
		owner := hostruntime.RecoveryOwnerClaim{OwnerOperationID: first.OperationID, MachineID: first.MachineID, ProjectID: execProject}
		start.Owner, start.CommandSHA256 = owner, first.SHA256()
		send(start)
		// A restart changes the assignment and terminal operation, but the
		// retained disk pair still belongs to the original create operation.
		head = first
		if start.Warm {
			observe(first, "running", "3")
			head = jointWarmResume(t, ctx, s, cert, first, send, receive)
		}
		stopped := runToStop(head)
		if start.Restart {
			m, replayed, err := s.Start(ctx, "operator", execProject, first.MachineID, "restart")
			if err != nil || replayed {
				t.Fatal("request restart", err)
			}
			next, err := s.NextCommand(ctx, cert)
			if err != nil || next == nil || next.Version != 2 || next.Generation != 2 || next.ColdOrigin != nil ||
				next.OperationID != m.CurrentOperationID || next.AssignmentID != m.AssignmentID || next.AssignmentID == first.AssignmentID ||
				next.MachineID != first.MachineID || next.NodeID != first.NodeID || next.NodeGeneration != first.NodeGeneration ||
				next.PreviousOperationID != first.OperationID || next.PreviousCommandSHA256 != first.SHA256() ||
				next.DiskOwnerOperationID != owner.OwnerOperationID || next.OperationID == first.OperationID {
				t.Fatal("restart delivery lost its original assignment", err)
			}
			head = *next
			if _, err := s.AckCommand(ctx, cert, head.OperationID, head.SHA256()); err != nil {
				t.Fatal("acknowledge restart", err)
			}
			if _, err := s.AuthorizeStart(ctx, cert, head.OperationID, head.SHA256()); err != nil {
				t.Fatal("authorize restart", err)
			}
			send(hostruntime.RestartSpec{
				OperationID: head.OperationID, CommandSHA256: head.SHA256(),
				PreviousOperationID: head.PreviousOperationID, PreviousCommandSHA256: head.PreviousCommandSHA256,
				DiskOwnerOperationID: head.DiskOwnerOperationID, Generation: head.Generation,
			})
			stopped = runToStop(head)
		}

		want = teardownproof.Terminal{Owner: owner, HeadOperationID: head.OperationID, GenerationSHA256: head.NodeGeneration,
			StopSHA256: checkpointDeletedDigest(stopped)}
		if start.Fork {
			pairs = append(pairs, jointSnapshotFork(t, ctx, s, cert, head, want, send, receive, runToStop, remove))
		} else {
			want.DeleteSHA256 = remove(head)
		}
	}
	if _, err = s.SetNodeMaintenanceMode(ctx, "admin", head.NodeID, NodeMaintenanceTransition{From: NodeModeActive, To: NodeModeCordoned}); err != nil {
		t.Fatal(err)
	}

	var plan teardownproof.Installation
	receive(&plan)
	installation := jointInstallationPins(t, plan, head.NodeID)
	if cold {
		checkJointClient(t, receive, head.NodeID, enrolled.pin.Certificate, enrolled.pin.CSRSHA256)
		if installation != enrolled.installation || plan.PlanDigest != enrolled.pin.InstallPlanSHA256 {
			t.Fatal("review differs from original installation before redemption")
		}
	} else {
		// Ordinary and warm histories still use simulated enrollment.
		installation.Enrollment = fixtureInstallationPins().Enrollment
	}
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var nonce [32]byte
	rand.Read(nonce[:])
	scope := teardownReviewScope{Installation: installation, Schema: f.Schema, Actor: "admin", NodeID: head.NodeID, GenerationSHA256: head.NodeGeneration, QualificationChallengeID: q.Receipt.OperationID, InstallPlanSHA256: plan.PlanDigest, Challenge: fmt.Sprintf("%x", nonce), Snapshot: 1, Key: [32]byte(pub)}
	if cold {
		e, err := s.teardownEvidence(ctx, scope.Schema, scope.Actor, scope.NodeID, scope.GenerationSHA256, scope.QualificationChallengeID)
		if err != nil {
			t.Fatal(err)
		}
		scope.Installation.Enrollment, err = enrolled.pin.enrollmentDigest(ctx, enrolled.nodes, enrolled.want, scope, e)
		if err != nil {
			t.Fatal("enrollment digest", err)
		}
		installation = scope.Installation
	}
	var exportSHA string
	finishReview := func() {
		t.Helper()
		var done jointtest.Done
		receive(&done)
		if done.ExportSHA256 != exportSHA || exportSHA == "" {
			t.Fatal("node reviewed a different inventory")
		}
		finish()
	}

	if starts[0].Fork && !mixedAssignment {

		// Paired histories have no ordinary assignment head. Even here the
		// Linux child only receives the bytes returned by the audited release.
		// Login and account recovery append audit rows. Finish both before
		// freezing the predecessor or allocating any witness.
		request := ctx
		var pins teardownExportPins
		var deliver [2]TeardownFixtureDelivery
		var collect TeardownSessionCollector
		var requester auth.Principal
		if login != nil {
			registerSecondAdmin(t, db)
			pins = teardownExportPins{Scope: scope, SecondAdmin: "second"}
			var keys [2]ed25519.PrivateKey
			for i := range keys {
				public, private, err := ed25519.GenerateKey(nil)
				if err != nil {
					t.Fatal(err)
				}
				keys[i], pins.Keys[i] = private, [32]byte(public)
				defer clear(private)
			}
			requester, deliver, collect = login(ctx, db, [2]string{scope.Actor, pins.SecondAdmin}, keys)
			if collect == nil || !requester.User.PlatformAdmin || requester.User.ID != scope.Actor || !commandID.MatchString(requester.SessionID) {
				t.Fatal("missing authenticated cold inventory requester")
			}
			request = audit.WithRequest(ctx, audit.Request{UserID: scope.Actor, AuthnMethod: audit.AuthnSession, AuthSessionID: requester.SessionID})
		}
		_, tip := testAssignmentHeads(t, db, ctx, scope)
		var approved *approvedTeardownExport
		var authority teardownAssignmentAuthority
		var nonces, serviceNonces map[[32]byte]bool
		detachedWitness := !cold || detachedCold || probeOnly
		if detachedWitness {
			authority, nonces = restartSnapshotWitness(t, db, pool, ctx, scope, tip, &approved)
		} else {
			authority, _, nonces = testAssignmentAuthority(t, db, pool, ctx, scope)
		}
		var approvalAuthority teardownAssignmentAuthority
		var approvalSource teardownReviewSource
		var approvalNonces, enrollmentNonces map[[32]byte]bool
		var source, serviceSource, qualifiedSource teardownReviewSource
		var planSources [2]teardownReviewSource
		var directNonces, qualifiedNonces map[[32]byte]bool
		var planNonces [2]map[[32]byte]bool
		source = func(context.Context) (teardownReviewScope, error) { return scope, nil }
		if cold {
			// Allocate by observation before disclosure. Each plan observer sees
			// six challenges per plan and checks history twice per observation.
			keys := map[[32]byte]bool{[32]byte(authority.Witness): true}
			observer := func(w teardownAssignmentAuthority) teardownReviewSource {
				t.Helper()
				key := [32]byte(w.Witness)
				if keys[key] {
					t.Fatal("reused enrollment witness")
				}
				keys[key] = true
				return jointEnrolledSource(w, enrolled, pool, &scope, plan, tip, &approved)
			}
			fresh := func() (teardownReviewSource, map[[32]byte]bool) {
				t.Helper()
				w, seen := restartSnapshotWitness(t, db, pool, ctx, scope, tip, &approved)
				return observer(w), seen
			}
			if login != nil {
				approvalAuthority, approvalNonces = restartSnapshotWitness(t, db, pool, ctx, scope, tip, &approved)
				k := [32]byte(approvalAuthority.Witness)
				if keys[k] {
					t.Fatal("reused approval witness")
				}
				keys[k] = true
				approvalSource, enrollmentNonces = fresh()
			}
			source, directNonces = fresh()
			if mode == jointFull || mode == jointQualifiedIssuer {
				// Reserve a separate replay ledger for the qualified
				// issuer probes before any signatures or disclosure.
				qualifiedSource, qualifiedNonces = fresh()
			}
			// Keep each plan witness independent throughout this disclosure.
			for i := range planSources {
				planSources[i], planNonces[i] = fresh()
			}
			if !probeOnly {
				serviceSource, serviceNonces = fresh()
			}
		}
		review := signJointPairs(t, request, s, scope, key, pairs, source)
		var approve teardownExportApprover
		if login != nil {
			pins.Tip = tip
			request = WithTeardownSessionCollector(request, jointHTTPSCollector(collect, pins, review.Signed, &approved))
			request = withTeardownApprovalReview(request, teardownApprovalReview{
				store: s, reader: NewStore(pool), authority: approvalAuthority, pins: pins,
				source: approvalSource, paired: true, deliver: deliver,
			})
		} else {
			var freeze func()
			var signApprovals teardownExportApprover
			pins, freeze, signApprovals = detachedExportApprovals(t, db, pool, scope, tip, func(teardownAssignmentAnchor) teardownAssignmentReview {
				return teardownAssignmentReview{inventory: review.Signed}
			}, -1)
			freeze()
			approve = func(ctx context.Context, statement []byte) ([2][]byte, error) {
				if approved != nil {
					return [2][]byte{}, ErrConflict
				}
				signatures, err := signApprovals(ctx, statement)
				if err != nil {
					return [2][]byte{}, err
				}
				approved, err = pins.verify(teardownAssignmentReview{inventory: review.Signed}, signatures)
				return signatures, err
			}
		}
		released, refresh, err := s.releaseTeardownPairsWithRefresh(request, NewStore(pool), authority, pins, source, review.Signed, approve)
		if err != nil || released == nil || refresh == nil || !bytes.Equal(released.Body, review.Signed.Body) || !bytes.Equal(released.Signature, review.Signed.Signature) {
			t.Fatal("paired approval", err)
		}
		if login != nil {
			// Four independent reviews, each with two passes, two tip
			// challenges per pass and two enrolled source reads per pass.
			if approved == nil || len(approvalNonces) != 16 || len(enrollmentNonces) != 32 {
				t.Fatal("missing HTTPS approval observations", len(approvalNonces), len(enrollmentNonces))
			}
			var attributed bool
			err := db.QueryRowContext(ctx, `SELECT count(*)=1 AND count(*) FILTER (WHERE
 seq=$1 AND actor_id=$2 AND authn_method='session' AND auth_session_id=$3 AND platform_admin
 AND details->>'second_admin_id'=$4 AND operation_id=$5 AND row_hash=$6 AND outcome='succeeded')=1
 FROM audit_events WHERE action='node.inventory.export'`,
				tip.Seq+1, scope.Actor, requester.SessionID, pins.SecondAdmin, scope.Challenge, refresh.expected.Successor.Hash[:]).Scan(&attributed)
			if err != nil || !attributed {
				t.Fatal("expected one session-attributed cold export", err)
			}
		} else if cold {
			t.Logf("cold pair released with detached approvals for %s", t.Name())
		}
		review.Signed = *released
		var serviceProvision pairedSupervisorProvision
		if cold && !probeOnly {
			// Retain the authority independently before disclosing the export.
			client := jointQualifiedClient(t, ctx, enrolled, savedQualification)
			serviceProvision = publishPairedProvision(t, ctx, *refresh, qualifiedPlanReview{pin: enrolled.pin, client: client}, [32]byte(refreshKey))
		}
		exportSHA = review.ExportSHA256
		review.PairedRefresh = refresh.expected
		// Keep the issuer's private export separate from the locked node
		// review and its custody envelope. Only the issuer reads this file.
		raw, issuerPin, err := encodePairedRecord(refresh.expected, *released, refresh.approvals)
		if err != nil {
			t.Fatal(err)
		}
		issuerPath := saveRestartRecord(t, raw)
		clear(raw)
		send(review)
		authority.Retained = pins.Tip
		seen := map[[32]byte]bool{}
		sign := func(_ context.Context, b []byte) ([]byte, error) { return ed25519.Sign(refreshSigner, b), nil }
		// Two reviews with three fresh walks each, then at least nine plan challenges
		// covering fleet, journal, plan file and review file changes. Revoke
		// one administrator between the first and second walks of another review.
		var reviewed teardownproof.PairedPlan
		var qualifiedCustody pairedPlanCustody
		var input, qualifiedInput, serviceInput restartInput
		// The restarted reviewer gets only the record digest. Its challenge
		// cannot choose the supervisor's verification key or commitment.
		var custody jointCustody
		var lockedReview [32]byte
		demote := pins.SecondAdmin
		if starts[0].Warm {
			demote = pins.Scope.Actor
		}
		setRole := func(actor string, active bool) {
			t.Helper()
			result, err := db.ExecContext(ctx, "UPDATE auth_users SET platform_admin=$2 WHERE id=$1 AND platform_admin<>$2", actor, active)
			if err != nil {
				t.Fatal(err)
			}
			if n, err := result.RowsAffected(); err != nil || n != 1 {
				t.Fatal("expected one administrator transition", err)
			}
		}
		setAdmin := func(active bool) { setRole(demote, active) }
		nextChallenge := func(want teardownproof.QualifiedPurpose) jointtest.Challenge {
			t.Helper()
			var c jointtest.Challenge
			receive(&c)
			if !c.MatchesPurpose(want) || !c.Refresh || c.Nonce == [32]byte{} || seen[c.Nonce] {
				t.Fatal("wrong purpose, missing or repeated paired challenge")
			}
			seen[c.Nonce] = true
			return c
		}
		newInput := func(binding teardownproof.PairedPlan, record [32]byte, original jointCustody) restartInput {
			return restartInput{
				OwnerURL: f.OwnerURL, ReaderURL: readerURL, Owner: f.OwnerRole, Reader: readerRole, Database: f.Database,
				Scope: scope, Pins: pins, RecordPath: issuerPath, RecordPin: issuerPin,
				Expected: review.PairedRefresh, Plan: binding, Custody: original, LockedReview: record,
				Witness: [32]byte(authority.Witness), ResponseKey: [32]byte(refreshKey),
			}
		}
		retainQualified := func(selected restartInput, reopen bool) (restartInput, pairedPlanCustody) {
			t.Helper()
			if review.Qualified == nil {
				t.Fatal("missing qualified client")
			}
			selected.Enrollment = &enrolled.pin
			selected.Qualified = review.Qualified
			// Each anchor pins its own qualified envelope. Check the original
			// signed commitment for that review on every scope observation.
			original, err := selected.Expected.PlanCommitment(selected.Plan)
			if err != nil {
				t.Fatal(err)
			}
			readOriginal := selected.Custody.commitmentFor(selected.LockedReview)
			qualified, read := jointQualifiedCustody(t, ctx, selected.LockedReview, selected.Expected, selected.Plan, *review.Qualified, readOriginal)
			selected.Custody = qualified
			if reopen {
				selected.Sources = [2]teardownReviewSource{serviceSource, serviceSource}
			}
			for i, observe := range selected.Sources {
				selected.Sources[i] = func(step context.Context) (teardownReviewScope, error) {
					if got, err := readOriginal(step); err != nil || got != original {
						if reopen {
							t.Fatal("missing service plan custody before live scope check", err)
						}
						return teardownReviewScope{}, ErrConflict
					}
					return observe(step)
				}
			}
			if reopen {
				selected.retainServiceAnchor(t)
			} else {
				selected.retainAnchor(t)
			}
			return selected, read
		}
		total := 17
		if probeOnly {
			// Two three-walk reviews and the first reopened plan.
			total = 7
		} else if cold {
			// Replace and restore the service identity, then compare the
			// qualified client in one additional in-process challenge.
			total += 3
		}
		for i := 0; i < total; i++ {
			if i == 3 {
				// Keep the record digest outside the reviewer's scratch directory.
				// Wait for the new process to identify the original installation
				// before returning the same approved export and digest.
				var saved struct{ Record, Commitment string }
				receive(&saved)
				if !commandHash.MatchString(saved.Record) || !commandHash.MatchString(saved.Commitment) {
					t.Fatal("invalid review record or plan digest")
				}
				var commitment [32]byte
				if _, err := hex.Decode(lockedReview[:], []byte(saved.Record)); err != nil {
					t.Fatal(err)
				}
				if _, err := hex.Decode(commitment[:], []byte(saved.Commitment)); err != nil {
					t.Fatal(err)
				}
				custody = writeJointCustody(t, ctx, refresh.expected, lockedReview, commitment)
				refresh, released = nil, nil
				review.Signed = teardownproof.SignedReview{}
				var reopened teardownproof.Installation
				receive(&reopened)
				if cold {
					checkJointClient(t, receive, head.NodeID, enrolled.pin.Certificate, enrolled.pin.CSRSHA256)
				}
				if reopened != plan {
					t.Fatal("installation changed across reviewer restart")
				}
				reloaded := custody.reload(t, ctx, true)
				if reloaded != lockedReview {
					t.Fatal("wrong locked review record")
				}
				inventory, approvals, err := readRestartRecord(issuerPath, issuerPin, review.PairedRefresh)
				if err != nil {
					t.Fatal("issuer record unavailable", err)
				}
				before := len(nonces)
				refresh, err = s.recoverPairedRevalidation(ctx, NewStore(pool), authority, source, pins,
					[32]byte(authority.Witness), review.PairedRefresh, inventory, approvals)
				if err != nil || refresh == nil || len(nonces) != before+2 {
					t.Fatal("issuer recovery requires fresh witnessed history", err)
				}
				review.Signed = refresh.candidate.inventory
				if cold {
					client := jointQualifiedClient(t, ctx, enrolled, savedQualification)
					review.Qualified = &client
				}
				send(struct {
					Review jointtest.Review
					Record string
				}{review, hex.EncodeToString(reloaded[:])})
			}
			if cold && i == 18 {
				// The service wrote a different identity inode. Require three
				// fresh walks before accepting its separate locked review.
				// The issuer fixes every field except the fresh nonce.
				clientReview := qualifiedPlanReview{pin: enrolled.pin, client: *review.Qualified}
				session, err := serviceProvision.open(ctx, *refresh, clientReview, [32]byte(refreshKey))
				if err != nil {
					t.Fatal("opening service comparison", err)
				}
				defer session.closeProvision()
				record, marker := session.provision, session.reservation
				requireReservation := func() {
					t.Helper()
					if session.provision != record || session.reservation != marker || !record.intact() || !session.reserved() {
						t.Fatal("lost supervisor record or service export reservation")
					}
				}
				var selected restartInput
				direct := login != nil
				send(jointtest.ServiceTransport{Direct: direct})
				// Terminate the worker's TLS connection here. The handler owns
				// admission through flush. Never claim the same session twice.
				directResponse := func(purpose teardownproof.QualifiedPurpose) []byte {
					t.Helper()
					step, cancel := context.WithTimeout(ctx, pairedExchangeLimit)
					defer cancel()
					local := teardownproof.PairedChallenge{Expected: refresh.expected}
					defer boundPipes(step)()
					var message []byte
					signed := false
					signOnce := func(call context.Context, b []byte) ([]byte, error) {
						if signed || message == nil || !bytes.Equal(b, message) || !pairedCustodyLive(call) || !session.reserved() {
							return nil, ErrConflict
						}
						signed = true
						return sign(call, b)
					}
					var handler http.Handler
					if purpose == "" {
						handler = &pairedHistoryHandler{
							session: session, opening: step, state: *refresh, review: clientReview,
							responseKey: [32]byte(refreshKey), issuer: s, reader: NewStore(pool),
							authority: authority, source: source, sign: signOnce,
						}
					} else {
						if selected.Qualified == nil || *selected.Qualified != clientReview.client || selected.Expected != local.Expected ||
							selected.custodian == nil || selected.custodian.reopened == nil {
							t.Fatal("missing supervised service selection")
						}
						local.Purpose, local.Plan, local.Client = purpose, selected.Plan, clientReview.client
						operator := selected.custodian.reopened
						selection := pairedIssuerSelection{
							purpose: purpose, selector: selected.SelectorPath, selectorPin: operator.digest,
							anchor: selected.AnchorPath, record: selected.RecordPath,
							reference: selected.Custody.Reference, envelope: selected.Custody.Path,
							fetch: func(call context.Context, nonce [32]byte) (pairedCustodyProof, []byte, error) {
								frame := operator.challenge(t, call, nonce)
								return frame.Proof, frame.Data, nil
							},
						}
						handler = &pairedChallengeHandler{
							session: session, opening: step, local: local, selection: selection,
							issuer: s, reader: NewStore(pool), authority: authority, sign: signOnce,
						}
					}

					inspect := func(body []byte) bool {
						nonce, err := local.Match(body)
						if err != nil || message != nil || seen[nonce] || nonce == [32]byte{} {
							return false
						}
						seen[nonce] = true
						message = bytes.Clone(body)
						if purpose != "" {
							selected.Challenge = nonce
						}
						return true
					}
					before := session.completed
					sig := jointDirectTLS(t, step, savedQualification.caPEM, handler, send, receive, inspect)
					if !signed || message == nil || !ed25519.Verify(refreshKey, message, sig) || session.completed != before+1 || !session.live() {
						t.Fatal("incomplete supervised HTTP delivery", purpose)
					}
					return sig
				}
				// Match against the supervisor's phase before reserving a nonce.
				// Keep the wider replay ledger covering earlier issuance as well.
				serviceResponse := func(purpose teardownproof.QualifiedPurpose) []byte {
					t.Helper()
					requireReservation()
					defer requireReservation()
					if direct {
						return directResponse(purpose)
					}
					var raw []byte
					receive(&raw)
					sig, err := session.respond(raw, func(step context.Context, local teardownproof.PairedChallenge, nonce [32]byte, pins serviceReviewBinding, body []byte) ([]byte, error) {
						if seen[nonce] || local.Purpose != purpose {
							return nil, ErrConflict
						}
						seen[nonce] = true
						if purpose == "" {
							history := &pairedHistoryHandler{opening: step, state: *refresh, review: clientReview, responseKey: [32]byte(refreshKey), issuer: s, reader: NewStore(pool), authority: authority, source: source, sign: sign}
							got, sig, err := history.issue(step, body)
							if err != nil || got != refresh.expected {
								return nil, ErrConflict
							}
							return sig, nil
						}
						if selected.Qualified == nil || local.Client != *selected.Qualified || local.Expected != selected.Expected || local.Plan != selected.Plan {
							return nil, ErrConflict
						}
						selected.Challenge = nonce
						held := selected
						held.supervised = &pins
						return exchangeForPurpose(t, step, held, authority, refreshSigner, "answer", string(purpose)), nil
					})
					if err != nil || len(sig) != ed25519.SignatureSize {
						t.Fatal("service comparison refused", purpose, err)
					}
					return sig
				}
				answerServiceWalks := func() {
					t.Helper()
					for walk := range 3 {
						before := len(nonces)
						sig := serviceResponse("")
						if len(nonces) != before+4 {
							t.Fatal("service review refresh failed", walk)
						}
						if !direct {
							send(sig)
						}
					}
				}
				answerServiceWalks()
				var fresh jointtest.FreshReview
				receive(&fresh)
				want := reviewed
				want.Plan = fresh.Plan.Plan
				original, err := refresh.expected.PlanCommitment(reviewed)
				if err != nil || fresh.Record == [32]byte{} || fresh.Record == lockedReview ||
					fresh.Plan != want || fresh.Plan.Plan == reviewed.Plan || fresh.Commitment == original {
					t.Fatal("unexpected service review binding", err)
				}
				if got, err := refresh.expected.PlanCommitment(fresh.Plan); err != nil || got != fresh.Commitment {
					t.Fatal("invalid service plan commitment", err)
				}
				// Retain the new record separately before seeing its challenge.
				// The earlier records must remain available for refusal checks.
				separate := writeJointCustody(t, ctx, refresh.expected, fresh.Record, fresh.Commitment)
				selected, _ = retainQualified(newInput(fresh.Plan, fresh.Record, separate), true)
				serviceInput = selected
				stale := selected
				stale.SelectorPath = qualifiedInput.SelectorPath
				challengeResponder(t, stale, authority, refreshSigner, "republished selector")
				operator := selected.custodian.reopened
				if operator == nil || len(operator.seen) != 0 {
					t.Fatal("stale selector reached service custody")
				}
				// Finish a full issuer exchange before answering the Linux client.
				// The next issuer and all six custodians must start from disk again.
				priorWitnesses := len(nonces)
				challengeResponder(t, selected, authority, refreshSigner, "answer")
				if len(nonces) != priorWitnesses+10 {
					t.Fatal("missing first service witness comparisons")
				}
				operator.check(t, 6, 12, 6)
				admit := func(purpose teardownproof.QualifiedPurpose) {
					t.Helper()
					digest, err := pairedSupervisorDigest(*refresh, clientReview, [32]byte(refreshKey), fresh.Record)
					if err != nil || session.admit(purpose, serviceReviewBinding{plan: want, selector: operator.digest, approved: digest}) != nil {
						t.Fatal("service review admission failed", purpose, err)
					}
				}
				admit(teardownproof.QualifiedReview)
				answerServiceWalks()
				t.Log("three additional history walks completed for the independent service plan review")

				before := len(nonces)
				sig := serviceResponse(teardownproof.QualifiedReview)
				if len(sig) != ed25519.SignatureSize || len(nonces) != before+10 {
					t.Fatal("missing witnessed service plan response")
				}
				if !direct {
					send(sig)
				}
				operator.check(t, 12, 24, 12)
				t.Log("fresh service identity plan verified after prior selector refusal")
				if !direct {
					t.Log("two service issuers and twelve fresh custody processes completed")
				}

				// The separate DATA lock requires another three walks. Only
				// this final exchange uses the pre-apply signing domain.
				var acquired jointtest.LockedServiceReview
				receive(&acquired)
				if acquired.Installation != plan || acquired.Record != fresh.Record {
					t.Fatal("pre-apply lock associated with another installation or review")
				}
				admit(teardownproof.QualifiedPreApply)
				retained := session.binding
				serviceInput.supervised = &retained
				answerServiceWalks()
				before = len(nonces)

				proof := serviceResponse(teardownproof.QualifiedPreApply)
				reviewMessage, err := selected.Expected.QualifiedPlanMessage(selected.Plan, *selected.Qualified, selected.Challenge)
				if err != nil || len(proof) != ed25519.SignatureSize || len(nonces) != before+10 ||
					ed25519.Verify(refreshKey, reviewMessage, proof) {
					t.Fatal("wrong witnessed pre-apply response", err)
				}
				operator.check(t, 18, 36, 18)
				if len(serviceNonces) != 72 {
					t.Fatal("missing service enrollment comparisons", len(serviceNonces))
				}
				if direct {
					t.Logf("supervised HTTP delivered nine history replies and both qualified replies for %s", t.Name())
				} else {
					send(proof)
					t.Log("verified supervisor approval across separate review and pre-apply issuer restarts")
				}
				requireReservation()
				if reopened, err := serviceProvision.open(ctx, *refresh, clientReview, [32]byte(refreshKey)); err != ErrConflict || reopened != nil {
					t.Fatal("reopened spent service export")
				}
				requireReservation()
				if !session.live() || session.completed != 11 || session.phase != teardownproof.QualifiedPreApply {
					t.Fatal("incomplete provisioned service session")
				}
				t.Logf("held supervisor record and marker through eleven replies and refused reuse for %s", t.Name())
				t.Log("matched nine canonical history requests and two purpose-bound service requests")
				t.Log("fresh pre-apply issuer completed six custody processes and ten witness comparisons")
			}
			qualified := cold && i == 17
			var purpose teardownproof.QualifiedPurpose
			if qualified {
				purpose = teardownproof.QualifiedReview
			}
			challenge := nextChallenge(purpose)
			if !probeOnly && i == total-1 {
				setAdmin(false)
			}
			var observation teardownproof.PairedRevalidation
			var sig []byte
			var err error
			if (challenge.Plan != nil) != (i >= 6 && (probeOnly || i < total-2)) {
				t.Fatal("wrong paired challenge type", i)
			}
			if qualified && (review.Qualified == nil || *challenge.Qualified != *review.Qualified) {
				t.Fatal("wrong qualified client challenge", i)
			}
			if challenge.Plan != nil {
				if i > 6 && reviewed != *challenge.Plan {
					t.Fatal("plan binding changed between comparisons")
				}
				answer := func(binding teardownproof.PairedPlan, signer teardownReviewSigner) (teardownproof.PairedRevalidation, []byte, error) {
					if qualified {
						return refresh.answerQualifiedPlan(ctx, s, NewStore(pool), authority, source, [32]byte(refreshKey), signer, challenge.Nonce, binding, qualifiedCustody, qualifiedPlanReview{pin: enrolled.pin, client: *review.Qualified})
					}
					return refresh.answerPlan(ctx, s, NewStore(pool), authority, source, [32]byte(refreshKey), signer, challenge.Nonce, binding, custody.commitmentFor(lockedReview))
				}
				changed := *challenge.Plan
				for k, field := range []*[32]byte{&changed.PlanFile, &changed.Intent, &changed.Complete, &changed.DataIdentity, &changed.Signature, &changed.ResponseKey, &changed.Plan, &changed.Request, &changed.Graph} {
					field[0] ^= 1
					got, bad, err := answer(changed, func(context.Context, []byte) ([]byte, error) {
						t.Fatal("changed plan field reached signer", k)
						return nil, nil
					})
					if err == nil || got != (teardownproof.PairedRevalidation{}) || bad != nil {
						t.Fatal("changed plan pins returned evidence", k)
					}
					field[0] ^= 1
				}
				// Keep the first verified plan for all later challenges.
				if i == 6 {
					reviewed = *challenge.Plan
					input = newInput(reviewed, lockedReview, custody)
					input.Challenge = challenge.Nonce
					if cold {
						input.Sources = planSources
						qualifiedInput, qualifiedCustody = retainQualified(input, false)
					}
					input.retainAnchor(t)
				}
				// Every challenge is answered by a new process. The qualified
				// anchor commits to the original plan and the SQL observation.
				selected := input
				if qualified {
					selected = qualifiedInput
					selected.Qualified = challenge.Qualified
				}
				selected.Challenge = challenge.Nonce
				before := len(nonces)
				sig = exchangePairedChallenge(t, ctx, selected, authority, refreshSigner, "answer")
				if cold {
					for pos, seen := range planNonces {
						if len(seen) != (i-5)*6*2 {
							t.Fatal("missing enrollment observations", i, pos, len(seen))
						}
					}
				}
				if len(nonces) != before+10 {
					t.Fatal("missing witnessed plan observations", i)
				}
				observation = selected.Expected
			} else {
				observation, sig, err = refresh.answer(ctx, s, NewStore(pool), authority, source, [32]byte(refreshKey), sign, challenge.Nonce)
			}
			if !probeOnly && i == total-1 {
				if err == nil || observation != (teardownproof.PairedRevalidation{}) || len(sig) != 0 || ctx.Err() != nil {
					t.Fatal("paired demotion failed to stop disclosure", err)
				}
			} else if err != nil || observation != refresh.expected || len(sig) != ed25519.SignatureSize {
				t.Fatal("paired refresh failed", i, err)
			}
			send(jointtest.PairedRefreshResponse{Observation: observation, Signature: sig})
		}
		if probeOnly {
			if len(seen) != 7 || len(nonces) != 5+2+6*4+10 || len(planNonces[0]) != 12 || len(planNonces[1]) != 12 {
				t.Fatal("incomplete cold probe disclosure", len(seen), len(nonces), len(planNonces[0]), len(planNonces[1]))
			}
			finishReview()
			// The short child ends on success. Revoke the administrator
			// here before exercising the same refusal paths as a full run.
			setAdmin(false)
		} else if cold {
			if len(directNonces) != 78 || len(planNonces[0]) != 144 || len(planNonces[1]) != 144 || len(serviceNonces) != 72 {
				t.Fatal("wrong cold enrollment counts", len(directNonces), len(planNonces[0]), len(planNonces[1]), len(serviceNonces))
			}
			t.Logf("independent cold plan enrollment first=144 second=144 service=72 for %s", t.Name())
		}
		if detachedWitness && !probeOnly {
			// Five for release, two for recovery, seven plain replies
			// and nine reopened plans. Cold adds three plan replies,
			// nine service walks and three service issuer exchanges.
			want := 5 + 2 + 7*4 + 9*10
			if cold {
				want += 3*10 + 9*4 + 3*10
				t.Logf("cold enrollment challenges direct=%d first=%d second=%d service=%d", len(directNonces), len(planNonces[0]), len(planNonces[1]), len(serviceNonces))
			}
			if len(nonces) != want {
				t.Fatalf("paired Linux review used %d witness processes, want %d", len(nonces), want)
			}
			t.Logf("paired Linux review used %d witness processes for %s", len(nonces), fixture)
		}
		// Even a fresh process given the unchanged plan must refuse
		// recovery after the administrator loses authority.
		rand.Read(input.Challenge[:])
		if seen[input.Challenge] || input.Challenge == [32]byte{} {
			t.Fatal("missing fresh demotion challenge")
		}
		seen[input.Challenge] = true
		exchangePairedChallenge(t, ctx, input, authority, refreshSigner, "demoted")
		// Probe the service issuer independently of the completed Linux
		// walks. Only the challenge and administrator membership change.
		servicePreApply := func(scenario string) []byte {
			t.Helper()
			selected := serviceInput
			rand.Read(selected.Challenge[:])
			if selected.Challenge == [32]byte{} || seen[selected.Challenge] {
				t.Fatal("missing fresh service pre-apply challenge")
			}
			seen[selected.Challenge] = true
			proof := exchangeForPurpose(t, ctx, selected, authority, refreshSigner, scenario, restartPreApply)
			if scenario == "answer" {
				review, err := selected.Expected.QualifiedPlanMessage(selected.Plan, *selected.Qualified, selected.Challenge)
				if err != nil || ed25519.Verify(refreshKey, review, proof) {
					t.Fatal("restored pre-apply proof accepted for review", err)
				}
			}
			return proof
		}
		if cold {
			challengeResponder(t, qualifiedInput, authority, refreshSigner, "demoted")
		}
		if cold && !probeOnly {
			challengeResponder(t, serviceInput, authority, refreshSigner, "demoted")
			serviceInput.custodian.reopened.check(t, 19, 37, 18)
			t.Log("both qualified plans refused after administrator demotion")
			before := len(nonces)
			if proof := servicePreApply("demoted"); proof != nil || len(nonces) != before || len(serviceNonces) != 74 {
				t.Fatal("demoted pre-apply did not stop at enrollment", len(nonces)-before, len(serviceNonces))
			}
			serviceInput.custodian.reopened.check(t, 20, 38, 18)
		}
		// Reuse every previously accepted plan field with a fresh challenge.
		// The issuer must check both administrators again before signing.
		probe := func(custody pairedPlanCustody, signer teardownReviewSigner, want bool) {
			t.Helper()
			var fresh [32]byte
			rand.Read(fresh[:])
			if fresh == [32]byte{} || seen[fresh] || reviewed == (teardownproof.PairedPlan{}) {
				t.Fatal("missing fresh plan challenge")
			}
			seen[fresh] = true
			before := len(directNonces)
			got, signature, failure := refresh.answerPlan(ctx, s, NewStore(pool), authority, source, [32]byte(refreshKey), signer, fresh, reviewed, custody)
			if want {
				if cold && len(directNonces) != before+8 {
					t.Fatal("missing direct enrollment observations", before, len(directNonces))
				}
				msg, err := refresh.expected.PlanMessage(reviewed, fresh)
				if err != nil || failure != nil || got != refresh.expected || !ed25519.Verify(refreshKey, msg, signature) {
					t.Fatal("plan control failed", err, failure)
				}
			} else if failure != ErrConflict || got != (teardownproof.PairedRevalidation{}) || signature != nil || ctx.Err() != nil {
				t.Fatal("unexpected response to refused plan", failure)
			}
		}
		readCommitment := custody.commitmentFor(lockedReview)
		if !cold || !detachedCold {
			probe(readCommitment, func(context.Context, []byte) ([]byte, error) {
				t.Fatal("demoted administrator reached plan signer")
				return nil, nil
			}, false)
		}
		setAdmin(true)
		if cold && !probeOnly {
			// Keep the plan and all retained files unchanged. A missing file
			// must not masquerade as an administrator refusal.
			before := len(nonces)
			challengeResponder(t, serviceInput, authority, refreshSigner, "answer")
			serviceInput.custodian.reopened.check(t, 26, 50, 24)
			if len(nonces) != before+10 {
				t.Fatal("missing restored service witness comparisons")
			}
			t.Log("service plan verified again after fixture administrator restoration")
			before = len(nonces)
			if proof := servicePreApply("answer"); len(proof) != ed25519.SignatureSize || len(nonces) != before+10 || len(serviceNonces) != 122 {
				t.Fatal("missing restored service pre-apply comparisons", len(nonces)-before, len(serviceNonces))
			}
			serviceInput.custodian.reopened.check(t, 32, 62, 30)
			t.Logf("service pre-apply refused after demotion and verified after restoration for %s", t.Name())
			// Verify the final export and reap the child before SQL-only faults.
			finishReview()
			if detachedCold {
				if len(nonces) != 241 {
					t.Fatal("unexpected detached issuer witness count", len(nonces))
				}
				if login != nil {
					t.Log("HTTPS export completed locked service comparison with 241 issuer and 122 service challenges")
				} else {
					t.Log("detached cold comparison completed with 122 service enrollment challenges after restoration")
				}
				return
			}
		}
		if cold && mode != jointQualifiedIssuer {
			if qualifiedInput.Sources[0] == nil || qualifiedInput.SelectorPath == "" || qualifiedInput.custodian == nil || !qualifiedInput.custodian.qualified || qualifiedInput.custodian.publication != nil || qualifiedInput.Enrollment != nil || qualifiedInput.Qualified == nil {
				t.Fatal("missing qualified supervisor evidence")
			}
			func() {
				if err := os.Rename(custody.Path, custody.Path+".held"); err != nil {
					t.Fatal(err)
				}
				defer func() {
					if err := os.Rename(custody.Path+".held", custody.Path); err != nil {
						t.Fatal(err)
					}
				}()
				challengeResponder(t, qualifiedInput, authority, refreshSigner, "missing original custody")
			}()
			// Only the supervisor can request the final comparison. Use
			// the same qualified files for the wrong-signature probe.
			probePurpose := func(candidate restartInput, scenario, purpose string) {
				t.Helper()
				rand.Read(candidate.Challenge[:])
				exchangeForPurpose(t, ctx, candidate, authority, refreshSigner, scenario, purpose)
			}
			probePurpose(input, "invalid purpose", restartPreApply)
			probePurpose(qualifiedInput, "invalid purpose", "")
			probePurpose(qualifiedInput, "invalid purpose", "unknown")
			probePurpose(qualifiedInput, "review signature", restartPreApply)
			t.Log("issuer refused unqualified or unknown purpose and a same-nonce review signature")
			changed := qualifiedInput
			changed.Qualified = nil
			challengeResponder(t, changed, authority, refreshSigner, "missing qualification")
			changed = qualifiedInput
			challengeResponder(t, changed, authority, refreshSigner, "wrong selector pin")
			challengeResponder(t, changed, authority, refreshSigner, "short pin")
			// A second publisher can create a locally valid selector with its own
			// digest. It cannot change the custodian's original commitment.
			raw, err := os.ReadFile(qualifiedInput.SelectorPath)
			if err != nil {
				t.Fatal(err)
			}
			substitute, err := decodeQualifiedIssuerSelector(raw, sha256.Sum256(raw))
			if err != nil {
				t.Fatal(err)
			}
			substitute.Enrollment.Certificate[0] ^= 1
			other, local, err := substitute.encode()
			if err != nil || local == sha256.Sum256(raw) {
				t.Fatal("invalid selector substitution")
			}
			changed.SelectorPath = publishRestartSelector(t, other)
			challengeResponder(t, changed, authority, refreshSigner, "republished selector")
			func() {
				defer disturbRestartRecord(t, qualifiedInput, "lost selector")()
				challengeResponder(t, qualifiedInput, authority, refreshSigner, "lost selector")
			}()
			changed = qualifiedInput
			changed.SelectorPath = ""
			challengeResponder(t, changed, authority, refreshSigner, "missing path")
			changed = qualifiedInput
			challengeResponder(t, changed, authority, refreshSigner, "missing pin")
			changed.SelectorPath = ""
			challengeResponder(t, changed, authority, refreshSigner, "missing enrollment")
			changed.Qualified = nil
			challengeResponder(t, changed, authority, refreshSigner, "missing both")
			changed = qualifiedInput
			stale := *changed.Qualified
			stale.Sequence++
			changed.Qualified = &stale
			challengeResponder(t, changed, authority, refreshSigner, "changed client")
			for _, scenario := range []string{"pre-sign reference", "pre-sign selector", "late selector", "late anchor", "late envelope", "late scope", "answer"} {
				before := [2]int{len(planNonces[0]), len(planNonces[1])}
				challengeResponder(t, qualifiedInput, authority, refreshSigner, scenario)
				if scenario == "answer" {
					for pos, seen := range planNonces {
						if len(seen) != before[pos]+12 {
							t.Fatal("missing final enrollment comparisons", pos, before[pos], len(seen))
						}
					}
					t.Logf("extended cold enrollment after fault probes first=%d second=%d", len(planNonces[0]), len(planNonces[1]))
				}
			}
		}
		// The remaining SQL probes use the retained commitments directly.
		// Reap both custodians while their two-minute process limit is
		// still live, even when the extended fixture runs for longer.
		if cold {
			input.custodian.finish()
			qualifiedInput.custodian.finish()
		}
		noSign := func(context.Context, []byte) ([]byte, error) {
			t.Fatal("missing or changed custody reached signer")
			return nil, nil
		}
		original, err := readCommitment(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if mode != jointQualifiedIssuer {
			probe(nil, noSign, false)
			probe(func(context.Context) ([32]byte, error) { return [32]byte{}, nil }, noSign, false)
			changed := original
			changed[0] ^= 1
			probe(func(context.Context) ([32]byte, error) { return changed, nil }, noSign, false)
			probe(func(context.Context) ([32]byte, error) { return original, ErrConflict }, noSign, false)
			wrong := custody
			wrong.Pin[0] ^= 1
			wrong.reload(t, ctx, false)
			probe(wrong.commitmentFor(lockedReview), noSign, false)
			wrong = custody
			wrong.Observation.Snapshot++
			probe(wrong.commitmentFor(lockedReview), noSign, false)
			ref, err := custody.reference()
			if err != nil {
				t.Fatal(err)
			}
			originalRef, err := custody.Observation.ReferenceMessage(ref)
			if err != nil {
				t.Fatal(err)
			}
			writeRef := func(raw []byte) {
				t.Helper()
				if err := os.WriteFile(custody.Reference, raw, 0600); err != nil {
					t.Fatal(err)
				}
			}
			// Even a self-consistent substitute reference must agree with
			// both the independent witness pin and the signed envelope.
			for _, field := range []string{"key", "digest", "inode"} {
				changedRef := ref
				switch field {
				case "key":
					changedRef.Key[0] ^= 1
				case "digest":
					changedRef.Digest[0] ^= 1
				case "inode":
					changedRef.Inode ^= 2
				}
				raw, err := custody.Observation.ReferenceMessage(changedRef)
				if err != nil {
					t.Fatal(err)
				}
				writeRef(raw)
				custody.reload(t, ctx, false)
				probe(readCommitment, noSign, false)
				wrong = custody
				wrong.Pin = sha256.Sum256(raw)
				probe(wrong.commitmentFor(lockedReview), noSign, false)
			}
			writeRef(originalRef[:len(originalRef)-1])
			custody.reload(t, ctx, false)
			probe(readCommitment, noSign, false)
			writeRef(originalRef)
			probe(readCommitment, sign, true)
			// Change only the read following each witnessed SQL scan. The first
			// refusal must precede signing. The second must discard the signature.
			for _, tc := range []struct{ read, signs int }{{2, 0}, {4, 1}} {
				reads, signs := 0, 0
				probe(func(ctx context.Context) ([32]byte, error) {
					pin, err := readCommitment(ctx)
					reads++
					if reads == tc.read {
						pin[0] ^= 1
					}
					return pin, err
				}, func(ctx context.Context, b []byte) ([]byte, error) {
					signs++
					return sign(ctx, b)
				}, false)
				if reads != tc.read || signs != tc.signs {
					t.Fatalf("custody drift at read %d: %d reads and %d signatures", tc.read, reads, signs)
				}
			}
			// Keep custody valid but change one input before signing (2)
			// or returning the signed response (4).
			changes := []string{"installation", "administrator"}
			if cold {
				changes = append(changes, "ticket")
			}
			changeTicket := func(from, to []byte) {
				t.Helper()
				result, err := db.ExecContext(ctx, "UPDATE enrollment_tickets SET certificate_der=$3 WHERE id=$1 AND consumed_at IS NOT NULL AND certificate_der=$2", enrolled.pin.TicketID, from, to)
				if err != nil {
					t.Fatal(err)
				}
				if n, err := result.RowsAffected(); err != nil || n != 1 {
					t.Fatal("expected one consumed ticket transition", err)
				}
			}
			for _, change := range changes {
				for _, tc := range []struct{ read, signs int }{{2, 0}, {4, 1}} {
					var fresh [32]byte
					rand.Read(fresh[:])
					if fresh == [32]byte{} || seen[fresh] {
						t.Fatal("missing fresh plan challenge")
					}
					seen[fresh] = true
					reads, signs := 0, 0
					drift := func(ctx context.Context) ([32]byte, error) {
						pin, err := readCommitment(ctx)
						reads++
						if reads == tc.read {
							if err != nil || pin != original {
								t.Fatal("expected original custody before drift", err)
							}
							if change == "installation" {
								scope.Installation.DataIdentity[0] ^= 1
							} else if change == "ticket" {
								changeTicket(cert.Raw, []byte("changed"))
							} else {
								setAdmin(false)
							}
						}
						return pin, err
					}
					countSign := func(ctx context.Context, b []byte) ([]byte, error) {
						signs++
						return sign(ctx, b)
					}
					got, sig, failure := refresh.answerPlan(ctx, s, NewStore(pool), authority, source, [32]byte(refreshKey), countSign, fresh, reviewed, drift)
					if reads >= tc.read {
						if change == "installation" {
							scope.Installation = installation
						} else if change == "ticket" {
							changeTicket([]byte("changed"), cert.Raw)
						} else {
							setAdmin(true)
						}
					}
					if reads != tc.read || signs != tc.signs || failure != ErrConflict || got != (teardownproof.PairedRevalidation{}) || sig != nil || ctx.Err() != nil {
						t.Errorf("%s drift at custody read %d: %d reads, %d signatures, error %v, response returned %t", change, tc.read, reads, signs, failure, sig != nil)
					}
					probe(readCommitment, sign, true)
				}
			}
			// Corrupt the signed commitment in place, then lose the signature
			// during signing. Only the original complete record may recover.
			envelope, err := os.ReadFile(custody.Path)
			if err != nil || len(envelope) != jointCustodySize {
				t.Fatal("custody fixture", err)
			}
			overwrite := func(data []byte) {
				t.Helper()
				if err := os.WriteFile(custody.Path, data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			// Neither a missing file nor a byte-identical copy at the same
			// path can stand in for the writer's original file.
			aside := custody.Path + ".original"
			if err := os.Rename(custody.Path, aside); err != nil {
				t.Fatal(err)
			}
			probe(readCommitment, noSign, false)
			overwrite(envelope)
			custody.reload(t, ctx, false)
			probe(readCommitment, noSign, false)
			if err := os.Rename(aside, custody.Path); err != nil {
				t.Fatal(err)
			}
			probe(readCommitment, sign, true)
			corrupt := bytes.Clone(envelope)
			corrupt[jointCustodyBody-ed25519.PublicKeySize-1] ^= 1
			overwrite(corrupt)
			probe(readCommitment, noSign, false)
			overwrite(envelope)
			truncated := false
			probe(readCommitment, func(ctx context.Context, b []byte) ([]byte, error) {
				overwrite(envelope[:jointCustodyBody])
				truncated = true
				return sign(ctx, b)
			}, false)
			if !truncated {
				t.Fatal("missed custody change during signing")
			}
			overwrite(envelope)
			probe(readCommitment, sign, true)
			// Change the same fixture role while the external signer holds the message.
			calls := 0
			probe(readCommitment, func(ctx context.Context, b []byte) ([]byte, error) {
				calls++
				setAdmin(false)
				return sign(ctx, b)
			}, false)
			if calls != 1 {
				t.Fatal("missed administrator transition during signing")
			}
			setAdmin(true)
			probe(readCommitment, sign, true)
		}
		if !cold {
			// The extended custody and drift checks add 100 challenges.
			if len(nonces) != 225 {
				t.Fatal("incomplete paired custody checks", len(nonces))
			}
			t.Logf("paired custody checks used %d witness processes for %s", len(nonces), fixture)
		}
		if cold && mode != jointSelectorCustody {
			// The independent issuer probes reuse the reviewed SQL observation.
			directTotal := len(directNonces)
			if !probeOnly && directTotal != 202 || len(qualifiedNonces) != 0 {
				t.Fatal("wrong enrollment witness phase", directTotal, len(qualifiedNonces))
			}
			client := *review.Qualified
			check := func(signer teardownReviewSigner, legacy, want bool) {
				t.Helper()
				retained, err := refresh.expected.QualifiedPlanCommitment(reviewed, client)
				if err != nil {
					t.Fatal(err)
				}
				if legacy {
					retained = original
				}
				var fresh [32]byte
				rand.Read(fresh[:])
				if seen[fresh] || fresh == [32]byte{} {
					t.Fatal("reused qualified challenge")
				}
				seen[fresh] = true
				before := len(qualifiedNonces)
				got, sig, err := refresh.answerQualifiedPlan(ctx, s, NewStore(pool), authority, qualifiedSource, [32]byte(refreshKey), signer, fresh, reviewed,
					func(context.Context) ([32]byte, error) { return retained, nil }, qualifiedPlanReview{pin: enrolled.pin, client: client})
				if !want {
					if err != ErrConflict || sig != nil || got != (teardownproof.PairedRevalidation{}) || ctx.Err() != nil {
						t.Fatal("expected qualified refusal", err)
					}
					return
				}
				if len(qualifiedNonces) != before+8 {
					t.Fatal("missing qualified plan enrollment comparisons", before, len(qualifiedNonces))
				}
				msg, e := refresh.expected.QualifiedPlanMessage(reviewed, client, fresh)
				if err != nil || e != nil || got != refresh.expected || !ed25519.Verify(refreshKey, msg, sig) {
					t.Fatal("qualified plan response", err, e)
				}
			}
			check(noSign, true, false)
			check(sign, false, true)
			// Keep the administrator role intact so only account status changes.
			setDisabled := func(actor string, disabled bool) {
				t.Helper()
				result, err := db.ExecContext(ctx, `UPDATE auth_users
SET disabled_at=CASE WHEN $2::boolean THEN now() ELSE NULL END
WHERE id=$1 AND platform_admin AND (disabled_at IS NULL)=$2`, actor, disabled)
				if err != nil {
					t.Fatal(err)
				}
				if n, err := result.RowsAffected(); err != nil || n != 1 {
					t.Fatal("expected one administrator account status transition", err)
				}
			}
			// Even a valid plan signature over this precise nonce must
			// fail the issuer's pre-apply check. A previous pre-apply
			// signature must fail the next challenge for the same record.
			var priorSignature []byte
			for _, tc := range []struct {
				name, disable string
				before        bool
			}{
				{name: "current"}, {name: "plan"}, {name: "replay"}, {name: "actor"}, {name: "second admin"},
				{name: "actor disabled before request", disable: pins.Scope.Actor, before: true},
				{name: "second admin disabled before request", disable: pins.SecondAdmin, before: true},
				{name: "actor disabled during signing", disable: pins.Scope.Actor},
				{name: "second admin disabled during signing", disable: pins.SecondAdmin},
				{name: "restored"},
			} {
				scenario := tc.name
				var nonce [32]byte
				rand.Read(nonce[:])
				if seen[nonce] || nonce == [32]byte{} {
					t.Fatal("reused pre-apply challenge")
				}
				seen[nonce] = true
				expected, err := refresh.expected.QualifiedPreApplyMessage(reviewed, client, nonce)
				if err != nil {
					t.Fatal(err)
				}
				calls, wantCalls := 0, 1
				if tc.before {
					setDisabled(tc.disable, true)
					wantCalls = 0
				}
				var revoked string
				signer := func(step context.Context, msg []byte) ([]byte, error) {
					calls++
					if !bytes.Equal(msg, expected) {
						t.Fatal("wrong pre-apply message")
					}
					if tc.disable != "" && !tc.before {
						setDisabled(tc.disable, true)
					}
					switch scenario {
					case "plan":
						other, err := refresh.expected.QualifiedPlanMessage(reviewed, client, nonce)
						if err != nil {
							t.Fatal(err)
						}
						return sign(step, other)
					case "replay":
						return priorSignature, nil
					case "actor", "second admin":
						revoked = pins.SecondAdmin
						if scenario == "actor" {
							revoked = pins.Scope.Actor
						}
						setRole(revoked, false)
					}
					return sign(step, msg)
				}
				before := len(qualifiedNonces)
				got, sig, err := refresh.answerQualifiedPreApply(ctx, s, NewStore(pool), authority, qualifiedSource, [32]byte(refreshKey), signer,
					nonce, reviewed, qualifiedCustody, qualifiedPlanReview{pin: enrolled.pin, client: client})
				if tc.disable != "" {
					setDisabled(tc.disable, false)
				}
				if calls != wantCalls || ctx.Err() != nil {
					t.Fatal("unexpected pre-apply signer calls", scenario, calls, wantCalls, err)
				}
				if revoked != "" {
					setRole(revoked, true)
				}
				if scenario == "current" || scenario == "restored" {
					if len(qualifiedNonces) != before+8 {
						t.Fatal("missing qualified pre-apply enrollment comparisons", before, len(qualifiedNonces))
					}
					if err != nil || got != refresh.expected || !ed25519.Verify(refreshKey, expected, sig) {
						t.Fatal("missing pre-apply control", scenario, err)
					}
					priorSignature = bytes.Clone(sig)
				} else if err != ErrConflict || sig != nil || got != (teardownproof.PairedRevalidation{}) {
					t.Fatal("unexpected pre-apply response", scenario, err)
				}
			}
			t.Log("pre-apply issuer refused plan signatures, replay and loss of either administrator during signing")
			t.Log("pre-apply issuer refused either disabled administrator before request and during signing")
			var advanced int64
			check(func(step context.Context, msg []byte) ([]byte, error) {
				n, err := enrolled.nodes.Heartbeat(step, cert, client.Sequence+1, savedQualification.heartbeat.Capabilities)
				if err != nil || n.Sequence != 3 || n.ID != client.NodeID {
					t.Fatal("heartbeat during signing", err)
				}
				advanced = n.Sequence
				return sign(step, msg)
			}, false, false)
			if advanced == 0 {
				t.Fatal("signer did not advance heartbeat")
			}
			check(noSign, false, false)
			client.Sequence = advanced
			check(sign, false, true)
			if directTotal != len(directNonces) || len(qualifiedNonces) != 64 || !probeOnly &&
				(len(serviceNonces) != 122 || len(planNonces[0]) != 228 || len(planNonces[1]) != 226) {
				t.Fatal("wrong final enrollment counts", len(directNonces), len(qualifiedNonces), len(serviceNonces), len(planNonces[0]), len(planNonces[1]))
			}
			if !probeOnly {
				t.Logf("extended enrollment witnesses direct=%d qualified=%d", directTotal, len(qualifiedNonces))
			}
			t.Log("heartbeat change withheld the signed response until a fresh sequence review")
		}
		if probeOnly {
			// Each fault sequence has its own disclosure. Count every key
			// separately so a missing observer cannot hide in the aggregate.
			type witnesses struct{ issuer, direct, first, second, qualified int }
			want := witnesses{239, 162, 96, 94, 0}
			if mode == jointQualifiedIssuer {
				want = witnesses{105, 38, 14, 12, 64}
			}
			got := witnesses{len(nonces), len(directNonces), len(planNonces[0]), len(planNonces[1]), len(qualifiedNonces)}
			if got != want || got.issuer > 256 || len(serviceNonces) != 0 {
				t.Fatal("unexpected cold probe witness counts", got, want, len(serviceNonces))
			}
			if login != nil {
				t.Log("qualified pre-apply verified after authenticated HTTPS approvals")
			}
			t.Logf("cold probe witnesses issuer=%d direct=%d first=%d second=%d qualified=%d for %s", len(nonces), len(directNonces), len(planNonces[0]), len(planNonces[1]), len(qualifiedNonces), t.Name())
			return
		}
	} else {
		var baseline jointtest.OrdinaryBaseline
		receive(&baseline)
		set, _ := fixtureAssignment(scope, first)
		set.Owners[0].HeadOperationID = head.OperationID
		set.Owners[0].CommandSHA256 = head.SHA256()
		inspectExportWithWitness(t, db, pool, s, ctx, scope, key, set, func(signed teardownproof.SignedReview, p InventoryTestProjection) {
			if mixedAssignment {
				// Only the final standalone create requires an assignment.
				// The cold source and fork must match the paired journals.
				if len(pairs) != 1 || p.Evidence == nil || p.Evidence.Paired == nil || len(p.Evidence.Owners) != 3 ||
					len(p.Evidence.ordinary) != 1 || p.Evidence.ordinary[0] != set.Owners[0] {
					t.Fatal("expected a cold pair and one independent assignment")
				}
				checkJointPairClaims(t, scope, signed.Body, pairs, want)
			} else if p.Evidence == nil || p.Evidence.Paired != nil || len(p.Evidence.Owners) != 1 || p.Evidence.Owners[0] != want {
				t.Fatal("expected the original owner and exact final Linux receipts")
			}
			exportSHA = p.ExportSHA256
			send(jointtest.Review{Revalidation: p.Revalidation, Signed: signed, Actor: scope.Actor, Challenge: scope.Challenge, ExportSHA256: p.ExportSHA256, Snapshot: scope.Snapshot, Key: scope.Key, Head: p.Head, Witness: p.Authority.Witness})
			// Each locked observation refreshes the database before fetching
			// the assignment witness. Exercise success, a stale witness,
			// a forged terminal and changed authority between walks.
			if !bytes.Equal(p.RevalidationKey, refreshKey) {
				t.Fatal("wrong refresh signer")
			}
			seen := map[[32]byte]bool{}
			// Fix custody before receiving any plan challenges. The child
			// supplied only the local baseline before this export was signed.
			checkpoint, err := json.Marshal(p.Head)
			if err != nil {
				t.Fatal(err)
			}
			retained := teardownproof.AssignmentPlan{
				Plan: baseline.Plan, Request: baseline.Request, Graph: baseline.Graph,
				PlanFile: installation.PlanFile, Intent: installation.Intent, Complete: installation.Complete, DataIdentity: installation.DataIdentity,
				Signature: sha256.Sum256(signed.Signature), ResponseKey: [32]byte(refreshKey), Checkpoint: sha256.Sum256(checkpoint),
			}
			pin, err := p.Revalidation.PlanCommitment(retained)
			if err != nil || pin == [32]byte{} {
				t.Fatal("missing ordinary plan pin", err)
			}
			record, err := p.Revalidation.EncodeAssignmentRecord(retained)
			if err != nil {
				t.Fatal(err)
			}
			issuer, anchor, err := p.retainIssuer(retained)
			p.retainIssuer = nil
			if err != nil || len(issuer) == 0 || anchor.Expected != p.Revalidation ||
				anchor.RecordSHA256 != sha256.Sum256(issuer) || anchor.PlanSHA256 != sha256.Sum256(record) {
				t.Fatal("unexpected ordinary issuer evidence", err)
			}
			recordPin := sha256.Sum256(record)
			encoded, anchorPin, err := anchor.encode()
			if err != nil || anchorPin != sha256.Sum256(encoded) {
				t.Fatal("invalid assignment anchor", err)
			}
			clear(encoded)
			clear(issuer)
			clear(record)
			paths := freshAssignmentPaths(t)
			published, err := p.publishIssuer(ctx, retained, paths)
			p.publishIssuer = nil
			if err != nil || published != anchorPin {
				t.Fatal("assignment publication failed", err)
			}
			anchorPath, issuerPath, planPath := paths.Anchor, paths.Issuer, paths.Plan
			// R refreshes, W asks for the witness, P binds a refresh
			// to the retained plan, and C checks the completed comparison.
			const comparisons = "RWRWRWC" + "PWPWPWC"
			// One more signed response races a byte-identical record replacement.
			// A requests a fresh pre-apply observation under caller-held DATA.
			const success = comparisons + "AWAWAWC"
			// Seven challenges release the export. Each of three walks
			// needs four issuer challenges for a refresh or eight for a
			// reopened plan, plus one direct challenge from Linux.
			const refreshed = 7 + 3*(4+1)
			const reviewed = refreshed + 3*(8+1)
			const preApply = reviewed + 3*(8+1)
			milestones := map[int]int{len("RWRWRWC") - 1: refreshed, len(comparisons) - 1: reviewed, len(success) - 1: preApply}
			sequence := success + "P" + "RWRWRW" + "R" + "RW" + "RWR"
			if mixedAssignment {
				// Reopen custody and revoke the second administrator after
				// the first successful pre-apply walk of the next comparison.
				sequence = success + "AWA"
			}
			for i, kind := range sequence {
				switch kind {
				case 'C':
					var got [32]byte
					receive(&got)
					if got != pin {
						t.Fatal("wrong ordinary commitment", i)
					}
					if p.witnessProcesses == nil {
						t.Fatal("joint review requires detached signing")
					}
					if got := p.witnessProcesses(); got != milestones[i] {
						t.Fatalf("joint step %d: got %d witness processes, want %d", i, got, milestones[i])
					}
					if i == len(success)-1 {
						t.Logf("joint assignment verified %d witness processes through pre-apply mixed=%t restart=%t", p.witnessProcesses(), mixedAssignment, starts[0].Restart)
					}
					if i == len("RWRWRWC")-1 {
						send(recordPin)
					}
					if !mixedAssignment && i == len(success)-1 {
						t.Logf("ordinary pre-apply verified three fresh responses under caller-held DATA restart=%t", starts[0].Restart)
					}
					if !mixedAssignment && i == len(comparisons)-1 {
						t.Logf("ordinary plan confirmed under a second DATA lock with three fresh signed challenges restart=%t", starts[0].Restart)
					}
					continue
				case 'P', 'A':
					var request jointtest.OrdinaryChallenge
					receive(&request)
					if request.Nonce == [32]byte{} || seen[request.Nonce] || request.Plan != retained {
						t.Fatal("unexpected ordinary plan challenge", i)
					}
					seen[request.Nonce] = true
					revoke := mixedAssignment && i == len(sequence)-1
					if revoke {
						result, err := db.ExecContext(ctx, "UPDATE auth_users SET platform_admin=false WHERE id=$1 AND platform_admin", p.Revalidation.SecondAdmin)
						if err != nil {
							t.Fatal(err)
						}
						if n, err := result.RowsAffected(); err != nil || n != 1 {
							t.Fatal("expected one administrator demotion", n, err)
						}
					}
					observation, sig, err := p.revalidateReopenedPlan(ctx, request.Nonce, request.Plan, anchorPin, anchorPath, issuerPath, planPath, kind == 'A')
					if revoke {
						if err != ErrConflict || observation != (teardownproof.Revalidation{}) || sig != nil || ctx.Err() != nil {
							t.Fatal("demotion did not stop mixed pre-apply disclosure", err)
						}
						send(jointtest.RefreshResponse{})
						continue
					}
					msg, messageErr := p.Revalidation.PlanMessage(retained, request.Nonce)
					if kind == 'A' {
						if messageErr != nil || ed25519.Verify(refreshKey, msg, sig) {
							t.Fatal("ordinary review signature reused before apply")
						}
						msg, messageErr = p.Revalidation.PreApplyMessage(retained, request.Nonce)
					}
					if err != nil || messageErr != nil || observation != p.Revalidation || !ed25519.Verify(refreshKey, msg, sig) {
						t.Fatal("held plan refresh failed", i, err, messageErr)
					}
					send(jointtest.RefreshResponse{Observation: observation, Signature: sig})
					continue
				}
				var challenge jointtest.Challenge
				receive(&challenge)
				if !challenge.MatchesPurpose("") || challenge.Plan != nil || challenge.Refresh != (kind == 'R') || challenge.Nonce == [32]byte{} || seen[challenge.Nonce] {
					t.Fatal("unexpected challenge", i)
				}
				seen[challenge.Nonce] = true
				if challenge.Refresh {
					revoke := i == len(sequence)-1
					if revoke {
						query, target := "UPDATE auth_users SET platform_admin=false WHERE id=$1 AND platform_admin", p.Revalidation.SecondAdmin
						if starts[0].Restart {
							query, target = "UPDATE machine_reservations SET released_at=NULL WHERE machine_id=$1 AND released_at IS NOT NULL", first.MachineID
						}
						result, err := db.ExecContext(ctx, query, target)
						if err != nil {
							t.Fatal(err)
						}
						if n, err := result.RowsAffected(); err != nil || n != 1 {
							t.Fatal("expected one authority change", n, err)
						}
					}
					observation, sig, err := p.Revalidate(ctx, challenge.Nonce)
					if revoke {
						if err == nil || observation != (teardownproof.Revalidation{}) || len(sig) != 0 || ctx.Err() != nil {
							t.Fatal("authority change failed to stop disclosure", err)
						}
					} else if err != nil || observation != p.Revalidation || len(sig) != ed25519.SignatureSize {
						t.Fatal("refresh failed", i, err)
					}
					send(jointtest.RefreshResponse{Observation: observation, Signature: sig})
					continue
				}
				tip, sig, err := p.Authority.Fetch(ctx, head.NodeID, challenge.Nonce)
				if err != nil || tip != p.Head.Anchor {
					t.Fatal("witness mismatch", err)
				}
				send(jointtest.Response{Tip: tip, Signature: sig})
			}
		}, true, refreshSigner)
	}
	if !cold {
		finishReview()
	}
	if mixedAssignment {
		t.Log("mixed assignment pre-apply verified three fresh responses and refused second administrator demotion under caller-held DATA")
	}
}

func openJointFixture(t *testing.T, child, fixture string, refreshKey ed25519.PublicKey, args ...string) (send, receive func(any), finish func()) {
	send, receive, finish, _ = openJointFixturePipes(t, child, fixture, refreshKey, args...)
	return
}

func openJointFixturePipes(t *testing.T, child, fixture string, refreshKey ed25519.PublicKey, args ...string) (send, receive func(any), finish func(), boundPipes func(context.Context) func()) {
	t.Helper()
	// Testing cancels t.Context before cleanup. Allow EOF cleanup below
	// to run first while keeping an independent deadline on the child.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), 2*time.Minute)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, child, args...)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"), "SHAPEBOX_TEST_ISOLATED_TEARDOWN=1"}
	cmd.Env = append(cmd.Env, fmt.Sprintf("SHAPEBOX_TEST_REFRESH_KEY=%x", refreshKey))
	cmd.WaitDelay = 5 * time.Second
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	boundPipes = func(step context.Context) func() {
		t.Helper()
		outer, _ := ctx.Deadline()
		end, ok := step.Deadline()
		if !ok || step.Err() != nil {
			t.Fatal("unbounded supervised pipe exchange")
		}
		if outer.Before(end) {
			end = outer
		}
		reader, rok := stdout.(*os.File)
		writer, wok := stdin.(*os.File)
		set := func(deadline time.Time) {
			t.Helper()
			if !rok || !wok || reader.SetReadDeadline(deadline) != nil || writer.SetWriteDeadline(deadline) != nil {
				t.Fatal("cannot bound supervised pipes")
			}
		}
		set(end)
		return func() { set(outer) }
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// On early failure let the Linux child observe EOF and run its
		// cleanup before terminating a stuck wrapper.
		stdin.Close()
		if cmd.ProcessState == nil {
			force := time.AfterFunc(5*time.Second, cancel)
			defer force.Stop()
			cmd.Wait()
		}
	})
	stopIO := context.AfterFunc(ctx, func() {
		stdin.Close()
		stdout.Close()
	})
	t.Cleanup(func() { stopIO() })
	passed := false
	const maxMessage = 1 << 20
	output := &io.LimitedReader{R: stdout, N: 4 << 20}
	lines := bufio.NewScanner(output)
	lines.Buffer(nil, maxMessage)
	next := func() []byte {
		t.Helper()
		for lines.Scan() {
			if raw, ok := bytes.CutPrefix(lines.Bytes(), []byte(jointtest.Prefix)); ok {
				return raw
			}
			if strings.HasPrefix(lines.Text(), "--- PASS: "+fixture+" (") {
				passed = true
			}
			t.Log(lines.Text())
		}
		if lines.Err() != nil || output.N == 0 {
			t.Fatal("inventory fixture output limit or read error", lines.Err())
		}
		return nil
	}
	receive = func(dst any) {
		t.Helper()
		raw := next()
		if raw == nil {
			t.Fatalf("fixture ended before %T", dst)
		}
		if err := decodeStrictJSON(raw, dst); err != nil {
			t.Fatalf("fixture %T: %v", dst, err)
		}
		if frame, ok := dst.(*jointtest.ServiceFrame); ok {
			canonical, err := json.Marshal(frame)
			if err != nil || !bytes.Equal(canonical, raw) {
				t.Fatal("noncanonical service frame")
			}
		}
	}
	send = func(msg any) {
		t.Helper()
		raw, err := json.Marshal(msg)
		if err != nil || len(raw) >= maxMessage {
			t.Fatalf("cannot encode %T: %v", msg, err)
		}
		if _, err = stdin.Write(append(raw, '\n')); err != nil {
			t.Fatal(err)
		}
	}

	finish = func() {
		t.Helper()
		if err = stdin.Close(); err != nil {
			t.Fatal(err)
		}
		if next() != nil {
			t.Fatal("unexpected extra inventory message")
		}
		if err = cmd.Wait(); err != nil || !passed {
			t.Fatal("Linux inventory fixture did not pass", err)
		}
	}
	return
}

// Use the child's unmodified qualification and matching artifact policy.
// Admission, delivery and authorization determine the journal identity.
func jointInventoryNode(t *testing.T, ctx context.Context, s *Store, db *sql.DB, q jointtest.Qualification) (Template, *x509.Certificate) {
	t.Helper()
	r := q.Receipt
	shape := runtimeprofile.Legacy()
	if r.HostGeneration.RuntimeProfile == nil || *r.HostGeneration.RuntimeProfile != shape {
		t.Fatal("expected explicit legacy runtime")
	}
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(raw))
	requalify(t, ctx, db, q.NodeID, qualificationtest.Requalification{ID: r.OperationID, Generation: "$2", Receipt: "$3::jsonb", ReceiptSHA256: "$4", Args: []any{r.GenerationSHA256, string(raw), digest}})
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE nodes SET reported_generation=$1, capabilities=jsonb_build_object(
		'runtime_profiles_generation_sha256',$1::text,'runtime_profiles',jsonb_build_array($3::text)) WHERE id=$2`, r.GenerationSHA256, q.NodeID, shape.SHA256())
	envelope := r.HostGeneration.ResourceEnvelope
	if envelope == nil {
		t.Fatal("missing resource envelope")
	}
	// The warm restore holds both machine reservations (2 x 768 MiB),
	// the checkpoint (1728 MiB), and the independent snapshot together.
	pin := envelope.PolicySHA256()
	if err := s.ConfigureCapacity(ctx, "admin", q.NodeID, Capacity{VCPUs: 2, MemoryMiB: 1536, DiskMiB: envelope.Fleet.DiskMiB, ResourcePolicySHA256: &pin}); err != nil {
		t.Fatal("configure capacity", err)
	}
	manifest, err := json.Marshal(r.HostGeneration.Artifacts)
	if err != nil {
		t.Fatal(err)
	}
	policy := strings.Repeat("b", 32)
	exec(`INSERT INTO node_artifact_policies(id,issuer_user_id,request_key,pool,manifest,manifest_sha256) VALUES($1,'admin',$1,'lab',$2,$3)`, policy, string(manifest), fmt.Sprintf("%x", sha256.Sum256(manifest)))
	exec("INSERT INTO projects(id,name) VALUES($1,'Teardown')", execProject)
	exec("INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,'operator','operator')", execProject)
	if err := s.ConfigureQuota(ctx, "admin", execProject, Quota{Pool: "lab", Machines: 2, VCPUs: 4, MemoryMiB: 4096, DiskMiB: 4096}); err != nil {
		t.Fatal(err)
	}
	template := admissionTemplate(t, s, ctx, policy, TemplateSpec{Name: "minimal", Pool: "lab", ArtifactPolicyID: policy, RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256(), VCPUs: 1, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512})
	cert := deliveryCert(t, db, ctx, q.NodeID)
	return template, cert
}

// Only the enrolled cold pair drives first delivery through the Linux
// client. Other histories keep their direct SQL fixture.
type jointCommandClient struct {
	certificate   [32]byte
	send, receive func(any)
}

func (client *jointCommandClient) expect(t *testing.T, action, operation, digest string) {
	t.Helper()
	var got jointtest.CommandRequest
	client.receive(&got)
	if got != (jointtest.CommandRequest{Action: action, Certificate: client.certificate, OperationID: operation, CommandSHA256: digest}) {
		t.Fatal("unexpected command request or enrolled peer", action)
	}
}

func jointInventoryCreate(t *testing.T, ctx context.Context, s *Store, cert *x509.Certificate, q jointtest.Qualification, templateID, key string, client *jointCommandClient) Command {
	t.Helper()
	m, replay, err := s.Create(ctx, "operator", execProject, key, templateID)
	if err != nil || replay {
		t.Fatal("create", err)
	}
	if client != nil {
		if client.certificate != sha256.Sum256(cert.Raw) {
			t.Fatal("command peer differs from the enrolled certificate")
		}
		client.expect(t, "next", "", "")
	}
	c, err := s.NextCommand(ctx, cert)
	if err != nil || c == nil || c.MachineID != m.ID || c.OperationID != m.CurrentOperationID || c.NodeID != q.NodeID || c.NodeGeneration != q.Receipt.GenerationSHA256 {
		t.Fatal("delivery", err)
	}
	type delivery struct {
		Command *Command `json:"command"`
	}
	digest := c.SHA256()
	if client != nil {
		client.send(delivery{Command: c})
		client.expect(t, "ack", c.OperationID, digest)
	}
	receipt, err := s.AckCommand(ctx, cert, c.OperationID, digest)
	if err != nil {
		t.Fatal(err)
	}
	if client != nil {
		if receipt.OperationID != c.OperationID || receipt.CommandSHA256 != digest || receipt.AssignmentID != c.AssignmentID ||
			receipt.NodeID != q.NodeID || receipt.Scope != "assignment_received" || receipt.Executed || receipt.ReceivedAt.IsZero() {
			t.Fatal("command receipt differs from delivered assignment")
		}
		client.send(receipt)
		// Check before start authorization so only the committed receipt
		// suppresses delivery when the Linux client reopens its state.
		client.expect(t, "reopen", "", "")
		next, err := s.NextCommand(ctx, cert)
		if err != nil || next != nil {
			t.Fatal("expected empty delivery after command receipt", err)
		}
		client.send(delivery{Command: next})
		client.expect(t, "done", c.OperationID, digest)
		t.Log("enrolled client reopened with the matching receipt and no redelivery")
	}
	if _, err = s.AuthorizeStart(ctx, cert, c.OperationID, c.SHA256()); err != nil {
		t.Fatal("authorize start", err)
	}
	return *c
}

func waitForLinuxTime(t *testing.T, ctx context.Context, state string, at time.Time) {
	t.Helper()
	if delay := time.Until(at); delay > 0 {
		if delay > 5*time.Second {
			t.Fatalf("Linux %s clock leads by %v", state, delay)
		}
		t.Logf("waiting %v for Linux %s timestamp", delay, state)
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
}

func freshAssignmentPaths(t *testing.T) assignmentIssuerPaths {
	t.Helper()
	path := func(name string) string {
		t.Helper()
		dir, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
		return filepath.Join(dir, name)
	}
	return assignmentIssuerPaths{Issuer: path("issuer"), Plan: path("plan"), Anchor: path("anchor")}
}
