//go:build integration

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

// Only synthetic data and disposable non-superuser logins cross the
// private fixture pipe. The parent keeps the response key. A separate process signs witness replies.
type restartInput struct {
	supervised                                   *serviceReviewBinding
	SelectorPath                                 string
	Enrollment                                   *teardownEnrollmentPin
	Qualified                                    *teardownproof.QualifiedClient
	custodian                                    *restartCustodian
	AnchorPath                                   string
	AnchorPin                                    [32]byte
	OwnerURL, ReaderURL, Owner, Reader, Database string
	Scope                                        teardownReviewScope
	Sources                                      [2]teardownReviewSource
	Pins                                         teardownExportPins
	RecordPath                                   string
	RecordPin, LockedReview                      [32]byte
	Expected                                     teardownproof.PairedRevalidation
	Plan                                         teardownproof.PairedPlan
	Custody                                      jointCustody
	Witness, ResponseKey, Challenge              [32]byte
}

// The supervisor locates the file. The custodian or operator writes its expected
// digest to the separate pipe. Legacy reviews still use inline trust.
type restartSelector struct {
	Supervised *[32]byte
	Qualified  *teardownproof.PairedChallenge
	Purpose    string
	Trust      restartTrust
	Path       string
}

// The request supplies neither the trust selector nor the retained digest.
type restartWire struct {
	QualifiedRequest                             []byte
	OwnerURL, ReaderURL, Owner, Reader, Database string
	RecordPath, Reference, Envelope, AnchorPath  string
	Challenge                                    [32]byte
	Plan                                         teardownproof.PairedPlan
}

func (in *restartInput) saveAnchor(t *testing.T) pairedIssuerAnchor {
	t.Helper()
	a := pairedIssuerAnchor{Pins: in.Pins, Expected: in.Expected, RecordPin: in.RecordPin, ReferencePin: in.Custody.Pin, LockedReview: in.LockedReview, Witness: in.Witness, ResponseKey: in.ResponseKey}
	raw, pin, err := a.encode()
	if err != nil {
		t.Fatal("encoding issuer anchor", err)
	}
	in.AnchorPath, in.AnchorPin = saveRestartRecord(t, raw), pin
	return a
}

func (in *restartInput) retainAnchor(t *testing.T) {
	t.Helper()
	in.custodian = startRestartCustodian(t, in.saveAnchor(t), in.Enrollment)
	if in.Enrollment != nil {
		in.SelectorPath = publishRestartSelector(t, in.custodian.publication)
		clear(in.custodian.publication)
		in.custodian.publication = nil
		in.Enrollment = nil
	}
}

type restartFrame struct {
	Proof pairedCustodyProof
	Kind  string
	Nonce [32]byte
	Data  []byte
}

// Keep fault synchronization on the test pipe, outside the file reader.
type restartCustody struct {
	*pairedChallengeFiles
	t        *testing.T
	syncRead func() bool
}

func (c restartCustody) read(ctx context.Context) ([32]byte, error) {
	alter := c.syncRead()
	pin, err := c.pairedChallengeFiles.read(ctx)
	if alter {
		if err != nil {
			c.t.Fatal("expected a successful custody read before substitution")
		}
		pin[0] ^= 1
	}
	return pin, err
}

// The private directory, record pin and observation are supplied by the
// fixture supervisor. Never accept a path or a trust pin from the node.
func saveRestartRecord(t *testing.T, data []byte) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "paired")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err != nil || closeErr != nil {
		t.Fatal("writing paired record", err, closeErr)
	}
	syncCustodyDirectory(t, path)
	return path
}

func readRestartRecord(path string, pin [32]byte, expected teardownproof.PairedRevalidation) (teardownSignedReview, [2][]byte, error) {
	ctx := context.Background()
	record, err := openPairedRecord(ctx, path, pin, expected)
	if err != nil {
		return teardownSignedReview{}, [2][]byte{}, err
	}
	defer record.close()
	return record.read(ctx)
}

// The responder has already signed and checked the original file once
// after signing. Disturb only this fixture's issuer record or reference
// during the last checks, then restore the original bytes and inode.
func disturbRestartRecord(t *testing.T, input restartInput, scenario string) func() {
	t.Helper()
	path, pin := input.RecordPath, input.RecordPin
	if scenario == "replaced selector" || scenario == "lost selector" {
		path = input.SelectorPath
	}
	if scenario == "replaced anchor" {
		path, pin = input.AnchorPath, input.AnchorPin
	}
	if scenario == "replaced reference" {
		path, pin = input.Custody.Reference, input.Custody.Pin
	}
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) == 0 || path != input.SelectorPath && sha256.Sum256(raw) != pin {
		t.Fatal("unexpected private file before fault", err)
	}
	if scenario == "changed record" {
		changed := bytes.Clone(raw)
		changed[len(changed)-1] ^= 1
		if err := os.WriteFile(path, changed, 0600); err != nil {
			t.Fatal(err)
		}
		return func() {
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := os.Rename(path, path+".held"); err != nil {
		t.Fatal(err)
	}
	if scenario == "replaced selector" || scenario == "replaced anchor" || scenario == "replaced record" || scenario == "replaced reference" {
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return func() {
		if err := os.Rename(path+".held", path); err != nil {
			t.Fatal(err)
		}
	}
}

func TestTeardownPairedIssuerRestart(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_CUSTODIAN") == "1" {
		runPairedCustodian(t)
		return
	}
	if os.Getenv("SHAPEBOX_TEST_PAIRED_RESPONDER") == "1" {
		runPairedResponder(t)
		return
	}
	// Keep each independent export within the per-key replay limit.
	for _, group := range []string{"custody", "signing"} {
		t.Run(group, func(t *testing.T) { checkPairedRestart(t, group) })
	}
}

func checkPairedRestart(t *testing.T, group string) {
	f, role, pool, login := assignmentReaderLogin(t)
	if f.OwnerURL == "" || login == "" {
		t.Skip("child pools require a disposable PostgreSQL URL")
	}
	prior := machinesDatabase
	machinesDatabase = func(*testing.T) (*sql.DB, context.Context) { return f.Owner, t.Context() }
	defer func() { machinesDatabase = prior }()
	checkMixedSnapshotOwners(t, "authorized", func(s *Store, ctx context.Context, scope teardownReviewScope, key ed25519.PrivateKey, _ Command) {
		source := func(context.Context) (teardownReviewScope, error) { return scope, nil }
		signed, err := s.reviewTeardownJournal(ctx, source, func(_ context.Context, b []byte) ([]byte, error) { return ed25519.Sign(key, b), nil }, time.Now)
		if err != nil || signed == nil {
			t.Fatal("paired review failed")
		}
		authority, pins, approve, freeze, nonces := restartExportWitness(t, f.Owner, pool, ctx, scope, func(teardownAssignmentAnchor) teardownAssignmentReview {
			return teardownAssignmentReview{inventory: *signed}
		})
		freeze()
		out, state, err := s.releaseTeardownPairsWithRefresh(ctx, NewStore(pool), authority, pins, source, *signed, approve)
		if err != nil || state == nil || out == nil {
			t.Fatal("paired export failed")
		}
		public, private, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		raw, pin, err := encodePairedRecord(state.expected, *out, state.approvals)
		if err != nil {
			t.Fatal(err)
		}
		input := restartInput{OwnerURL: f.OwnerURL, ReaderURL: login, Owner: f.OwnerRole, Reader: role, Database: f.Database,
			Scope: scope, Pins: pins, RecordPath: saveRestartRecord(t, raw), RecordPin: pin, Expected: state.expected,
			Witness: [32]byte(authority.Witness), ResponseKey: [32]byte(public)}
		// The parent models custody of an independently reviewed candidate.
		// Plan, request and workspace graph are synthetic fixture digests.
		installation := scope.Installation
		input.Plan = teardownproof.PairedPlan{
			Plan: sha256.Sum256([]byte("plan")), Request: sha256.Sum256([]byte("request")), Graph: sha256.Sum256([]byte("graph")),
			Signature: sha256.Sum256(out.Signature), ResponseKey: input.ResponseKey, PlanFile: installation.PlanFile,
			Intent: installation.Intent, Complete: installation.Complete, DataIdentity: installation.DataIdentity,
		}
		// Prepare a second copy with one altered approval. Even with a
		// recomputed file digest, recovery must verify both signatures.
		clear(raw)
		wrong := state.approvals
		wrong[1] = bytes.Clone(wrong[1])
		wrong[1][0] ^= 1
		raw, pin, err = encodePairedRecord(state.expected, *out, wrong)
		if err != nil {
			t.Fatal(err)
		}
		state, signed, out, wrong = nil, nil, nil, [2][]byte{}
		altered := input
		altered.RecordPath = saveRestartRecord(t, raw)
		altered.RecordPin = pin
		clear(raw)
		commitment, err := input.Expected.PlanCommitment(input.Plan)
		if err != nil {
			t.Fatal(err)
		}
		// The one-shot supervisor and signer must exit before the first
		// responder opens the signed envelope. The parent retains the locked review
		// digest separately and never sends the commitment.
		input.LockedReview = sha256.Sum256([]byte("synthetic locked review"))
		input.Custody = writeJointCustody(t, ctx, input.Expected, input.LockedReview, commitment)
		input.retainAnchor(t)
		altered.LockedReview, altered.Custody = input.LockedReview, input.Custody
		altered.retainAnchor(t)
		success := func() {
			t.Helper()
			before := len(nonces)
			observed := input
			reads := 0
			for i := range observed.Sources {
				observed.Sources[i] = func(step context.Context) (teardownReviewScope, error) {
					if reads%2 != i {
						t.Fatal("wrong custodian observation order")
					}
					reads++
					return source(step)
				}
			}
			challengeResponder(t, observed, authority, private, "answer")
			if reads != 12 {
				t.Fatal("expected two observations for each of six scope challenges", reads)
			}
			if len(nonces) != before+10 {
				t.Fatal("missing fresh witness observations")
			}
		}
		// Each helper has exited and closed both pools before its successor starts.
		success()
		success()
		if group == "custody" {
			changed := input
			changed.Scope.Installation.DataIdentity[0] ^= 1
			challengeResponder(t, changed, authority, private, "foreign scope")
			changed = input
			changed.Scope.Schema += "other"
			challengeResponder(t, changed, authority, private, "foreign scope")
			changed = input
			changed.AnchorPath = altered.AnchorPath // valid file, different retained commitment
			challengeResponder(t, changed, authority, private, "wrong anchor pin")
			changed = input
			changed.RecordPin[0] ^= 1
			changed.retainAnchor(t)
			challengeResponder(t, changed, authority, private, "wrong record pin")
			challengeResponder(t, altered, authority, private, "altered approval")
			if err := os.Chmod(input.RecordPath, 0644); err != nil {
				t.Fatal(err)
			}
			challengeResponder(t, input, authority, private, "public record")
			if err := os.Chmod(input.RecordPath, 0600); err != nil {
				t.Fatal(err)
			}
			changed = input
			changed.Plan.Graph[0] ^= 1
			challengeResponder(t, changed, authority, private, "changed graph")
			changed = input
			changed.Custody.Pin[0] ^= 1
			changed.retainAnchor(t)
			challengeResponder(t, changed, authority, private, "wrong reference")
			// The envelope and its reference are valid for the same observation
			// and plan, but the reviewed node record differs. Reject before signing.
			changed = input
			other := sha256.Sum256([]byte("different locked review"))
			changed.Custody = writeJointCustody(t, ctx, input.Expected, other, commitment)
			changed.retainAnchor(t)
			challengeResponder(t, changed, authority, private, "different locked review")
			changed = input
			// Even a separately pinned file cannot omit the locked review.
			missing := pairedIssuerAnchor{Pins: input.Pins, Expected: input.Expected, RecordPin: input.RecordPin, ReferencePin: input.Custody.Pin, Witness: input.Witness, ResponseKey: input.ResponseKey}
			body, err := json.Marshal(missing)
			if err != nil {
				t.Fatal(err)
			}
			bad := append([]byte(pairedIssuerAnchorDomain), body...)
			changed.AnchorPath, changed.AnchorPin = saveRestartRecord(t, bad), sha256.Sum256(bad)
			// The separate custodian still supplies the original digest. Exercise
			// the file reader directly with matching digests for both files.
			validAnchor, err := openPairedAnchor(ctx, input.AnchorPath, input.AnchorPin)
			if err != nil {
				t.Fatal(err)
			}
			validAnchor.close()
			if held, err := openPairedAnchor(ctx, changed.AnchorPath, changed.AnchorPin); held != nil || !errors.Is(err, ErrConflict) {
				if held != nil {
					held.close()
				}
				t.Fatal("accepted a pinned anchor without the locked review", err)
			}
			challengeResponder(t, changed, authority, private, "missing locked review")
			challengeResponder(t, input, authority, private, "changed commitment")
			challengeResponder(t, input, authority, private, "lost custody")
			success()
			for _, scenario := range []string{"changed record", "lost record", "replaced record", "replaced reference"} {
				before := len(nonces)
				challengeResponder(t, input, authority, private, scenario)
				if len(nonces) != before+8 {
					t.Fatal("unexpected witness count at final custody check", scenario)
				}
				success()
			}
		} else {
			beforeSign := len(nonces)
			challengeResponder(t, input, authority, private, "pre-sign reference")
			if len(nonces) != beforeSign+6 {
				t.Fatal("missing sixth witness observation")
			}
			success()
			for _, late := range []string{"late reference", "late record", "late envelope", "late anchor", "late scope"} {
				before := len(nonces)
				challengeResponder(t, input, authority, private, late)
				if len(nonces) != before+10 {
					t.Fatal("missing final witness observation", late)
				}
				success()
			}
			for _, admin := range []string{pins.Scope.Actor, pins.SecondAdmin} {
				set := func(enabled bool) {
					t.Helper()
					res, err := f.Owner.ExecContext(ctx, "UPDATE auth_users SET platform_admin=$1 WHERE id=$2", enabled, admin)
					if err != nil {
						t.Fatal("changing fixture administrator")
					}
					if n, err := res.RowsAffected(); err != nil || n != 1 {
						t.Fatal("missing fixture administrator")
					}
				}
				set(false)
				challengeResponder(t, input, authority, private, "demoted")
				set(true)
				success()
			}
		}
		t.Logf("%s used %d separate witness processes", group, len(nonces))
		var count int
		if err := f.Owner.QueryRowContext(ctx, "SELECT count(*) FROM audit_events WHERE action='node.inventory.export'").Scan(&count); err != nil || count != 1 {
			t.Fatal("expected exactly one disclosure")
		}
	})
}

func challengeResponder(t *testing.T, input restartInput, authority teardownAssignmentAuthority, key ed25519.PrivateKey, scenario string) {
	t.Helper()
	rand.Read(input.Challenge[:])
	exchangePairedChallenge(t, t.Context(), input, authority, key, scenario)
}

// The Linux comparator supplies its own nonce. Preserve it across the
// responder process boundary and return only a verified child response.
const (
	restartReview   = "review"
	restartPreApply = "pre-apply"
)

func exchangePairedChallenge(t *testing.T, parent context.Context, input restartInput, authority teardownAssignmentAuthority, key ed25519.PrivateKey, scenario string) []byte {
	t.Helper()
	return exchangeForPurpose(t, parent, input, authority, key, scenario, restartReview)
}

func exchangeForPurpose(t *testing.T, parent context.Context, input restartInput, authority teardownAssignmentAuthority, key ed25519.PrivateKey, scenario, purpose string) []byte {
	t.Helper()
	var response []byte
	var message []byte
	var err error
	if purpose == restartPreApply && input.Qualified != nil {
		message, err = input.Expected.QualifiedPreApplyMessage(input.Plan, *input.Qualified, input.Challenge)
	} else if input.Qualified != nil {
		message, err = input.Expected.QualifiedPlanMessage(input.Plan, *input.Qualified, input.Challenge)
	} else {
		message, err = input.Expected.PlanMessage(input.Plan, input.Challenge)
	}
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(parent, pairedExchangeLimit)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestTeardownPairedIssuerRestart$")
	cmd.Env = []string{"SHAPEBOX_TEST_PAIRED_RESPONDER=1", "GORACE=atexit_sleep_ms=0"}
	selector, provision, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer selector.Close()
	defer provision.Close()
	cmd.ExtraFiles = []*os.File{selector}
	if input.custodian.qualified {
		// One fixed-size frame per serial responder. No writer is inherited
		// from the supervisor on the normal path.
		pins := input.custodian.pins
		switch scenario {
		case "missing pin", "missing enrollment", "missing both", "wrong selector pin", "short pin":
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			var bad []byte
			if scenario == "wrong selector pin" {
				bad = bytes.Repeat([]byte{1}, 32)
			}
			if scenario == "short pin" {
				bad = bytes.Repeat([]byte{1}, 31)
			}
			_, err = w.Write(bad)
			if w.Close() != nil || err != nil {
				t.Fatal("pin fault")
			}
			pins = r
		default:
			input.custodian.requestPin(t)
		}
		cmd.ExtraFiles = append(cmd.ExtraFiles, pins)
	}
	streams := restartWitnessStreams(t, cmd, 10)
	defer streams.close()
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal("starting reviewer")
	}
	streams.started()
	defer func() {
		if cmd.ProcessState == nil {
			cancel()
			cmd.Wait()
		}
	}()
	selector.Close()
	selection := restartSelector{Path: input.SelectorPath, Purpose: purpose}
	if !input.custodian.qualified {
		selection.Trust = input.custodian.trust
	} else if input.Qualified != nil {
		selection.Qualified = &teardownproof.PairedChallenge{Expected: input.Expected, Purpose: teardownproof.QualifiedPurpose(purpose), Plan: input.Plan, Client: *input.Qualified}
	}
	if b := input.supervised; b != nil {
		if input.custodian.reopened == nil || selection.Qualified == nil || input.Plan != b.plan || input.custodian.reopened.digest != b.selector || b.approved == [32]byte{} {
			t.Fatal("missing supervisor pins")
		}
		selection.Supervised = &b.approved
	}
	if json.NewEncoder(provision).Encode(selection) != nil || provision.Close() != nil {
		t.Fatal("provisioning reviewer")
	}
	send := json.NewEncoder(in)
	receive := json.NewDecoder(io.LimitReader(out, 1<<20))
	wire := restartWire{OwnerURL: input.OwnerURL, ReaderURL: input.ReaderURL, Owner: input.Owner, Reader: input.Reader, Database: input.Database, RecordPath: input.RecordPath, Reference: input.Custody.Reference, Envelope: input.Custody.Path, AnchorPath: input.AnchorPath}
	if input.Qualified != nil {
		wire.QualifiedRequest = message
	} else {
		wire.Challenge, wire.Plan = input.Challenge, input.Plan
	}
	if send.Encode(wire) != nil {
		t.Fatal("reviewer setup")
	}
	seenScopes := make(map[[32]byte]bool)
	read := func(kind string) restartFrame {
		t.Helper()
		for {
			var m restartFrame
			if receive.Decode(&m) != nil {
				t.Fatal("missing reviewer stage", kind)
			}
			if m.Kind != "scope" {
				if m.Kind != kind {
					t.Fatal("expected reviewer stage", kind, "got", m.Kind)
				}
				return m
			}
			if seenScopes[m.Nonce] || len(seenScopes) >= 6 {
				t.Fatal("repeated or extra scope request")
			}
			seenScopes[m.Nonce] = true
			proof := input.custodian.challenge(t, ctx, m.Nonce, input.Scope, input.Sources, scenario == "late scope" && len(seenScopes) == 6)
			if send.Encode(proof) != nil {
				t.Fatal("sending current scope")
			}
			if kind == "scope" {
				return m
			}
		}
	}
	// An enrolled supervisor checks both administrators while observing
	// the approved successor, before the responder opens either pool.
	if scenario == "invalid purpose" || scenario == "wrong selector pin" || scenario == "short pin" || scenario == "republished selector" || scenario == "lost selector" ||
		scenario == "missing qualification" || scenario == "missing enrollment" || scenario == "missing both" ||
		scenario == "missing path" || scenario == "missing pin" {
		read("selector refused")
		if len(seenScopes) != 0 {
			t.Fatal("unexpected custody challenge before selector verification")
		}
	} else if scenario == "foreign scope" || scenario == "wrong anchor pin" || scenario == "missing locked review" ||
		scenario == "missing original custody" || scenario == "demoted" && input.Sources[0] != nil {
		read("anchor refused")
		if len(seenScopes) != 1 {
			t.Fatal("expected refusal before SQL")
		}
	} else if scenario == "wrong record pin" || scenario == "public record" {
		read("record refused")
	} else if scenario == "demoted" || scenario == "altered approval" {
		read("refused")
	} else {
		// Opening the anchor needs a scope reply before the first witness
		// stream. Later scope requests precede the next control frame.
		read("scope")
		witness := func() {
			t.Helper()
			streams.serve(t, ctx, authority.Fetch, nil)
		}
		restore := func() {}
		defer func() { restore() }()
		// Recovery checks the witness twice. Each plan check then
		// alternates a custody read with two fresh witness challenges.
		witness()
		witness()
		custody := func(kind string) {
			t.Helper()
			read("custody")
			if send.Encode(restartFrame{Kind: kind}) != nil {
				t.Fatal("custody reply")
			}
		}
		check := func() {
			t.Helper()
			for range 2 {
				custody("read")
				witness()
				witness()
			}
		}
		if scenario == "changed graph" || scenario == "changed client" || scenario == "wrong reference" || scenario == "different locked review" {
			custody("read")
			read("plan refused")
		} else if scenario == "pre-sign reference" || scenario == "pre-sign selector" {
			custody("read")
			witness()
			witness()
			custody("read")
			witness()
			change := "replaced reference"
			if scenario == "pre-sign selector" {
				change = "replaced selector"
			}
			streams.serve(t, ctx, authority.Fetch, func() {
				restore = disturbRestartRecord(t, input, change)
			})
			if len(read("plan refused").Data) != 0 {
				t.Fatal("released response after pre-sign substitution")
			}
		} else {
			check()
			toSign := message
			if scenario == "review signature" {
				toSign, err = input.Expected.QualifiedPlanMessage(input.Plan, *input.Qualified, input.Challenge)
				if err != nil {
					t.Fatal(err)
				}
			}
			if !bytes.Equal(read("sign").Data, message) || send.Encode(restartFrame{Data: ed25519.Sign(key, toSign)}) != nil {
				t.Fatal("unexpected response request")
			}
			switch scenario {
			case "review signature":
				if len(read("plan refused").Data) != 0 || len(seenScopes) != 4 {
					t.Fatal("wrong refusal boundary for review signature")
				}
			case "changed commitment":
				custody("alter result")
				read("plan refused")
			case "changed record", "lost record", "replaced record", "replaced reference":
				custody("read")
				witness()
				witness()
				defer disturbRestartRecord(t, input, scenario)()
				custody("read")
				read("plan refused")
			case "late selector", "late reference", "late record", "late envelope", "late anchor", "late scope":
				// Wait for the tenth witness request so all four custody
				// reads have completed. Replace before releasing its reply.
				custody("read")
				witness()
				witness()
				custody("read")
				witness()
				streams.serve(t, ctx, authority.Fetch, func() {
					switch scenario {
					case "late scope": // The sixth custody reply changes below.
					case "late selector":
						restore = disturbRestartRecord(t, input, "replaced selector")
					case "late anchor":
						restore = disturbRestartRecord(t, input, "replaced anchor")
					case "late record":
						restore = disturbRestartRecord(t, input, "replaced record")
					case "late reference":
						restore = disturbRestartRecord(t, input, "replaced reference")
					case "late envelope":
						path := input.Custody.Path
						if err := os.Rename(path, path+".held"); err != nil {
							t.Fatal(err)
						}
						restore = func() {
							if err := os.Rename(path+".held", path); err != nil {
								t.Error(err)
							}
						}
					}
				})
				if len(read("plan refused").Data) != 0 {
					t.Fatal("signature released after file change", scenario)
				}
			case "lost custody":
				// Pass the first post-sign check, then lose the file at
				// the last custody read before returning the response.
				custody("read")
				witness()
				witness()
				// Withhold the envelope only after signing. The next responder
				// must be able to reopen the restored original inode.
				path := input.Custody.Path
				if err := os.Rename(path, path+".held"); err != nil {
					t.Fatal(err)
				}
				defer func() {
					if err := os.Rename(path+".held", path); err != nil {
						t.Error(err)
					}
				}()
				custody("read")
				read("plan refused")
			case "answer":
				check()
				response = read("answer").Data
				if !ed25519.Verify(input.ResponseKey[:], message, response) {
					t.Fatal("invalid challenge response")
				}
			default:
				t.Fatal("unknown challenge scenario")
			}
		}
	}
	// A replaced issuer input must stop the next scope request, even
	// when the preceding witness supplied a valid signature.
	if scenario == "pre-sign selector" && len(seenScopes) != 3 {
		t.Fatal("unexpected pre-sign custody requests", len(seenScopes))
	}
	if input.Qualified != nil && (scenario == "late selector" || scenario == "late anchor") && len(seenScopes) != 5 {
		t.Fatal("unexpected post-sign custody requests", len(seenScopes))
	}
	if (scenario == "answer" || scenario == "late scope") && len(seenScopes) != 6 {
		t.Fatal("missing current scope comparisons")
	}
	in.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatal("reviewer did not exit cleanly")
	}
	return response
}

func runPairedResponder(t *testing.T) {
	receive := json.NewDecoder(io.LimitReader(os.Stdin, 8<<20))
	ctx, cancel := context.WithTimeout(t.Context(), pairedExchangeLimit)
	defer cancel()
	send := json.NewEncoder(os.Stdout)
	var selection restartSelector
	selector := os.NewFile(3, "custodian-selector")
	// This local supervisor pipe now includes the retained plan and client.
	// Drain it before reading stdin even when the OS pipe holds only one page.
	frame, err := io.ReadAll(io.LimitReader(selector, 8193))
	if selector.Close() != nil || err != nil || len(frame) > 8192 || json.Unmarshal(frame, &selection) != nil {
		t.Fatal("invalid selector frame")
	}
	canonical, err := json.Marshal(selection)
	if err != nil || !bytes.Equal(frame, append(canonical, '\n')) {
		t.Fatal("noncanonical selector frame")
	}
	var in restartWire
	if receive.Decode(&in) != nil {
		t.Fatal("missing fixture input")
	}
	trust := selection.Trust
	qualified := trust == (restartTrust{})
	var pin [32]byte
	if qualified {
		pins := os.NewFile(4, "custodian-digest")
		_, err = io.ReadFull(pins, pin[:])
		if pins.Close() != nil {
			t.Fatal("closing digest pipe")
		}
	}
	if err != nil {
		if send.Encode(restartFrame{Kind: "selector refused"}) != nil {
			t.Fatal("sending selector refusal")
		}
		return
	}
	var owner, reader *sql.DB
	call := func(m restartFrame) restartFrame {
		var reply restartFrame
		if owner != nil && (owner.Stats().InUse != 0 || reader.Stats().InUse != 0) || send.Encode(m) != nil || receive.Decode(&reply) != nil {
			t.Fatal("fixture exchange")
		}
		return reply
	}
	fetch := func(_ context.Context, nonce [32]byte) (pairedCustodyProof, []byte, error) {
		reply := call(restartFrame{Kind: "scope", Nonce: nonce})
		if reply.Kind != "scope" {
			return pairedCustodyProof{}, nil, ErrConflict
		}
		return reply.Proof, reply.Data, nil
	}
	setup := pairedIssuerSelection{
		purpose: teardownproof.QualifiedPurpose(selection.Purpose), selector: selection.Path, selectorPin: pin,
		anchor: in.AnchorPath, record: in.RecordPath, reference: in.Reference, envelope: in.Envelope,
	}
	if qualified {
		setup.fetch = fetch
	} else {
		setup.legacy = &pairedCustodyAuthority{Key: trust.Key, Installation: trust.Installation, Challenge: trust.Challenge, Fetch: fetch}
	}
	var responder *pairedPlanIssuer
	switch {
	case qualified && selection.Qualified != nil && in.Challenge == [32]byte{} && in.Plan == (teardownproof.PairedPlan{}):
		local := *selection.Qualified
		for _, bad := range [][]byte{nil, append(bytes.Clone(in.QualifiedRequest), 0)} {
			if got, e := setup.openQualifiedChallenge(ctx, local, bad); got != nil || e != errPairedSelector {
				t.Fatal("invalid challenge reached custody")
			}
		}
		other := local
		other.Client.Sequence++
		if got, e := setup.openQualifiedChallenge(ctx, other, in.QualifiedRequest); got != nil || e != errPairedSelector {
			t.Fatal("another settlement reached custody")
		}
		other = local
		other.Purpose = teardownproof.QualifiedReview
		if local.Purpose == teardownproof.QualifiedReview {
			other.Purpose = teardownproof.QualifiedPreApply
		}
		if got, e := setup.openQualifiedChallenge(ctx, other, in.QualifiedRequest); got != nil || e != errPairedSelector {
			t.Fatal("another purpose reached custody")
		}
		responder, err = setup.openQualifiedChallenge(ctx, local, in.QualifiedRequest)
	case !qualified && selection.Qualified == nil && in.QualifiedRequest == nil:
		responder, err = setup.open(ctx, pairedPlanChallenge{purpose: setup.purpose, nonce: in.Challenge, plan: in.Plan})
	default:
		err = errPairedSelector
	}
	if err != nil {
		kind := map[error]string{errPairedSelector: "selector refused", errPairedAnchor: "anchor refused", errPairedRecord: "record refused"}[err]
		if kind == "" || responder != nil || send.Encode(restartFrame{Kind: kind}) != nil {
			t.Fatal("unexpected issuer opening result", err)
		}
		return
	}
	defer responder.close()
	a := responder.files.anchor.pins

	open := func(url, role string) *sql.DB {
		cfg, err := pgx.ParseConfig(url)
		if err != nil || cfg.User != role {
			t.Fatal("reviewer login")
		}
		cfg.Database = in.Database
		cfg.RuntimeParams["search_path"] = a.Pins.Scope.Schema
		db := stdlib.OpenDB(*cfg)
		db.SetMaxOpenConns(1)
		t.Cleanup(func() {
			if db.Close() != nil {
				t.Error("closing reviewer pool")
			}
		})
		var ok bool
		if err := db.QueryRowContext(ctx, `SELECT current_user=$1 AND current_database()=$2 AND current_schema()=$3 AND NOT rolsuper FROM pg_roles WHERE rolname=current_user`, role, in.Database, a.Pins.Scope.Schema).Scan(&ok); err != nil || !ok {
			t.Fatal("wrong reviewer pool")
		}
		return db
	}
	owner, reader = open(in.OwnerURL, in.Owner), open(in.ReaderURL, in.Reader)
	firstFD := 4
	if qualified {
		firstFD++ // Descriptor 4 supplied the selector digest.
	}
	authority := restartWitnessAuthority(t, a.Pins.Tip, a.Witness, firstFD, 10, owner, reader)
	issuer, restricted := NewStore(owner), NewStore(reader)
	sign := func(_ context.Context, raw []byte) ([]byte, error) {
		return call(restartFrame{Kind: "sign", Data: raw}).Data, nil
	}
	responder.custody = restartCustody{&responder.files, t, func() bool {
		reply := call(restartFrame{Kind: "custody"})
		if (reply.Kind != "read" && reply.Kind != "alter result") || len(reply.Data) != 0 {
			t.Fatal("invalid custody synchronization")
		}
		return reply.Kind == "alter result"
	}}
	var got teardownproof.PairedRevalidation
	var sig []byte
	if selection.Supervised != nil {
		if !qualified || selection.Qualified == nil || *selection.Supervised == [32]byte{} {
			t.Fatal("invalid supervisor approval")
		}
		got, sig, err = responder.answerApproved(issuer, restricted, authority, sign, *selection.Supervised)
	} else {
		got, sig, err = responder.answer(issuer, restricted, authority, sign)
	}
	again, duplicate, retryErr := responder.answer(issuer, restricted, authority, sign)
	if retryErr != ErrConflict || again != (teardownproof.PairedRevalidation{}) || duplicate != nil {
		t.Fatal("reused an issuer after its first response attempt")
	}
	if errors.Is(err, ErrConflict) && got == (teardownproof.PairedRevalidation{}) && sig == nil {
		kind := map[error]string{errPairedRecord: "record refused", errPairedRecovery: "refused", ErrConflict: "plan refused"}[err]
		if kind == "" || send.Encode(restartFrame{Kind: kind}) != nil {
			t.Fatal("unexpected issuer refusal", err)
		}
		return
	}
	if err != nil || got != a.Expected {
		t.Fatal("response failed")
	}
	if send.Encode(restartFrame{Kind: "answer", Data: sig}) != nil {
		t.Fatal("response failed")
	}
}
