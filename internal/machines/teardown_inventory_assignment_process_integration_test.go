//go:build integration && unix

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/shapehost/shapebox/internal/teardownproof"
	"github.com/shapehost/shapebox/internal/teardownproof/jointtest"
)

// The supervisor provisions the custody public key, selectors, purpose, paths and
// disposable PostgreSQL logins on fd 3. The challenge travels on a different pipe.
type assignmentRestartSetup struct {
	CustodianKey, PlanSHA256                     [32]byte
	Installation                                 teardownInstallationPins
	Challenge, Purpose                           string
	CustodySocket                                assignmentCustodySocket
	AnchorPath                                   string
	IssuerPath, PlanPath                         string
	OwnerURL, ReaderURL, Owner, Reader, Database string
}

func TestTeardownAssignmentIssuerRestart(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_ASSIGNMENT_CUSTODIAN") == "1" {
		runAssignmentCustodian(t)
		return
	}
	if os.Getenv("SHAPEBOX_TEST_ASSIGNMENT_RESPONDER") == "1" {
		runAssignmentResponder(t)
		return
	}
	for _, purpose := range []string{restartReview, restartPreApply} {
		t.Run(purpose, func(t *testing.T) {
			checkAssignmentIssuerRestart(t, purpose)
		})
	}
}

func checkAssignmentIssuerRestart(t *testing.T, purpose string) {
	f, role, pool, login := assignmentReaderLogin(t)
	if f.OwnerURL == "" || login == "" {
		t.Skip("child pools require a disposable PostgreSQL URL")
	}
	prior := machinesDatabase
	machinesDatabase = func(*testing.T) (*sql.DB, context.Context) { return f.Owner, t.Context() }
	defer func() { machinesDatabase = prior }()
	s, first, head, _ := restartedAssignmentFixture(t)
	ctx := t.Context()
	if _, err := f.Owner.ExecContext(ctx, "UPDATE node_capacities SET maintenance=true WHERE node_id=$1", first.NodeID); err != nil {
		t.Fatal(err)
	}
	public, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	responseKey, signer, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	scope := teardownReviewScope{Installation: fixtureInstallationPins(), Schema: f.Schema, Actor: "admin", NodeID: first.NodeID, GenerationSHA256: first.NodeGeneration,
		QualificationChallengeID: teardownFixtureQualificationID, InstallPlanSHA256: strings.Repeat("a", 64), Challenge: strings.Repeat("b", 64), Snapshot: 1, Key: [32]byte(public)}
	set, _ := fixtureAssignment(scope, first)
	set.Owners[0].HeadOperationID = head.OperationID
	set.Owners[0].CommandSHA256 = head.SHA256()
	setup := assignmentRestartSetup{Purpose: purpose, OwnerURL: f.OwnerURL, ReaderURL: login, Owner: f.OwnerRole, Reader: role, Database: f.Database}
	var authority teardownAssignmentAuthority
	var expected assignmentIssuerAnchor
	var plan teardownproof.AssignmentPlan
	inspectAssignmentExport(t, f.Owner, pool, s, ctx, scope, key, set, func(signed teardownproof.SignedReview, p InventoryTestProjection) {
		checkpoint, err := json.Marshal(p.Head)
		if err != nil {
			t.Fatal(err)
		}
		install := scope.Installation
		plan = teardownproof.AssignmentPlan{
			Plan: [32]byte{1}, Request: [32]byte{2}, Graph: [32]byte{3}, ResponseKey: [32]byte(responseKey),
			Signature: sha256.Sum256(signed.Signature), Checkpoint: sha256.Sum256(checkpoint),
			PlanFile: install.PlanFile, Intent: install.Intent, Complete: install.Complete, DataIdentity: install.DataIdentity,
		}
		raw, anchor, err := p.retainIssuer(plan)
		if err != nil || anchor.Expected != p.Revalidation || anchor.Pins.Scope != scope || anchor.Witness != [32]byte(p.Authority.Witness) {
			t.Fatal("retaining assignment issuer")
		}
		record, err := p.Revalidation.EncodeAssignmentRecord(plan)
		if err != nil || sha256.Sum256(record) != anchor.PlanSHA256 || sha256.Sum256(raw) != anchor.RecordSHA256 {
			t.Fatal("retaining assignment plan")
		}
		encoded, pin, err := anchor.encode()
		if err != nil || pin == [32]byte{} || sha256.Sum256(encoded) != pin {
			t.Fatal("retaining assignment anchor")
		}
		expected = anchor
		defer clear(raw)
		defer clear(record)
		defer clear(encoded)
		paths := freshAssignmentPaths(t)
		checkFile := func(name string, want []byte) {
			t.Helper()
			got, err := os.ReadFile(name)
			defer clear(got)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatal("unexpected assignment file", filepath.Base(name), err)
			}
		}
		refuse := func(dest assignmentIssuerPaths) {
			t.Helper()
			if got, err := p.publishIssuer(ctx, plan, dest); err == nil || got != [32]byte{} {
				t.Fatal("assignment publication did not refuse existing record")
			}
		}
		collision := paths
		collision.Anchor = filepath.Join(filepath.Dir(paths.Issuer), "another-name")
		refuse(collision)
		if _, err := os.Lstat(collision.Anchor); !os.IsNotExist(err) {
			t.Fatal("shared directory accepted", err)
		}
		collision.Anchor = freshAssignmentPaths(t).Anchor
		sentinel := []byte("prior anchor")
		if err := os.WriteFile(collision.Anchor, sentinel, 0600); err != nil {
			t.Fatal(err)
		}
		refuse(collision)
		checkFile(collision.Anchor, sentinel)
		for _, name := range []string{paths.Issuer, paths.Plan} {
			if _, err := os.Lstat(name); !os.IsNotExist(err) {
				t.Fatal("partial publication after anchor collision", err)
			}
		}
		partial := freshAssignmentPaths(t)
		step, cancel := context.WithCancel(ctx)
		defer cancel()
		probe := &cancelAfterAssignmentCreate{Context: step, path: partial.Plan, cancel: cancel}
		if got, err := p.publishIssuer(probe, plan, partial); err == nil || got != [32]byte{} || probe.created == nil {
			t.Fatal("interrupted publication returned a digest or missed the second create")
		}
		refuse(partial)
		checkFile(partial.Issuer, raw)
		if info, err := os.Lstat(partial.Plan); err != nil || !os.SameFile(info, probe.created) || info.Size() != 0 {
			t.Fatal("interrupted plan was replaced or written", err)
		}
		if _, err := os.Lstat(partial.Anchor); !os.IsNotExist(err) {
			t.Fatal("anchor after interrupted publication", err)
		}
		t.Log("interrupted assignment publication preserved both files without an anchor")
		published, err := p.publishIssuer(ctx, plan, paths)
		if err != nil || published != pin {
			t.Fatal("publishing assignment issuer", err)
		}
		checkFiles := func() {
			t.Helper()
			checkFile(paths.Issuer, raw)
			checkFile(paths.Plan, record)
			checkFile(paths.Anchor, encoded)
		}
		checkFiles()
		refuse(paths)
		checkFiles()
		setup.AnchorPath = paths.Anchor
		setup.Installation, setup.Challenge, setup.PlanSHA256 = scope.Installation, scope.Challenge, anchor.PlanSHA256
		proof := assignmentCustodyProof{Anchor: published, PlanSHA256: anchor.PlanSHA256, Installation: scope.Installation, Challenge: scope.Challenge}
		setup.CustodySocket, setup.CustodianKey = startAssignmentCustodian(t, proof)
		if !proof.matches(anchor, setup.CustodianKey) {
			t.Fatal("invalid assignment custodian")
		}
		setup.IssuerPath, setup.PlanPath = paths.Issuer, paths.Plan
		authority = p.Authority
	}, signer)

	var previous []byte
	seen := make(map[[32]byte]bool)
	exchange := func(lastScope func()) {
		t.Helper()
		challenge := jointtest.OrdinaryChallenge{Plan: plan}
		rand.Read(challenge.Nonce[:])
		if seen[challenge.Nonce] || challenge.Nonce == [32]byte{} {
			t.Fatal("expected a fresh plan challenge")
		}
		message, err := expected.Expected.PlanMessage(plan, challenge.Nonce)
		other, otherErr := expected.Expected.PreApplyMessage(plan, challenge.Nonce)
		if purpose == restartPreApply {
			message, other = other, message
		}
		if err != nil || otherErr != nil || bytes.Equal(message, other) || previous != nil && ed25519.Verify(responseKey, message, previous) {
			t.Fatal("invalid or replayed plan challenge")
		}
		seen[challenge.Nonce] = true
		changed := len(seen) == changedCustodyRun
		if changed && lastScope != nil {
			t.Fatal("custody substitution must leave the database unchanged")
		}
		sig := exchangeAssignmentChallenge(t, setup, expected, challenge, scope, authority, signer, message, lastScope, changed)
		if sig != nil {
			if ed25519.Verify(responseKey, other, sig) {
				t.Fatal("assignment signature verified for the opposite purpose")
			}
			previous = sig
		}
	}
	exchange(nil)
	exchange(nil)
	// Change only the disposable database during the fourth scope lookup,
	// after signing and immediately before the final assignment-reader snapshot.
	update := func(query string, args ...any) {
		t.Helper()
		result, err := f.Owner.ExecContext(ctx, query, args...)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := result.RowsAffected(); err != nil || n != 1 {
			t.Fatal("expected one fixture change", n, err)
		}
	}
	for _, actor := range []string{expected.Expected.Actor, expected.Expected.SecondAdmin} {
		exchange(func() {
			update("UPDATE auth_users SET platform_admin=false WHERE id=$1 AND platform_admin", actor)
		})
		update("UPDATE auth_users SET platform_admin=true WHERE id=$1 AND NOT platform_admin", actor)
	}
	var released time.Time
	if err := f.Owner.QueryRowContext(ctx, "SELECT released_at FROM machine_reservations WHERE machine_id=$1", first.MachineID).Scan(&released); err != nil {
		t.Fatal(err)
	}
	exchange(func() {
		update("UPDATE machine_reservations SET released_at=NULL WHERE machine_id=$1 AND released_at IS NOT NULL", first.MachineID)
	})
	update("UPDATE machine_reservations SET released_at=$1 WHERE machine_id=$2 AND released_at IS NULL", released, first.MachineID)
	// Change the original command and restart independently. The final
	// snapshot must revisit both generations even with a valid signature.
	for _, command := range []Command{first, head} {
		var original string
		if err := f.Owner.QueryRowContext(ctx, "SELECT payload::text FROM outbox_events WHERE operation_id=$1 AND operation_revision=0", command.OperationID).Scan(&original); err != nil {
			t.Fatal(err)
		}
		changed := command
		for _, digit := range "012" {
			changed.AssignmentID = strings.Repeat(string(digit), 32)
			if changed.AssignmentID != first.AssignmentID && changed.AssignmentID != head.AssignmentID {
				break
			}
		}
		if !changed.Valid() || changed.SHA256() == command.SHA256() {
			t.Fatal("expected a valid replacement with a different command digest")
		}
		replace := func(from, to string) {
			t.Helper()
			update(`UPDATE outbox_events SET payload=jsonb_set(payload,'{assignment_id}',to_jsonb($1::text))
 WHERE operation_id=$2 AND operation_revision=0 AND payload->>'assignment_id'=$3`, to, command.OperationID, from)
		}
		exchange(func() { replace(command.AssignmentID, changed.AssignmentID) })
		replace(changed.AssignmentID, command.AssignmentID)
		var restored string
		if err := f.Owner.QueryRowContext(ctx, "SELECT payload::text FROM outbox_events WHERE operation_id=$1 AND operation_revision=0", command.OperationID).Scan(&restored); err != nil || restored != original {
			t.Fatal("command history not restored", err)
		}
	}
	t.Log("restarted issuers withheld signed replies after original and restart command changes")
	exchange(nil) // valid signature over a different anchor at the fourth lookup
	exchange(nil) // original custody must still verify
	t.Log("changed signed custody digest withheld the response before the final scope request")
	t.Log("restarted issuers withheld signed replies after either administrator demotion and reservation drift")
	var count int
	if err := f.Owner.QueryRowContext(ctx, "SELECT count(*) FROM audit_events WHERE action='node.inventory.export'").Scan(&count); err != nil || count != 1 {
		t.Fatal("expected exactly one authorized export", count, err)
	}
	if len(seen) != assignmentIssuerRuns {
		t.Fatal("expected nine distinct assignment challenges")
	}
	t.Logf("%s assignment issuer signatures rejected for the opposite purpose", purpose)
	t.Log("nine fresh assignment issuers checked one retained export")
	t.Log("issuer anchor recovered from independently pinned file")
	t.Log("assignment publication refused collisions and reuse")
}

func exchangeAssignmentChallenge(t *testing.T, setup assignmentRestartSetup, expected assignmentIssuerAnchor, request jointtest.OrdinaryChallenge, scope teardownReviewScope, authority teardownAssignmentAuthority, key ed25519.PrivateKey, message []byte, lastScope func(), changedCustody bool) []byte {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestTeardownAssignmentIssuerRestart$")
	cmd.Env = []string{"SHAPEBOX_TEST_ASSIGNMENT_RESPONDER=1", "GORACE=atexit_sleep_ms=0"}
	selector, provision, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer selector.Close()
	defer provision.Close()
	cmd.ExtraFiles = []*os.File{selector}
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
		t.Fatal("starting assignment responder")
	}
	defer func() {
		if cmd.ProcessState == nil {
			cancel()
			cmd.Wait()
		}
	}()
	selector.Close()
	send := json.NewEncoder(in)
	receive := json.NewDecoder(io.LimitReader(out, 1<<20))
	if json.NewEncoder(provision).Encode(setup) != nil || provision.Close() != nil || send.Encode(request) != nil {
		t.Fatal("provisioning assignment responder")
	}
	read := func(kind string) restartFrame {
		t.Helper()
		var frame restartFrame
		if receive.Decode(&frame) != nil || frame.Kind != kind {
			t.Fatal("missing assignment responder stage", kind)
		}
		return frame
	}
	// The witness fixture rejects duplicate challenges across all children.
	lookups := 0
	check := func() {
		t.Helper()
		for range 2 {
			for range 2 {
				m := read("witness")
				tip, sig, err := authority.Fetch(ctx, m.Node, m.Nonce)
				if err != nil || tip != expected.Expected.Successor.Anchor || send.Encode(restartFrame{Tip: tip, Data: sig}) != nil {
					t.Fatal("assignment witness")
				}
			}
			if changedCustody && lookups == 3 {
				// The fourth custody proof must fail before asking the
				// supervisor for scope. The next frame must be refusal.
				return
			}
			read("scope")
			lookups++
			if lookups == 4 && lastScope != nil {
				lastScope()
			}
			if send.Encode(scope) != nil {
				t.Fatal("sending current scope")
			}
		}
	}
	check()
	if !bytes.Equal(read("sign").Data, message) || send.Encode(ed25519.Sign(key, message)) != nil {
		t.Fatal("unexpected assignment signature request")
	}
	check()
	var sig []byte
	if lastScope != nil || changedCustody {
		if read("refused").Data != nil {
			t.Fatal("unexpected data on refusal")
		}
	} else {
		sig = read("answer").Data
		if !ed25519.Verify(expected.ResponseKey[:], message, sig) {
			t.Fatal("invalid assignment response")
		}
	}
	in.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatal("assignment responder did not exit cleanly")
	}
	return sig
}

func runAssignmentResponder(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	var setup assignmentRestartSetup
	selector := os.NewFile(3, "assignment-issuer")
	raw, err := io.ReadAll(io.LimitReader(selector, 65537))
	if selector.Close() != nil || err != nil || len(raw) > 65536 || json.Unmarshal(raw, &setup) != nil {
		t.Fatal("invalid assignment setup")
	}
	clear(raw)
	if setup.Purpose != restartReview && setup.Purpose != restartPreApply {
		t.Fatal("invalid assignment issuer purpose")
	}
	receive := json.NewDecoder(io.LimitReader(os.Stdin, 1<<20))
	send := json.NewEncoder(os.Stdout)
	var request jointtest.OrdinaryChallenge
	if receive.Decode(&request) != nil || setup.Owner == setup.Reader {
		t.Fatal("invalid assignment challenge or roles")
	}
	// A socket failure or invalid signature must not count as refusal of a
	// correctly signed substitution. Validate every transport reply here.
	reads := 0
	fetch := func(step context.Context, nonce [32]byte) (assignmentCustodyProof, []byte, error) {
		proof, sig, err := setup.CustodySocket.fetch(step, nonce)
		msg, encodeErr := proof.message(nonce, setup.CustodianKey)
		if err != nil || encodeErr != nil || !ed25519.Verify(setup.CustodianKey[:], msg, sig) {
			t.Fatal("invalid fixture custody reply")
		}
		reads++
		return proof, sig, nil
	}
	custody := assignmentCustodyAuthority{Key: setup.CustodianKey, Installation: setup.Installation, Challenge: setup.Challenge, Fetch: fetch}
	var call func(restartFrame, any)
	file, source, err := custody.openIssuer(ctx, setup.AnchorPath, setup.PlanSHA256, func(context.Context) (teardownReviewScope, error) {
		var scope teardownReviewScope
		call(restartFrame{Kind: "scope"}, &scope)
		return scope, nil
	})
	if err != nil {
		t.Fatal("opening assignment anchor")
	}
	defer file.close()
	open := func(url, role string) *sql.DB {
		cfg, err := pgx.ParseConfig(url)
		if err != nil || cfg.User != role {
			t.Fatal("assignment login")
		}
		cfg.Database = setup.Database
		cfg.RuntimeParams["search_path"] = file.Pins.Scope.Schema
		db := stdlib.OpenDB(*cfg)
		db.SetMaxOpenConns(1)
		t.Cleanup(func() {
			if db.Close() != nil {
				t.Error("closing assignment pool")
			}
		})
		var ok bool
		if err := db.QueryRowContext(ctx, `SELECT current_user=$1 AND current_database()=$2 AND current_schema()=$3 AND NOT rolsuper FROM pg_roles WHERE rolname=current_user`, role, setup.Database, file.Pins.Scope.Schema).Scan(&ok); err != nil || !ok {
			t.Fatal("wrong assignment pool")
		}
		return db
	}
	owner, reader := open(setup.OwnerURL, setup.Owner), open(setup.ReaderURL, setup.Reader)
	call = func(frame restartFrame, reply any) {
		t.Helper()
		if owner.Stats().InUse != 0 || reader.Stats().InUse != 0 || send.Encode(frame) != nil || receive.Decode(reply) != nil {
			t.Fatal("assignment callback exchange")
		}
	}
	authority := teardownAssignmentAuthority{Retained: file.Pins.Tip, Witness: file.Witness[:],
		Fetch: func(_ context.Context, node string, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
			var reply restartFrame
			call(restartFrame{Kind: "witness", Node: node, Nonce: nonce}, &reply)
			return reply.Tip, reply.Data, nil
		}}
	signs := 0
	sign := func(_ context.Context, message []byte) ([]byte, error) {
		signs++
		var sig []byte
		call(restartFrame{Kind: "sign", Data: message}, &sig)
		return sig, nil
	}
	got, sig, err := file.answerReopened(ctx, NewStore(owner), NewStore(reader), authority, source, sign, request.Nonce, request.Plan, setup.IssuerPath, setup.PlanPath, setup.Purpose == restartPreApply)
	if reads != assignmentCustodyReads {
		t.Fatal("missing custody challenge", reads)
	}
	if err == ErrConflict && signs == 1 && teardownExportLive(ctx, file.Expected.IssuedAt, file.Expected.ExpiresAt, time.Now().Unix()) && got == (teardownproof.Revalidation{}) && sig == nil {
		if send.Encode(restartFrame{Kind: "refused"}) != nil {
			t.Fatal("sending assignment refusal")
		}
		return
	}
	if err != nil || signs != 1 || got != file.Expected || send.Encode(restartFrame{Kind: "answer", Data: sig}) != nil {
		t.Fatal("reopened assignment issuer failed")
	}
}
