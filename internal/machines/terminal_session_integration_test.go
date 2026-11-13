//go:build integration

package machines

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/auth"
	"github.com/ccycv/agents-cloud/internal/guestpty"
)

func terminalTestPrincipal(t *testing.T, db *sql.DB, ctx context.Context, user string) auth.Principal {
	t.Helper()
	var token [32]byte
	if _, e := rand.Read(token[:]); e != nil {
		t.Fatal(e)
	}
	session := hex.EncodeToString(token[:16])
	expires := time.Now().UTC().Add(time.Hour)
	if _, e := db.ExecContext(ctx, `INSERT INTO auth_sessions(id,user_id,token_hash,expires_at) VALUES($1,$2,$3,$4)`, session, user, token[:], expires); e != nil {
		t.Fatal(e)
	}
	return auth.Principal{User: auth.User{ID: user}, SessionID: session, ExpiresAt: expires}
}
func terminalTestSpec() guestpty.OpenSpec {
	return guestpty.OpenSpec{Rows: 24, Cols: 80, IdleTimeoutMS: 60000, MaxLifetimeMS: 120000}
}

func TestTerminalSessionImmutableReplayAndPrivateMetadata(t *testing.T) {
	s, db, ctx, _, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	spec := terminalTestSpec()
	rec, replay, e := s.CreateTerminal(ctx, p, execProject, start.MachineID, "terminal-create", spec)
	if e != nil || replay {
		t.Fatal(rec, replay, e)
	}
	again, replay, e := s.CreateTerminal(ctx, p, execProject, start.MachineID, "terminal-create", spec)
	if e != nil || !replay || !reflect.DeepEqual(rec, again) {
		t.Fatal("immutable replay", again, replay, e)
	}
	changed := spec
	changed.Cols++
	if _, _, e = s.CreateTerminal(ctx, p, execProject, start.MachineID, "terminal-create", changed); !errors.Is(e, ErrConflict) {
		t.Fatal("changed spec accepted", e)
	}
	other := terminalTestPrincipal(t, db, ctx, "operator")
	if _, _, e = s.CreateTerminal(ctx, other, execProject, start.MachineID, "terminal-create", spec); e == nil {
		t.Fatal("request adopted by another auth session")
	}
	if _, e = s.GetTerminal(ctx, other, execProject, start.MachineID, rec.ID); e == nil {
		t.Fatal("terminal adopted by another auth session")
	}
	for _, user := range []string{"viewer", "foreign", "admin"} {
		actor := terminalTestPrincipal(t, db, ctx, user)
		if _, _, e = s.CreateTerminal(ctx, actor, execProject, start.MachineID, "denied-"+user, spec); !errors.Is(e, ErrUnauthorized) {
			t.Fatal("nonmanager admitted", user, e)
		}
		if _, e = s.GetTerminal(ctx, actor, execProject, start.MachineID, rec.ID); !errors.Is(e, ErrUnauthorized) {
			t.Fatal("nonmanager read", user, e)
		}
	}
	raw, e := json.Marshal(rec)
	if e != nil {
		t.Fatal(e)
	}
	for _, field := range []string{`"data"`, `"writer_lease"`, `"stdout"`, `"stderr"`, `"transcript"`} {
		if bytes.Contains(raw, []byte(field)) {
			t.Fatal("private field in terminal metadata", field)
		}
	}
}

func TestTerminalEveryOperationRechecksLiveSessionAndMembership(t *testing.T) {
	for _, cause := range []string{"expired", "revoked", "wrong-user", "demoted", "pruned"} {
		t.Run(cause, func(t *testing.T) {
			s, db, ctx, _, start, _ := execStoreFixture(t)
			p := terminalTestPrincipal(t, db, ctx, "operator")
			spec := terminalTestSpec()
			rec, _, e := s.CreateTerminal(ctx, p, execProject, start.MachineID, "terminal", spec)
			if e != nil {
				t.Fatal(e)
			}
			switch cause {
			case "pruned":
				_, e = db.ExecContext(ctx, `DELETE FROM auth_sessions WHERE id=$1`, p.SessionID)
			case "expired":
				_, e = db.ExecContext(ctx, `UPDATE auth_sessions SET expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, p.SessionID)
			case "revoked":
				_, e = db.ExecContext(ctx, `UPDATE auth_sessions SET revoked_at=clock_timestamp() WHERE id=$1`, p.SessionID)
			case "wrong-user":
				_, e = db.ExecContext(ctx, `UPDATE auth_sessions SET user_id='viewer' WHERE id=$1`, p.SessionID)
			case "demoted":
				_, e = db.ExecContext(ctx, `UPDATE project_memberships SET role='viewer' WHERE project_id=$1 AND user_id='operator'`, execProject)
			}
			if e != nil {
				t.Fatal(e)
			}
			// p is deliberately stale and still claims a live session.
			if _, _, e = s.CreateTerminal(ctx, p, execProject, start.MachineID, "terminal", spec); !errors.Is(e, ErrUnauthorized) {
				t.Fatal("replay trusted stale principal", e)
			}
			if _, e = s.GetTerminal(ctx, p, execProject, start.MachineID, rec.ID); !errors.Is(e, ErrUnauthorized) {
				t.Fatal("read trusted stale principal", e)
			}
			if _, e = s.BindTerminalEpoch(ctx, p, execProject, start.MachineID, rec.ID, strings.Repeat("a", 32)); !errors.Is(e, ErrUnauthorized) {
				t.Fatal("epoch trusted stale principal", e)
			}
			if _, e = s.RecordTerminalPhase(ctx, p, execProject, start.MachineID, rec.ID, "pending_epoch", "uncertain", rec.Revision, nil); !errors.Is(e, ErrUnauthorized) {
				t.Fatal("transition trusted stale principal", e)
			}
			if _, e = s.CloseTerminal(ctx, p, execProject, start.MachineID, rec.ID); !errors.Is(e, ErrUnauthorized) {
				t.Fatal("close trusted stale principal", e)
			}
		})
	}
}

func TestTerminalConcurrentGuestSessionLimit(t *testing.T) {
	s, db, ctx, _, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	type outcome struct {
		record TerminalSession
		err    error
	}
	results := make(chan outcome, 8)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			r, _, e := s.CreateTerminal(ctx, p, execProject, start.MachineID, fmt.Sprintf("parallel-%d", i), terminalTestSpec())
			results <- outcome{r, e}
		}(i)
	}
	wg.Wait()
	close(results)
	accepted := []TerminalSession{}
	for r := range results {
		if r.err == nil {
			accepted = append(accepted, r.record)
		} else if !errors.Is(r.err, ErrConflict) && !errors.Is(r.err, ErrQuotaExceeded) {
			t.Fatal("unexpected admission error", r.err)
		}
	}
	if len(accepted) != 4 {
		t.Fatalf("accepted %d simultaneous sessions, want 4", len(accepted))
	}
	if _, e := s.CloseTerminal(ctx, p, execProject, start.MachineID, accepted[0].ID); e != nil {
		t.Fatal(e)
	}
	if _, _, e := s.CreateTerminal(ctx, p, execProject, start.MachineID, "after-close", terminalTestSpec()); e != nil {
		t.Fatal("closed session retained live slot", e)
	}
}

func TestTerminalCurrentRuntimePolicyRechecked(t *testing.T) {
	for _, cause := range []string{"policy", "maintenance", "stopped", "generation"} {
		t.Run(cause, func(t *testing.T) {
			s, db, ctx, _, start, _ := execStoreFixture(t)
			p := terminalTestPrincipal(t, db, ctx, "operator")
			spec := terminalTestSpec()
			rec, _, e := s.CreateTerminal(ctx, p, execProject, start.MachineID, "terminal", spec)
			if e != nil {
				t.Fatal(e)
			}
			switch cause {
			case "policy":
				_, e = db.ExecContext(ctx, `UPDATE node_artifact_policies SET revoked_at=clock_timestamp() WHERE id=$1`, start.Template.ArtifactPolicyID)
			case "maintenance":
				_, e = db.ExecContext(ctx, `UPDATE node_capacities SET maintenance=true WHERE node_id=$1`, start.NodeID)
			case "stopped":
				_, e = db.ExecContext(ctx, `UPDATE machines SET desired_state='stopped' WHERE id=$1`, start.MachineID)
			case "generation":
				_, e = db.ExecContext(ctx, `UPDATE nodes SET reported_generation=$2 WHERE id=$1`, start.NodeID, strings.Repeat("f", 64))
			}
			if e != nil {
				t.Fatal(e)
			}
			if _, _, e = s.CreateTerminal(ctx, p, execProject, start.MachineID, "terminal", spec); e == nil {
				t.Fatal("stale runtime replay admitted")
			}
			if _, e = s.GetTerminal(ctx, p, execProject, start.MachineID, rec.ID); e == nil {
				t.Fatal("stale runtime read admitted")
			}
			if _, e = s.BindTerminalEpoch(ctx, p, execProject, start.MachineID, rec.ID, strings.Repeat("a", 32)); e == nil {
				t.Fatal("stale runtime epoch bind admitted")
			}
			if _, e = s.RecordTerminalPhase(ctx, p, execProject, start.MachineID, rec.ID, "pending_epoch", "uncertain", rec.Revision, nil); e == nil {
				t.Fatal("stale runtime phase admitted")
			}
		})
	}
}

func TestTerminalEpochAndPhaseProofRemainBoundToOriginalOpen(t *testing.T) {
	s, db, ctx, _, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	r, _, e := s.CreateTerminal(ctx, p, execProject, start.MachineID, "phases", terminalTestSpec())
	if e != nil {
		t.Fatal(e)
	}
	originalID, originalOpenID, originalSpec := r.ID, r.OpenID, r.OpenSpec
	if r.Revision != 1 {
		t.Fatal("initial revision", r.Revision)
	}
	if _, e = r.OpenRequest(); e == nil {
		t.Fatal("unbound epoch produced valid open")
	}
	r, e = s.BindTerminalEpoch(ctx, p, execProject, start.MachineID, r.ID, strings.Repeat("a", 32))
	if e != nil || r.Phase != "opening" {
		t.Fatal(r, e)
	}
	if r.Revision != 2 {
		t.Fatal("epoch bind revision", r.Revision)
	}
	q, e := r.OpenRequest()
	if e != nil {
		t.Fatal(e)
	}
	hash, e := q.SHA256()
	if e != nil {
		t.Fatal(e)
	}
	proof := guestpty.Result{Version: guestpty.Version, SessionID: r.ID, AgentEpoch: r.AgentEpoch, RequestSHA256: hash, Status: "running", WriterLease: strings.Repeat("b", 32), NextSequence: 1, Rows: 24, Cols: 80}
	for _, mutation := range []string{"hash", "session", "epoch", "lease", "sequence", "status"} {
		bad := proof
		switch mutation {
		case "hash":
			bad.RequestSHA256 = strings.Repeat("c", 64)
		case "session":
			bad.SessionID = strings.Repeat("c", 32)
		case "epoch":
			bad.AgentEpoch = strings.Repeat("c", 32)
		case "lease":
			bad.WriterLease = ""
		case "sequence":
			bad.NextSequence = 0
		case "status":
			bad.Status = "closed"
			bad.Closed = true
		}
		if _, e = s.RecordTerminalPhase(ctx, p, execProject, start.MachineID, r.ID, "opening", "open", r.Revision, &bad); e == nil {
			t.Fatal("invalid open proof accepted", mutation)
		}
	}
	if _, e = s.BindTerminalEpoch(ctx, p, execProject, start.MachineID, r.ID, strings.Repeat("c", 32)); !errors.Is(e, ErrConflict) {
		t.Fatal("epoch rebound", e)
	}
	r, e = s.RecordTerminalPhase(ctx, p, execProject, start.MachineID, r.ID, "opening", "uncertain", r.Revision, nil)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.RecordTerminalPhase(ctx, p, execProject, start.MachineID, r.ID, "opening", "open", r.Revision, &proof); !errors.Is(e, ErrConflict) {
		t.Fatal("stale phase CAS accepted", e)
	}
	r, e = s.RecordTerminalPhase(ctx, p, execProject, start.MachineID, r.ID, "uncertain", "open", r.Revision, &proof)
	if e != nil || r.Phase != "open" {
		t.Fatal(r, e)
	}
	if _, e = s.RecordTerminalPhase(ctx, p, execProject, start.MachineID, r.ID, "open", "opening", r.Revision, nil); !errors.Is(e, ErrInvalid) {
		t.Fatal("backward transition accepted", e)
	}

	// A delayed transition from an earlier open phase must not match a later
	// open phase after recovery, even though the phase string is identical.
	oldOpenRevision := r.Revision
	r, e = s.RecordTerminalPhase(ctx, p, execProject, start.MachineID, r.ID, "open", "uncertain", oldOpenRevision, nil)
	if e != nil {
		t.Fatal(e)
	}
	if r.Revision != oldOpenRevision+1 {
		t.Fatal("uncertain did not advance revision")
	}
	uncertainRevision := r.Revision
	r, e = s.RecordTerminalPhase(ctx, p, execProject, start.MachineID, r.ID, "uncertain", "open", uncertainRevision, &proof)
	if e != nil {
		t.Fatal(e)
	}
	if r.Revision != uncertainRevision+1 {
		t.Fatal("recovery did not advance revision")
	}
	if _, e = s.RecordTerminalPhase(ctx, p, execProject, start.MachineID, r.ID, "open", "uncertain", oldOpenRevision, nil); !errors.Is(e, ErrConflict) {
		t.Fatal("delayed transition crossed phase ABA", e)
	}
	if _, e = s.RecordTerminalPhase(ctx, p, execProject, start.MachineID, r.ID, "uncertain", "open", uncertainRevision, &proof); !errors.Is(e, ErrConflict) {
		t.Fatal("stale successful retry accepted", e)
	}
	recovered, e := s.GetTerminal(ctx, p, execProject, start.MachineID, r.ID)
	if e != nil || recovered.Revision != r.Revision || recovered.Phase != "open" {
		t.Fatal("Get failed to recover current phase after stale retry", e)
	}
	raw, e := json.Marshal(r)
	if e != nil || bytes.Contains(raw, []byte(proof.WriterLease)) {
		t.Fatal("lease persisted in metadata", e)
	}
	if r.ID != originalID || r.OpenID != originalOpenID || r.OpenSpec != originalSpec {
		t.Fatal("immutable open changed")
	}
	replay, replayed, e := s.CreateTerminal(ctx, p, execProject, start.MachineID, "phases", originalSpec)
	if e != nil || !replayed || replay.OpenID != originalOpenID || replay.AgentEpoch != r.AgentEpoch || replay.Phase != "open" {
		t.Fatal("replay changed open", e)
	}
	r, e = s.CloseTerminal(ctx, p, execProject, start.MachineID, r.ID)
	if e != nil || r.Phase != "closed" {
		t.Fatal(r, e)
	}
	if _, e = s.RecordTerminalPhase(ctx, p, execProject, start.MachineID, r.ID, "uncertain", "open", r.Revision, &proof); e == nil {
		t.Fatal("closed session reopened")
	}
	if _, e = s.CloseTerminal(ctx, p, execProject, start.MachineID, r.ID); e != nil {
		t.Fatal("close not idempotent", e)
	}
}

func TestTerminalProjectLimitIncludesClosedMetadata(t *testing.T) {
	s, db, ctx, _, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	r, _, e := s.CreateTerminal(ctx, p, execProject, start.MachineID, "quota-original", terminalTestSpec())
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.CloseTerminal(ctx, p, execProject, start.MachineID, r.ID); e != nil {
		t.Fatal(e)
	}
	_, e = db.ExecContext(ctx, `INSERT INTO terminal_sessions(id,open_id,project_id,machine_id,user_id,auth_session_id,node_id,start_operation_id,start_command_sha256,assignment_id,node_generation_sha256,machine_generation,assignment_epoch,open_spec,phase,request_key,request_sha256,created_at,expires_at)
 SELECT md5('terminal-id-'||i::text),md5('terminal-open-'||i::text),project_id,machine_id,user_id,auth_session_id,node_id,start_operation_id,start_command_sha256,assignment_id,node_generation_sha256,machine_generation,assignment_epoch,open_spec,'closed','quota-fill-'||i::text,request_sha256,created_at,expires_at FROM terminal_sessions CROSS JOIN generate_series(1,1023) i WHERE id=$1`, r.ID)
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = s.CreateTerminal(ctx, p, execProject, start.MachineID, "quota-over", terminalTestSpec()); !errors.Is(e, ErrQuotaExceeded) {
		t.Fatal("closed metadata bypassed project bound", e)
	}
	if _, replayed, e := s.CreateTerminal(ctx, p, execProject, start.MachineID, "quota-original", terminalTestSpec()); e != nil || !replayed {
		t.Fatal("quota blocked existing replay", e)
	}
}
