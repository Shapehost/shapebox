//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"strings"
	"testing"
	"time"
)

func terminalTransitionFixture(t *testing.T, previousLegacyDisposal ...bool) (*Store, *sql.DB, context.Context, *x509.Certificate, TransitionOperation) {
	t.Helper()
	s, db, ctx, cert, old, p, ev, artifact := transitionPreparationFixture(t, previousLegacyDisposal...)
	if err := s.ApproveCheckpointTransitionPolicy(ctx, "admin", "lab", "policy", p); err != nil {
		t.Fatal("transition policy", err)
	}
	prep, _, err := s.PrepareCheckpointTransition(ctx, "admin", execProject, old.MachineID, "prep", p.PolicyID, artifact, ev)
	if err != nil {
		t.Fatal("transition preparation", err)
	}
	if _, err = s.AcceptCheckpointTransitionPreparation(ctx, cert, prep.ID, ev.SHA256()); err != nil {
		t.Fatal("transition preparation acceptance", err)
	}
	if _, err = db.ExecContext(ctx, `UPDATE nodes SET capabilities=jsonb_build_object('runtime_profiles_generation_sha256',$1::text,'runtime_profiles',jsonb_build_array($2::text)) WHERE id=$3`, ev.TargetNodeGenerationSHA256, old.Template.EffectiveRuntimeProfile().SHA256(), old.NodeID); err != nil {
		t.Fatal("transition capabilities", err)
	}
	admitted, _, err := admitTransitionTest(ctx, s, db, old.MachineID, "admit", prep.ID)
	if err != nil {
		t.Fatal("transition admission", err)
	}
	return s, db, ctx, cert, admitted
}

// shortExpiry returns a test-issued expiry with the microsecond precision of
// server-issued instants, which come from PostgreSQL clock_timestamp(). A
// nanosecond instant would be signed into a grant but persisted truncated, so
// exact recorded-authority checks would reject it regardless of timing.
func shortExpiry(window time.Duration) time.Time {
	return time.Now().UTC().Truncate(time.Microsecond).Add(window)
}

// shortLaunch is real transition launch authority whose validity window
// closes shortly after issuance, for expiry-boundary tests.
type shortLaunch struct {
	s         *Store
	db        *sql.DB
	ctx       context.Context
	cert      *x509.Certificate
	r         TransitionOperation
	execution hostruntime.TransitionResumeExecution
	grant     executiongrant.Grant
	authority hostruntime.TransitionExecutionAuthorization
}

// withShortLaunch issues short launch authority on a fresh transition
// fixture, optionally checks that a live probe is refused while the window is
// still open, and then runs body with that authority.
//
// Only wall-clock progress decides whether an attempt counts: authorization
// refused after its window closed, or a live probe that returned after the
// window closed, proves nothing about the live boundary. Such an attempt is
// abandoned and repeated on a fresh fixture with a longer window, so loaded
// hosts exercise the same assertions instead of failing spuriously. A live
// probe that was accepted while the window was provably still open fails.
func withShortLaunch(t *testing.T, live func(shortLaunch) error, liveAccepted string, body func(shortLaunch)) {
	t.Helper()
	for window := 150 * time.Millisecond; window <= 10*time.Second; window *= 4 {
		s, db, ctx, cert, r := terminalTransitionFixture(t)
		c := r.Command
		q, _, err := s.prepareTransitionResume(ctx, cert, r.CheckpointID, c.SHA256())
		if err != nil {
			t.Fatal(err)
		}
		q.ExpiresAt = shortExpiry(window)
		raw, _ := json.Marshal(q)
		if _, err = db.ExecContext(ctx, `UPDATE checkpoint_transition_attempts SET preparation_request=$2 WHERE operation_id=$1`, c.OperationID, string(raw)); err != nil {
			t.Fatal(err)
		}
		ev := c.CheckpointTransition.Evidence
		prep := hostruntime.TransitionResumePreparation{Version: 1, CommandSHA256: c.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("2", 32), SourceProvenanceSHA256: ev.Source.ProvenanceSHA256, TargetProvenanceSHA256: ev.Target.ProvenanceSHA256, CurrentRootSHA256: transitionTestHash(ev.Target.Root), CurrentLaneSHA256: c.NodeGeneration, PayloadInventorySHA256: strings.Repeat("3", 64), PreparedAt: q.IssuedAt, ExpiresAt: q.ExpiresAt}
		execution := hostruntime.TransitionResumeExecution{Version: 1, Request: q, Preparation: prep}
		grant, err := s.authorizeTransitionResume(ctx, cert, execution)
		if err != nil {
			if errors.Is(err, ErrConflict) && !time.Now().Before(q.ExpiresAt) {
				t.Logf("%v window closed before authorization; retrying with a longer window", window)
				continue
			}
			t.Fatal(err)
		}
		x := shortLaunch{s: s, db: db, ctx: ctx, cert: cert, r: r, execution: execution, grant: grant, authority: hostruntime.TransitionExecutionAuthorization{Version: 1, Execution: execution, Grant: grant}}
		if live != nil {
			err = live(x)
			if !time.Now().Before(grant.Payload.ExpiresAt) {
				t.Logf("%v window closed during the live probe; retrying with a longer window", window)
				continue
			}
			if err == nil {
				t.Fatal(liveAccepted)
			}
		}
		body(x)
		return
	}
	t.Fatal("host too slow to issue and probe short launch authority within 10s")
}

func TestTransitionTerminalIssuedReceiptRetainsAllHolds(t *testing.T) {
	s, db, ctx, cert, admitted := terminalTransitionFixture(t)
	expected := transitionExpectedOwner(admitted)
	op, replay, err := s.requestTransitionTerminal(ctx, "admin", execProject, admitted.Command.MachineID, "terminal", "never_launched", expected)
	if err != nil || replay {
		t.Fatal("request", err)
	}
	again, replay, err := s.requestTransitionTerminal(ctx, "admin", execProject, admitted.Command.MachineID, "terminal", "never_launched", expected)
	if err != nil || !replay || again.Command.SHA256() != op.Command.SHA256() {
		t.Fatal("request replay", err)
	}
	if _, _, err = s.prepareTransitionResume(ctx, cert, admitted.CheckpointID, admitted.Command.SHA256()); err == nil {
		t.Fatal("terminal fence still issues launch preparation")
	}
	q, prepareGrant, err := s.prepareTransitionTerminal(ctx, cert, op.Command.OperationID, op.Command.SHA256())
	if err != nil {
		t.Fatal("prepare", err)
	}
	if prepareGrant.Payload.Scope != executiongrant.CheckpointTransitionTerminalPrepareScope {
		t.Fatal("wrong scope")
	}
	prep := hostruntime.TransitionTerminalPreparation{Version: 1, CommandSHA256: op.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("7", 32), InventorySHA256: strings.Repeat("8", 64), PreparedAt: q.IssuedAt, ExpiresAt: q.ExpiresAt}
	execution := hostruntime.TransitionTerminalExecution{Command: op.Command, Preparation: prep}
	grant, err := s.authorizeTransitionTerminal(ctx, cert, execution)
	if err != nil {
		t.Fatal("authorize", err)
	}
	againGrant, err := s.authorizeTransitionTerminal(ctx, cert, execution)
	if err != nil || againGrant.Signature != grant.Signature {
		t.Fatal("grant replay", err)
	}
	if err = executiongrant.VerifyCheckpointFor(s.signer.PublicKey(), grant, executiongrant.CheckpointTransitionResumeScope, execution.SHA256(), admitted.Command.NodeID, admitted.Command.NodeGeneration, op.Command.OperationID, time.Now().UTC()); err == nil {
		t.Fatal("terminal authority authorizes launch")
	}
	result := hostruntime.TransitionTerminalResult{Version: 1, Command: op.Command, Preparation: prep, QuarantineSHA256: strings.Repeat("9", 64), RetainedDiskMiB: 0, CompletedAt: time.Now().UTC()}
	if !result.ValidFor(op.Command) {
		t.Fatal("result fixture")
	}
	// Historical completion cannot be erased by later policy revocation.
	if err = s.RevokeCheckpointTransitionPolicy(ctx, "admin", op.Command.Resume.Policy.PolicyID); err != nil {
		t.Fatal(err)
	}
	done, replay, err := s.completeTransitionTerminal(ctx, cert, result)
	if err != nil || replay || done.Result == nil {
		t.Fatal("complete", err)
	}
	_, replay, err = s.completeTransitionTerminal(ctx, cert, result)
	if err != nil || !replay {
		t.Fatal("completion replay", err)
	}
	var held bool
	if err = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM machine_reservations WHERE machine_id=$1 AND compute_released_at IS NULL AND disk_released_at IS NULL AND released_at IS NULL) AND EXISTS(SELECT 1 FROM checkpoint_resume_attempts WHERE operation_id=$2 AND additional_disk_mib>0) AND NOT EXISTS(SELECT 1 FROM checkpoint_resume_copy_releases WHERE resume_operation_id=$2)`, admitted.Command.MachineID, admitted.Command.OperationID).Scan(&held); err != nil {
		t.Fatal(err)
	}
	if !held {
		t.Fatal("terminal receipt released physical debt")
	}
	changed := result
	changed.QuarantineSHA256 = strings.Repeat("f", 64)
	if _, _, err = s.completeTransitionTerminal(ctx, cert, changed); err == nil {
		t.Fatal("changed historical receipt accepted")
	}
}
func TestTransitionTerminalRefusesLiveLaunchGrant(t *testing.T) {
	s, db, ctx, cert, r := terminalTransitionFixture(t)
	q, _, err := s.prepareTransitionResume(ctx, cert, r.CheckpointID, r.Command.SHA256())
	if err != nil {
		t.Fatal(err)
	}
	ev := r.Command.CheckpointTransition.Evidence
	p := hostruntime.TransitionResumePreparation{Version: 1, CommandSHA256: r.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("2", 32), SourceProvenanceSHA256: ev.Source.ProvenanceSHA256, TargetProvenanceSHA256: ev.Target.ProvenanceSHA256, CurrentRootSHA256: transitionTestHash(ev.Target.Root), CurrentLaneSHA256: r.Command.NodeGeneration, PayloadInventorySHA256: strings.Repeat("3", 64), PreparedAt: q.IssuedAt, ExpiresAt: q.ExpiresAt}
	if _, err = s.authorizeTransitionResume(ctx, cert, hostruntime.TransitionResumeExecution{Version: 1, Request: q, Preparation: p}); err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.requestTransitionTerminal(ctx, "admin", execProject, r.Command.MachineID, "terminal", "never_launched", transitionExpectedOwner(r)); err == nil {
		t.Fatal("live launch grant raced terminal")
	}
	var count int
	if err = db.QueryRowContext(ctx, `SELECT count(*) FROM checkpoint_transition_lifecycle`).Scan(&count); err != nil || count != 0 {
		t.Fatal("refusal wrote terminal history", err, count)
	}
}

func TestTransitionTerminalAcceptsAuthenticLateLaunchBeforeTerminalReceipt(t *testing.T) {
	withShortLaunch(t, nil, "", func(x shortLaunch) {
		s, ctx, cert, r, c, execution, grant := x.s, x.ctx, x.cert, x.r, x.r.Command, x.execution, x.grant
		ev := c.CheckpointTransition.Evidence
		status := runtimeReport(c, "running", true).Status
		status.StartedAt = grant.Payload.IssuedAt.Add(time.Microsecond)
		status.ProfileSHA256 = c.CheckpointTransition.ProfileSHA256
		shape := c.Template.EffectiveRuntimeProfile()
		status.RuntimeProfile = &shape
		status.RuntimeProfileSHA256 = shape.SHA256()
		status.GuestBootID = c.CheckpointTransition.Manifest.Source.GuestBootID
		status.Evidence.GuestBootID = status.GuestBootID
		result := hostruntime.TransitionResumeResult{Version: 1, ExecutionSHA256: execution.SHA256(), Command: *c.CheckpointTransition, Status: status, Runtime: checkpoint.RuntimeIdentity{OperationID: c.OperationID, CommandSHA256: c.SHA256(), HostBootID: ev.Target.Compatibility.HostBootID, PID: 100, StartTicks: 1, CgroupDevice: 1, CgroupInode: 2}, CompletedAt: status.StartedAt.Add(time.Microsecond)}
		time.Sleep(time.Until(grant.Payload.ExpiresAt) + time.Millisecond)
		terminal, _, err := s.requestTransitionTerminal(ctx, "admin", execProject, c.MachineID, "terminal", "never_launched", transitionExpectedOwner(r))
		if err != nil {
			t.Fatal("terminal after grant expiry", err)
		}
		complete, _, err := s.completeTransitionResume(ctx, cert, result)
		if err != nil || complete.Result == nil {
			t.Fatal("late valid launch stranded", err)
		}
		if _, _, err = s.prepareTransitionTerminal(ctx, cert, terminal.Command.OperationID, terminal.Command.SHA256()); err == nil {
			t.Fatal("stale claimed-owner terminal still authorized")
		}
		dead, _, err := s.requestTransitionTerminal(ctx, "admin", execProject, c.MachineID, "dead", "dead_exit", transitionExpectedOwner(complete))
		if err != nil || !dead.Command.Valid() {
			t.Fatal("actual running terminal unavailable", err)
		}
	})
}

func TestTransitionTerminalBindsUnacknowledgedActualLaunch(t *testing.T) {
	withShortLaunch(t, nil, "", func(x shortLaunch) {
		s, ctx, cert, r, c, execution, grant := x.s, x.ctx, x.cert, x.r, x.r.Command, x.execution, x.grant
		ev := c.CheckpointTransition.Evidence
		status := runtimeReport(c, "running", true).Status
		status.StartedAt = grant.Payload.IssuedAt.Add(time.Microsecond)
		status.ProfileSHA256 = c.CheckpointTransition.ProfileSHA256
		shape := c.Template.EffectiveRuntimeProfile()
		status.RuntimeProfile = &shape
		status.RuntimeProfileSHA256 = shape.SHA256()
		status.GuestBootID = c.CheckpointTransition.Manifest.Source.GuestBootID
		status.Evidence.GuestBootID = status.GuestBootID
		result := hostruntime.TransitionResumeResult{Version: 1, ExecutionSHA256: execution.SHA256(), Command: *c.CheckpointTransition, Status: status, Runtime: checkpoint.RuntimeIdentity{OperationID: c.OperationID, CommandSHA256: c.SHA256(), HostBootID: ev.Target.Compatibility.HostBootID, PID: 100, StartTicks: 1, CgroupDevice: 1, CgroupInode: 2}, CompletedAt: status.StartedAt.Add(time.Microsecond)}
		time.Sleep(time.Until(grant.Payload.ExpiresAt) + time.Millisecond)
		identity := &hostruntime.TransitionLaunchedIdentity{Runtime: result.Runtime, PreparedSHA256: strings.Repeat("a", 64), LaunchedSHA256: strings.Repeat("b", 64)}
		op, replay, err := s.requestTransitionTerminal(ctx, "admin", execProject, c.MachineID, "unacknowledged", "dead_exit", transitionExpectedOwner(r), identity)
		if err != nil || replay || op.Command.Unacknowledged == nil {
			t.Fatal("actual launch identity request", err)
		}
		_, replay, err = s.requestTransitionTerminal(ctx, "admin", execProject, c.MachineID, "unacknowledged", "dead_exit", transitionExpectedOwner(r), identity)
		if err != nil || !replay {
			t.Fatal("exact identity replay", err)
		}
		changed := *identity
		changed.LaunchedSHA256 = strings.Repeat("c", 64)
		if _, _, err = s.requestTransitionTerminal(ctx, "admin", execProject, c.MachineID, "unacknowledged", "dead_exit", transitionExpectedOwner(r), &changed); err == nil {
			t.Fatal("idempotency changed actual launch journal")
		}
		if _, _, err = s.prepareTransitionTerminal(ctx, cert, op.Command.OperationID, op.Command.SHA256()); err != nil {
			t.Fatal("unacknowledged terminal unavailable", err)
		}
	})
}

func TestTransitionTerminalRefusesUnissuedActualLaunchIdentity(t *testing.T) {
	s, _, ctx, _, r := terminalTransitionFixture(t)
	c := r.Command
	identity := &hostruntime.TransitionLaunchedIdentity{Runtime: checkpoint.RuntimeIdentity{OperationID: c.OperationID, CommandSHA256: c.SHA256(), HostBootID: c.CheckpointTransition.Evidence.Target.Compatibility.HostBootID, PID: 100, StartTicks: 1, CgroupDevice: 1, CgroupInode: 2}, PreparedSHA256: strings.Repeat("a", 64), LaunchedSHA256: strings.Repeat("b", 64)}
	if _, _, err := s.requestTransitionTerminal(ctx, "admin", execProject, c.MachineID, "unissued", "dead_exit", transitionExpectedOwner(r), identity); err == nil {
		t.Fatal("unissued launch identity authorized terminal")
	}
}

func TestTransitionTerminalRechecksAuthorityBeforeGrant(t *testing.T) {
	for _, tc := range []struct{ name, sql string }{
		{"administrator-revoked", `UPDATE auth_users SET platform_admin=false WHERE id='admin'`},
		{"membership-revoked", `DELETE FROM project_memberships WHERE user_id='admin'`},
		{"pool-changed", `UPDATE project_quotas SET pool='different'`},
		{"target-generation-changed", `UPDATE nodes SET reported_generation=repeat('f',64)`},
		{"machine-generation-changed", `UPDATE machines SET generation=generation+1`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, db, ctx, cert, r := terminalTransitionFixture(t)
			op, _, err := s.requestTransitionTerminal(ctx, "admin", execProject, r.Command.MachineID, "terminal", "never_launched", transitionExpectedOwner(r))
			if err != nil {
				t.Fatal(err)
			}
			q, _, err := s.prepareTransitionTerminal(ctx, cert, op.Command.OperationID, op.Command.SHA256())
			if err != nil {
				t.Fatal(err)
			}
			p := hostruntime.TransitionTerminalPreparation{Version: 1, CommandSHA256: op.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("7", 32), InventorySHA256: strings.Repeat("8", 64), PreparedAt: q.IssuedAt, ExpiresAt: q.ExpiresAt}
			if _, err = db.ExecContext(ctx, tc.sql); err != nil {
				t.Fatal(err)
			}
			if _, err = s.authorizeTransitionTerminal(ctx, cert, hostruntime.TransitionTerminalExecution{Command: op.Command, Preparation: p}); err == nil {
				t.Fatal("changed authority still signed execution")
			}
			var count int
			if err = db.QueryRowContext(ctx, `SELECT count(*) FROM checkpoint_transition_execution_grants WHERE operation_id=$1`, op.Command.OperationID).Scan(&count); err != nil || count != 0 {
				t.Fatal("refusal persisted authority", err, count)
			}
		})
	}
}
