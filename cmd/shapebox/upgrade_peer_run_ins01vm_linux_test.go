//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/upgradegrant"
	"github.com/shapehost/shapebox/migrations"
)

const (
	ins01ForwardCycle  = "inspect-v1,40f7d005940b4f5af11bda1d2874cc4837237303,d7fc9616897ab15d486a918cf97613af65d29661fc5a65cfc688b80640ebfdad"
	ins01ForwardPermit = "shapebox/ins01-ordinary-launch-test/v1\x00"
)

// Received from the guest media program over its inherited private socket.
// The inputs contain neither session credentials nor a caller-selected path.
type ins01ParentApproval struct {
	Pair, Completion, Generation, Node, Fingerprint, Leaf, Actor, Login string
	Approval, Review, Permit                                            string
}
type ins01ParentResult struct {
	Terminal upgradegrant.Terminal
	Review   string
}

func (p ins01ParentApproval) checked(actor string) (serviceinstall.INS01VMEnrollment, error) {
	var zero serviceinstall.INS01VMEnrollment
	var a struct {
		Actor, Class, KeySHA256, TargetPolicySHA256 string
		Proposal                                    machines.UpgradeAuthorizationInput
	}
	if p.Pair != ins01EligibleReview || actor != p.Actor || actor == p.Login || !ins01Actor.MatchString(actor) || !ins01Actor.MatchString(p.Login) || !ins01Actor.MatchString(p.Node) ||
		!ins01ExpectedPin(p.Completion) || !ins01ExpectedPin(p.Generation) || !ins01ExpectedPin(p.Fingerprint) ||
		!ins01ExpectedPin(p.Review) || p.Review != ins01Digest([]byte(p.Approval)) || len(p.Approval) > 16384 ||
		p.Permit != ins01Digest([]byte(ins01ForwardPermit+p.Pair+p.Completion+p.Generation+p.Review)) ||
		len(p.Leaf) == 0 || len(p.Leaf) > 32768 || json.Unmarshal([]byte(p.Approval), &a) != nil {
		return zero, errINS01Peer
	}
	raw, err := json.Marshal(a)
	q := a.Proposal
	if err != nil || !bytes.Equal(raw, []byte(p.Approval)) || a.Actor != actor || a.Class != "ii" ||
		!ins01ExpectedPin(a.KeySHA256) || !ins01ExpectedPin(a.TargetPolicySHA256) || q.NodeID != p.Node ||
		q.InstallSHA256 != p.Completion || q.GenerationSHA256 != p.Generation || q.ManifestSHA256 != ins01ForwardManifest ||
		q.ValiditySeconds != 600 || !ins01Actor.MatchString(q.PolicyID) {
		return zero, errINS01Peer
	}
	cert, err := hex.DecodeString(p.Leaf)
	if err != nil || hex.EncodeToString(cert) != p.Leaf || ins01Digest(cert) != p.Fingerprint {
		return zero, errINS01Peer
	}
	return serviceinstall.INS01VMEnrollment{Node: p.Node, Generation: p.Generation, Fingerprint: sha256.Sum256(cert), LeafDER: cert, CycleApproval: ins01ForwardCycle}, nil
}

// Check the reviewed login event independently before arming any service
// transition. The control plane later binds its own reviewer to the session.
func (p ins01ParentApproval) operatorActive(ctx context.Context, db *sql.DB) bool {
	var count, exact int
	const q = `SELECT count(*), count(*) FILTER(WHERE a.authn_method='password' AND a.event_id=$2)
 FROM audit_events a JOIN auth_sessions s ON a.actor_id=s.user_id AND a.auth_session_id=s.id AND a.target_id=s.id
 WHERE a.action='auth.login' AND a.actor_kind='user' AND a.platform_admin AND a.outcome='succeeded' AND
 a.target_kind='session' AND a.actor_id=$1 AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp()`
	return ctx != nil && ctx.Err() == nil && db != nil && db.QueryRowContext(ctx, q, p.Actor, p.Login).Scan(&count, &exact) == nil &&
		count == 2 && exact == 1 && ctx.Err() == nil
}

func (l *ins01Link) runInstalled(ctx context.Context, control, cp *net.UnixConn, actor string) string {
	var p ins01ParentApproval
	if l == nil || l.local == nil || l.local.public.Side != ins01Installed || l.issued.Load() || ctx == nil || ctx.Err() != nil ||
		control == nil || cp == nil || control == cp || ins01Receive(control, &p) != nil {
		return "owner-channel"
	}
	e, err := p.checked(actor)
	if err != nil {
		return "owner-permit"
	}
	live, stop := context.WithTimeout(ctx, 285*time.Second)
	defer stop()
	g, err := ins01ProtectGuest(live, control)
	if err != nil {
		return "owner-exclusion"
	}
	receipt, why := l.install(live, cp, p, e, g)
	if g.close(live) != nil && why == "" {
		return "owner-lost"
	}
	if why != "" {
		return why
	}
	if live.Err() != nil || ins01Send(control, receipt) != nil {
		return "owner-return"
	}
	return ""
}

func (l *ins01Link) install(ctx context.Context, cp *net.UnixConn, p ins01ParentApproval, e serviceinstall.INS01VMEnrollment, g *ins01GuestGuard) (ins01ParentResult, string) {
	var zero ins01ParentResult
	db, err := sql.Open("pgx", "postgresql:///sbins?host=%2Fvar%2Frun%2Fpostgresql&user=root&sslmode=disable&application_name=ins01vm_observer")
	if err != nil {
		return zero, "owner-database"
	}
	defer db.Close()
	db.SetMaxOpenConns(6)
	if migrations.Version != 118 || migrations.CheckRuntimeRole(ctx, db, "root") != nil || migrations.Verify(ctx, db) != nil {
		return zero, "owner-role"
	}
	floor, err := migrations.ReadSecurityFloor(ctx, db)
	if err != nil || floor.Floor != 0 {
		return zero, "owner-floor"
	}
	schema, err := audit.SessionSchema(ctx, db)
	if err != nil || !p.operatorActive(ctx, db) || g.proof(ctx) != nil {
		return zero, "owner-login"
	}
	s := &ins01Submitter{link: l, cp: cp, actor: p.Actor, login: p.Login, enrolled: e}
	read := func(step context.Context, node, install, key string) ([]string, error) {
		if node != e.Node || install != p.Completion || g.proof(step) != nil {
			return nil, errINS01Peer
		}
		return machines.ReadUpgradeIssuerSnapshot(step, db, "root", schema, node, install, key)
	}
	w := &ins01QualificationWitness{peer: s, approval: p, guard: g, db: db, schema: schema}
	out, why := serviceinstall.INS01Launch(ctx, serviceinstall.INS01LaunchInput{Pair: p.Pair, Completion: p.Completion, Review: p.Review, Permit: p.Permit,
		Approval: []byte(p.Approval), Enrolled: e, Read: read, Protected: g.proof, Lost: g.lost, Open: s.open, Submit: s.submit,
		ObserveQualification: w.observe})
	if why != "" {
		return zero, why
	}
	held, done := s.scope.Load(), s.confirmed.Load()
	if !w.accepted.Load() || !out.Valid() || held == nil || held.Plan != out.Plan || done == nil || !ins01ExpectedPin(done.Confirmed) || done.Confirmed == p.Review ||
		!p.operatorActive(ctx, db) || g.proof(ctx) != nil {
		return zero, "owner-confirmation"
	}
	return ins01ParentResult{out, done.Confirmed}, ""
}
