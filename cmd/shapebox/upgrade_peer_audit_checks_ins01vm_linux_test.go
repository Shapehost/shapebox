//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01rollback

package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestINS01PeerAuditDetachedCoverage(t *testing.T) {
	signer, err := newINS01AuditSigner(ins01Digest([]byte("fixture")))
	if err != nil {
		t.Fatal("signer")
	}
	defer signer.destroy()
	other, err := newINS01AuditSigner(ins01Digest([]byte("fixture")))
	if err != nil {
		t.Fatal("second signer")
	}
	defer other.destroy()
	if signer.installation == other.installation || signer.public == other.public || signer.macID == other.macID {
		t.Fatal("independent installation")
	}
	first, err := signer.checkpoint(ins01AuditSnapshot{seq: 5, hash: [32]byte{1}})
	if err != nil {
		t.Fatal("first")
	}
	last, err := signer.checkpoint(ins01AuditSnapshot{seq: 8, hash: [32]byte{2}})
	if err != nil {
		t.Fatal("last")
	}
	verify := func(installation, key [32]byte, cs ...audit.SignedCheckpoint) bool {
		v, err := audit.NewVerifierAfterCheckpoint(t.Context(), installation, key, cs)
		return err == nil && v != nil
	}
	if !verify(signer.installation, signer.public, first, last) ||
		verify(other.installation, signer.public, first, last) || verify(signer.installation, other.public, first, last) ||
		verify(signer.installation, signer.public, last, first) || verify(signer.installation, signer.public, first, first) {
		t.Fatal("checkpoint order or identity")
	}
	for name, change := range map[string]func(*audit.SignedCheckpoint){
		"hash":      func(x *audit.SignedCheckpoint) { x.RowHash[1] ^= 1 },
		"sequence":  func(x *audit.SignedCheckpoint) { x.Seq++ },
		"mac":       func(x *audit.SignedCheckpoint) { x.MACKeyID[0] ^= 1 },
		"time":      func(x *audit.SignedCheckpoint) { x.CreatedMicros++ },
		"key":       func(x *audit.SignedCheckpoint) { x.KeyID[0] ^= 1 },
		"signature": func(x *audit.SignedCheckpoint) { x.Signature[0] ^= 1 },
	} {
		c := last
		change(&c)
		if verify(signer.installation, signer.public, first, c) {
			t.Fatal(name)
		}
	}
	held := signer.key
	signer.destroy()
	for _, v := range held {
		if v != 0 {
			t.Fatal("retained key")
		}
	}
	if _, err := signer.checkpoint(ins01AuditSnapshot{seq: 9, hash: [32]byte{1}}); err == nil {
		t.Fatal("spent signer")
	}
}

func TestINS01PeerAuditSelectEvents(t *testing.T) {
	id := func(c string) string { return strings.Repeat(c, 32) }
	reg := ins01HealthFixture()
	s := ins01AuditScope{id("e"), id("d"), reg.Node, reg.SourceGeneration, reg.Certificate}
	before := ins01AuditSnapshot{seq: 3, loginSeq: 2, session: id("b"), logged: reg.Intent.Add(-time.Second)}
	login := audit.Row{Seq: 2, EventID: s.login, ActorID: s.actor, Action: "auth.login", AuthnMethod: "password", AuthSessionID: before.session, OccurredAt: before.logged}
	fields := map[string]string{"authorization_sha256": reg.Binding.AuthorizationSHA256, "generation_sha256": reg.Generation, "plan_sha256": reg.Binding.PlanSHA256, "direction": "rollback"}
	register := audit.Row{Seq: 4, EventID: id("f"), ActorID: s.actor, Action: "node.upgrade.heartbeat.register", ActorKind: "user", PlatformAdmin: true,
		AuthnMethod: "session", AuthSessionID: before.session, TargetID: s.node, TargetKind: "node", Outcome: "succeeded", OccurredAt: reg.RollbackIntent}
	register.Details, _ = json.Marshal(fields)
	confirm := register
	confirm.Seq = 6
	confirm.EventID = id("c")
	confirm.Action = "node.upgrade.heartbeat.confirm"
	confirm.OccurredAt = register.OccurredAt.Add(time.Millisecond)
	c := upgradegrant.RollbackHeartbeatConfirmation{Registration: reg, Invocation: id("7"), AcceptedAt: confirm.OccurredAt}
	archive, ok := c.OperatorArchive()
	if !ok {
		t.Fatal("fixture confirmation")
	}
	fields["confirmation_sha256"] = ins01Digest(archive)
	confirm.Details, _ = json.Marshal(fields)
	accepted := func(r upgradegrant.RollbackHeartbeatRegistration, events ...audit.Row) bool {
		h := ins01AuditSnapshot{seq: 7, session: before.session, logged: before.logged}
		for _, e := range events {
			if !h.observe(s, e, &r, before.seq) {
				return false
			}
		}
		return h.extends(before)
	}
	if !accepted(reg, login, register, audit.Row{Seq: 5}, confirm) ||
		accepted(reg, register, confirm) || accepted(reg, login, confirm, register) || accepted(reg, login, register, register, confirm) ||
		accepted(reg, login, register, confirm, confirm) || accepted(reg, login, register) || accepted(reg, login, confirm) {
		t.Fatal("heartbeat scope or order")
	}
	h := before
	if h.observe(s, register, nil, 0) {
		t.Fatal("preexisting heartbeat")
	}
	for name, change := range map[string]func(*audit.Row){
		"event":           func(x *audit.Row) { x.EventID = register.EventID },
		"actor":           func(x *audit.Row) { x.ActorID = id("9") },
		"session":         func(x *audit.Row) { x.AuthSessionID = id("8") },
		"admin":           func(x *audit.Row) { x.PlatformAdmin = false },
		"node":            func(x *audit.Row) { x.TargetID = id("7") },
		"refused":         func(x *audit.Row) { x.Outcome = "refused" },
		"prior":           func(x *audit.Row) { x.Seq = before.seq },
		"expired":         func(x *audit.Row) { x.OccurredAt = reg.Expires },
		"early":           func(x *audit.Row) { x.OccurredAt = reg.RollbackIntent.Add(-time.Second) },
		"no digest":       func(x *audit.Row) { x.Details = register.Details },
		"wrong direction": func(x *audit.Row) { x.Details = []byte(strings.ReplaceAll(string(x.Details), "rollback", "forward")) },
		"unknown field":   func(x *audit.Row) { x.Details = []byte(strings.Replace(string(x.Details), "{", "{\"extra\":true,", 1)) },
	} {
		row := confirm
		change(&row)
		if accepted(reg, login, register, row) {
			t.Fatal(name)
		}
	}
	changed := login
	changed.AuthnMethod = "bootstrap"
	if accepted(reg, changed, register, confirm) {
		t.Fatal("bootstrap login")
	}
	for _, change := range []func(*upgradegrant.RollbackHeartbeatRegistration){
		func(x *upgradegrant.RollbackHeartbeatRegistration) { x.Certificate[1] ^= 1 },
		func(x *upgradegrant.RollbackHeartbeatRegistration) { x.SourceGeneration = ins01Digest(nil) },
		func(x *upgradegrant.RollbackHeartbeatRegistration) { x.Binding.PlanSHA256 = ins01Digest(nil) },
		func(x *upgradegrant.RollbackHeartbeatRegistration) { x.Binding.AuthorizationSHA256 = ins01Digest(nil) },
		func(x *upgradegrant.RollbackHeartbeatRegistration) { x.Generation = ins01Digest(nil) },
	} {
		r := reg
		change(&r)
		if accepted(r, login, register, confirm) {
			t.Fatal("wrong registration")
		}
	}
}

func TestINS01PeerAuditNoFallback(t *testing.T) {
	s, err := newINS01AuditSigner(ins01Digest([]byte("fixture")))
	if err != nil {
		t.Fatal("signer")
	}
	a := &ins01RollbackAudit{signer: s}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, step := range []context.Context{ctx, t.Context()} {
		if p, err := a.pins(step, ins01HealthFixture()); err == nil || len(p.Checkpoints) != 0 || !a.used || len(s.key) != 0 {
			t.Fatal("scope or reuse")
		}
	}
	if _, err := newINS01RollbackAudit(t.Context(), ins01ParentApproval{}, nil); err == nil {
		t.Fatal("missing guard")
	}
}
