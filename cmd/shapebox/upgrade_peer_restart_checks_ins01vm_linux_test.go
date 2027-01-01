//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && (ins01rollback || (ins01interrupt && ins01crash && !ins01fleet))

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/transitiontest"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Synthetic message tests only. These do not sign, open or launch a guest,
// bind a network address, contact a custodian or authorize a transition.
func ins01HealthFixture() upgradegrant.RollbackHeartbeatRegistration {
	now := time.Now().UTC().Truncate(time.Second)
	return upgradegrant.RollbackHeartbeatRegistration{
		Node: strings.Repeat("a", 32), Certificate: [32]byte{3}, Sequence: 2,
		Expires: now.Add(time.Minute), Intent: now.Add(-time.Minute), RollbackIntent: now.Add(-time.Second),
		Generation: strings.Repeat("1", 64), SourceGeneration: strings.Repeat("2", 64),
		Binding:          upgradegrant.ReplayBinding{FromReceiptSHA256: strings.Repeat("3", 64), PlanSHA256: strings.Repeat("4", 64), AuthorizationSHA256: strings.Repeat("5", 64)},
		IssuerHeadSHA256: strings.Repeat("6", 64), RollbackIntentSHA256: strings.Repeat("7", 64),
	}
}

func TestINS01PeerRestartProgress(t *testing.T) {
	r := ins01HealthFixture()
	at := r.RollbackIntent.Add(time.Second)
	const id = "aaaabbbbccccddddeeeeffff00001111"
	g := transitiontest.QualificationLane()
	g.HelperSHA256 = strings.Split(ins01SourceCycle, ",")[2]
	artifacts := *g.Artifacts
	artifacts.Helper = g.HelperSHA256
	g.Artifacts = &artifacts
	if g.ResourceEnvelope != nil {
		envelope := *g.ResourceEnvelope
		envelope.NodeExecutableSHA256 = g.HelperSHA256
		g.ResourceEnvelope = &envelope
	}
	if !g.ValidQualificationGeneration() {
		t.Fatal("inconsistent source fixture")
	}
	r.Generation = g.SHA256()
	v := transitiontest.QualificationReceipt(g, id)
	v.StartedAt, v.CompletedAt = at.Add(2*time.Second), at.Add(3*time.Second)
	body, err := json.Marshal(v)
	if err != nil || !v.ValidQualificationEvidence() || !r.Valid() {
		t.Fatal("invalid fixture")
	}
	post := ins01RestartRow{at: at, heartbeat: at.Add(-50 * time.Millisecond), sequence: r.Sequence, epoch: 2, generation: r.Generation, invocation: strings.Repeat("b", 32), armed: true}
	old := post
	old.sequence--
	old.generation = r.SourceGeneration
	old.heartbeat = r.RollbackIntent.Add(-time.Millisecond)
	if ok, err := old.check(r, nil); ok || err != nil {
		t.Fatal("expected prior heartbeat to wait")
	}
	if ok, err := post.check(r, nil); !ok || err != nil {
		t.Fatal("missing first heartbeat")
	}
	pending := post
	pending.armed = false
	pending.at = at.Add(time.Second)
	if ok, err := pending.check(r, &post); ok || err != nil {
		t.Fatal("wait for a new challenge")
	}
	pending.challenge = id
	pending.issued = sql.NullTime{Time: pending.at, Valid: true}
	pending.expires = sql.NullTime{Time: pending.at.Add(5 * time.Minute), Valid: true}
	if ok, err := pending.check(r, &post); ok || err != nil {
		t.Fatal("premature qualification")
	}
	complete := pending
	complete.at = at.Add(4 * time.Second)
	complete.accepted = sql.NullTime{Time: complete.at, Valid: true}
	complete.valid = sql.NullTime{Time: complete.at.Add(15 * time.Minute), Valid: true}
	complete.receipt, complete.digest = body, ins01Digest(body)
	if ok, err := complete.check(r, &post); !ok || err != nil {
		t.Fatal("matching accepted result refused")
	}
	for name, change := range map[string]func(*ins01RestartRow){
		"missing_slot":             func(q *ins01RestartRow) { q.armed = false },
		"wrong_heartbeat":          func(q *ins01RestartRow) { q.heartbeat = r.RollbackIntent.Add(-time.Second) },
		"no_invocation":            func(q *ins01RestartRow) { q.invocation = "" },
		"advanced":                 func(q *ins01RestartRow) { q.sequence++ },
		"earlier":                  func(q *ins01RestartRow) { q.sequence-- },
		"old_generation":           func(q *ins01RestartRow) { q.generation = r.SourceGeneration },
		"future":                   func(q *ins01RestartRow) { q.heartbeat = at.Add(time.Millisecond) },
		"qualified_before_release": func(q *ins01RestartRow) { q.challenge = id },
		"epoch":                    func(q *ins01RestartRow) { q.epoch = 0 },
	} {
		q := post
		change(&q)
		if ok, err := q.check(r, nil); ok || err == nil {
			t.Error(name)
		}
	}
	for name, change := range map[string]func(*ins01RestartRow){
		"still_armed":         func(q *ins01RestartRow) { q.armed = true },
		"other_invocation":    func(q *ins01RestartRow) { q.invocation = strings.Repeat("c", 32) },
		"other_generation":    func(q *ins01RestartRow) { q.generation = r.SourceGeneration },
		"other_heartbeat":     func(q *ins01RestartRow) { q.heartbeat = at },
		"different_epoch":     func(q *ins01RestartRow) { q.epoch++ },
		"different_challenge": func(q *ins01RestartRow) { q.challenge = strings.Repeat("d", 32) },
		"partial":             func(q *ins01RestartRow) { q.issued.Valid = false },
		"preexisting":         func(q *ins01RestartRow) { q.issued.Time = at.Add(-time.Second) },
		"inactive":            func(q *ins01RestartRow) { q.valid.Time = q.at },
		"accepted_late":       func(q *ins01RestartRow) { q.expires.Time = q.at },
		"incomplete":          func(q *ins01RestartRow) { q.accepted.Valid = false },
		"stale":               func(q *ins01RestartRow) { q.at = r.Expires },
		"digest":              func(q *ins01RestartRow) { q.digest = r.Generation },
		"receipt":             func(q *ins01RestartRow) { q.receipt = []byte("{}"); q.digest = ins01Digest(q.receipt) },
		"missing":             func(q *ins01RestartRow) { q.receipt = nil },
	} {
		q := complete
		change(&q)
		if ok, err := q.check(r, &post); ok || err == nil {
			t.Error(name)
		}
	}
	other := transitiontest.QualificationReceipt(transitiontest.QualificationLane(), id)
	other.StartedAt, other.CompletedAt = v.StartedAt, v.CompletedAt
	different, err := json.Marshal(other)
	if err != nil || !other.ValidQualificationEvidence() || other.GenerationSHA256 == r.Generation {
		t.Fatal("inconsistent other fixture")
	}
	alternate, first, final := r, post, complete
	alternate.Generation, first.generation, final.generation = other.GenerationSHA256, other.GenerationSHA256, other.GenerationSHA256
	final.receipt, final.digest = different, ins01Digest(different)
	if ok, err := final.check(alternate, &first); ok || err == nil {
		t.Error("valid qualification for a different helper")
	}
	if (&ins01RestartWitness{}).observe(context.Background(), r, false) == nil {
		t.Fatal("incomplete witness")
	}
}
