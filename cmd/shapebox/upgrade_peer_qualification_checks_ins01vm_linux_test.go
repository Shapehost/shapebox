//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && !ins01rollback

package main

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/transitiontest"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Pure fixtures. Nothing contacts a guest, database or helper.
func ins01QualificationFixture(t *testing.T) (ins01QualificationPin, string, []ins01QualificationSample) {
	t.Helper()
	when := time.Now().UTC().Truncate(time.Second).Add(-5 * time.Second)
	const id = "aaaabbbbccccddddeeeeffff00001111"
	g := transitiontest.QualificationLane()
	v := transitiontest.QualificationReceipt(g, id)
	v.StartedAt, v.CompletedAt = when.Add(2*time.Second), when.Add(3*time.Second)
	body, err := json.Marshal(v)
	artifacts, artifactErr := json.Marshal(g.Artifacts)
	if err != nil || artifactErr != nil || !v.ValidQualificationEvidence() {
		t.Fatal("invalid fixture")
	}
	r := upgradegrant.HeartbeatRegistration{
		HeartbeatAttempt: upgradegrant.HeartbeatAttempt{Node: strings.Repeat("a", 32), Certificate: [32]byte{51},
			Expires: when.Add(time.Minute), Sequence: 8, Generation: g.SHA256(),
			Pending: upgradegrant.Pending{Plan: ins01Digest([]byte("plan")), Authorization: ins01Digest([]byte("authorization"))}},
		Intent: when.Add(-time.Second), SourceGeneration: ins01Digest([]byte("source")),
		TargetManifest: ins01TargetManifest, TargetHelper: g.HelperSHA256}
	pin := ins01QualificationPin{reg: r, review: when.Add(time.Second), deadline: when.Add(45 * time.Second)}
	base := ins01QualificationSample{at: when.Add(time.Millisecond), heartbeat: when, epoch: 2}
	pending := base
	pending.at, pending.challenge = when.Add(time.Second), id
	pending.issued = sql.NullTime{Time: pending.at, Valid: true}
	pending.expires = sql.NullTime{Time: pending.at.Add(5 * time.Minute), Valid: true}
	result := pending
	result.at, result.digest, result.receipt = when.Add(4*time.Second), ins01Digest(body), body
	result.accepted = sql.NullTime{Time: result.at, Valid: true}
	result.valid = sql.NullTime{Time: result.at.Add(15 * time.Minute), Valid: true}
	return pin, ins01Digest(artifacts), []ins01QualificationSample{base, pending, result}
}

func TestINS01PeerQualificationTurn(t *testing.T) {
	pin, policy, samples := ins01QualificationFixture(t)
	for _, fast := range []bool{false, true} {
		want := samples
		if fast {
			want = []ins01QualificationSample{samples[0], samples[2]}
		}
		end, bound := pin.deadline.Add(time.Minute), pin.deadline
		if fast {
			end = time.Now().Add(10 * time.Second)
			bound = end
		}
		ctx, cancel := context.WithDeadline(t.Context(), end)
		defer cancel()
		reads, releases := 0, 0
		read := func(step context.Context) (ins01QualificationSample, error) {
			if until, ok := step.Deadline(); !ok || !until.Equal(bound) || reads >= len(want) || (reads != 0) != (releases == 1) {
				t.Fatal("incorrect sample ordering or deadline")
			}
			reads++
			return want[reads-1], nil
		}
		release := func(step context.Context) error {
			if until, ok := step.Deadline(); !ok || !until.Equal(bound) || reads != 1 || releases != 0 {
				t.Fatal("incorrect release ordering or deadline")
			}
			releases++
			return nil
		}
		if new(ins01QualificationWitness).wait(ctx, pin, policy, read, release) != nil || reads != len(want) || releases != 1 {
			t.Fatal("fresh accepted receipt refused")
		}
	}
}

func TestINS01PeerQualificationDrift(t *testing.T) {
	pin, policy, samples := ins01QualificationFixture(t)
	base, pending, result := samples[0], samples[1], samples[2]
	cases := map[string]func(*ins01QualificationSample){
		"epoch":       func(q *ins01QualificationSample) { q.epoch++ },
		"heartbeat":   func(q *ins01QualificationSample) { q.heartbeat = q.heartbeat.Add(time.Millisecond) },
		"expired":     func(q *ins01QualificationSample) { q.valid.Time = q.at },
		"premature":   func(q *ins01QualificationSample) { q.issued.Time = base.at },
		"challenge":   func(q *ins01QualificationSample) { q.challenge = strings.Repeat("d", 32) },
		"acceptance":  func(q *ins01QualificationSample) { q.accepted.Valid = false },
		"future":      func(q *ins01QualificationSample) { q.accepted.Time = q.at.Add(time.Second) },
		"empty":       func(q *ins01QualificationSample) { q.receipt = nil },
		"digest":      func(q *ins01QualificationSample) { q.digest = ins01Digest([]byte("different")) },
		"early-smoke": func(q *ins01QualificationSample) { q.issued.Time = q.at.Add(-time.Second) },
		"unrecognized": func(q *ins01QualificationSample) {
			q.receipt = append([]byte(`{"extra":true,`), q.receipt[1:]...)
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			bad := result
			change(&bad)
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			reads, released := 0, 0
			err := new(ins01QualificationWitness).wait(ctx, pin, policy, func(context.Context) (ins01QualificationSample, error) {
				reads++
				if reads == 1 {
					return base, nil
				}
				if reads != 2 {
					t.Fatal("retried invalid observation")
				}
				return bad, nil
			}, func(context.Context) error { released++; return nil })
			if err != errINS01Peer || reads != 2 || released != 1 {
				t.Fatal("changed acceptance admitted")
			}
		})
	}
	other := pin.reg
	other.Generation = pin.reg.SourceGeneration
	helper := pin.reg
	helper.TargetHelper = pin.reg.SourceGeneration
	if result.complete(other, policy) || result.complete(helper, policy) || result.complete(pin.reg, pin.reg.TargetManifest) {
		t.Fatal("receipt outside approved target")
	}
	for _, final := range []ins01QualificationSample{base, result} {
		final.at = result.at
		if final.challenge != "" {
			final.expires.Time = final.expires.Time.Add(time.Second)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		i := 0
		err := new(ins01QualificationWitness).wait(ctx, pin, policy, func(context.Context) (ins01QualificationSample, error) {
			i++
			if i > 3 {
				t.Fatal("retried lost challenge")
			}
			return []ins01QualificationSample{base, pending, final}[i-1], nil
		}, func(context.Context) error { return nil })
		if err != errINS01Peer || i != 3 {
			t.Fatal("challenge disappeared or changed")
		}
	}
}

func TestINS01PeerQualificationStop(t *testing.T) {
	pin, policy, samples := ins01QualificationFixture(t)
	for _, stage := range []string{"deadline", "read", "pending", "prior", "release", "canceled", "loss"} {
		t.Run(stage, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			reads, released := 0, 0
			if stage == "deadline" {
				cancel()
			}
			err := new(ins01QualificationWitness).wait(ctx, pin, policy, func(context.Context) (ins01QualificationSample, error) {
				reads++
				switch stage {
				case "read":
					return samples[0], errINS01Peer
				case "pending":
					return samples[1], nil
				case "prior":
					return samples[2], nil
				case "loss":
					if reads == 2 {
						return samples[2], errINS01Peer
					}
				}
				if reads != 1 {
					t.Fatal("read after terminal failure")
				}
				return samples[0], nil
			}, func(context.Context) error {
				released++
				if stage == "release" {
					return errINS01Peer
				}
				if stage == "canceled" {
					cancel()
				}
				return nil
			})
			want := 0
			if stage == "release" || stage == "canceled" || stage == "loss" {
				want = 1
			}
			if err != errINS01Peer || released != want {
				t.Fatal("release or witness after loss")
			}
		})
	}
	w := &ins01QualificationWitness{}
	if w.observe(t.Context(), machines.UpgradeHeartbeatEvidence{}, nil) != errINS01Peer || !w.used.Load() ||
		w.observe(t.Context(), machines.UpgradeHeartbeatEvidence{}, nil) != errINS01Peer || w.accepted.Load() {
		t.Fatal("replayed observer")
	}
}

func TestINS01PeerQualificationPins(t *testing.T) {
	scope, bundle, r := ins01ForwardFixture(t)
	review, err := scope.review(bundle, upgradegrant.CoordinationRegistration{Forward: &r})
	if err != nil {
		t.Fatal("review fixture")
	}
	key := base64.RawURLEncoding.EncodeToString(r.Certificate[:])
	head := machines.UpgradeIssuerHead{Sequence: 1, CanonicalBytes: 16, InstallSHA256: ins01Digest([]byte("install")),
		HeadSHA256: ins01Digest([]byte("history")), PublicKey: key, KeyID: executiongrant.KeyIDFor(key)}
	pin := ins01QualificationPin{reg: r, head: head, review: time.Now().UTC().Add(-time.Second), deadline: time.Now().UTC().Add(20 * time.Second)}
	e := machines.UpgradeHeartbeatEvidence{Head: head, Forward: &r, ReviewUntil: pin.review}
	s := &ins01Submitter{}
	s.claimed.Store(true)
	s.scope.Store(&scope)
	s.bundle.Store(&bundle)
	if s.qualificationMatches(pin, e) {
		t.Fatal("missing confirmation")
	}
	s.confirmed.Store(&ins01CoordinateConfirmed{Confirmed: ins01Digest(review)})
	if !s.qualificationMatches(pin, e) {
		t.Fatal("exact confirmed scope refused")
	}
	for name, mutate := range map[string]func(*machines.UpgradeHeartbeatEvidence){
		"sequence":   func(e *machines.UpgradeHeartbeatEvidence) { e.Forward.Sequence++ },
		"generation": func(e *machines.UpgradeHeartbeatEvidence) { e.Forward.Generation = r.SourceGeneration },
		"leaf":       func(e *machines.UpgradeHeartbeatEvidence) { e.Forward.Certificate[0]++ },
		"plan":       func(e *machines.UpgradeHeartbeatEvidence) { e.Forward.Pending.Plan = r.SourceGeneration },
		"head":       func(e *machines.UpgradeHeartbeatEvidence) { e.Head.CanonicalBytes++ },
		"review":     func(e *machines.UpgradeHeartbeatEvidence) { e.ReviewUntil = pin.deadline },
		"rollback":   func(e *machines.UpgradeHeartbeatEvidence) { e.Rollback = &machines.UpgradeRollbackEvidence{} },
	} {
		t.Run(name, func(t *testing.T) {
			bad, reg := e, r
			bad.Forward = &reg
			mutate(&bad)
			if s.qualificationMatches(pin, bad) {
				t.Fatal("changed observer scope")
			}
		})
	}
	pin.deadline = time.Now().UTC()
	if s.qualificationMatches(pin, e) {
		t.Fatal("expired wire deadline")
	}
}
