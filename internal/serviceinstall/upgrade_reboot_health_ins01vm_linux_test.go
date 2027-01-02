//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && ins01reboot && !ins01rollback && !ins01fleet && !ins01crash

package serviceinstall

import (
	"context"
	"database/sql"
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/transitiontest"
)

// These structural fixtures make no installed claim and never submit any
// synthetic heartbeat or qualification to a control plane.
func ins01RebootHealthFixture(t *testing.T) (INS01RebootHealthPins, INS01RebootBaseline, ins01RebootHealthRow, ins01RebootHealthRow) {
	t.Helper()
	at := time.Now().UTC().Truncate(time.Second).Add(-20 * time.Second)
	g := transitiontest.QualificationLane()
	p := INS01RebootHealthPins{
		Node: strings.Repeat("a", 32), Schema: "ins01_reboot", InstallSHA256: hash([]byte("installation")),
		IssuerHeadSHA256: hash([]byte("issuer")), SourceGeneration: hash([]byte("source")), Generation: g.SHA256(),
		BootID: g.BootID, HelperSHA256: g.HelperSHA256, NodeInvocation: strings.Repeat("b", 32),
		Certificate: [32]byte{3}, CertificateExpires: at.Add(time.Hour), RecoveredAt: at.Add(-10 * time.Second),
	}
	before := ins01RebootHealthRow{at: at.Add(-15 * time.Second), heartbeat: at.Add(-16 * time.Second), sequence: 7, epoch: 2,
		generation: p.SourceGeneration, capabilities: []byte(`{"host_generation_sha256":"` + p.SourceGeneration + `"}`)}
	b := INS01RebootBaseline{before.sequence, before.epoch, before.heartbeat, before.at, hash(before.capabilities), p.binding()}
	q := ins01RebootHealthRow{at: at, heartbeat: at.Add(-5 * time.Second), sequence: 8, epoch: 3,
		generation: p.Generation, invocation: p.NodeInvocation,
		capabilities: []byte(`{"host_generation_sha256":"` + p.Generation + `","service_invocation_id":"` + p.NodeInvocation + `"}`),
		challenge:    strings.Repeat("c", 32), issued: sql.NullTime{Time: at.Add(-4 * time.Second), Valid: true},
		expires: sql.NullTime{Time: at.Add(time.Minute), Valid: true}, accepted: sql.NullTime{Time: at.Add(-time.Second), Valid: true},
		valid: sql.NullTime{Time: at.Add(15 * time.Minute), Valid: true}}
	v := transitiontest.QualificationReceipt(g, q.challenge)
	v.StartedAt, v.CompletedAt = at.Add(-3*time.Second), at.Add(-2*time.Second)
	raw, err := json.Marshal(v)
	if err != nil || !v.ValidQualificationEvidence() {
		t.Fatal("invalid structural qualification fixture", err)
	}
	q.receipt, q.digest = raw, hash(raw)
	return p, b, before, q
}

func TestINS01RebootHealthPublication(t *testing.T) {
	pins, base, _, q := ins01RebootHealthFixture(t)
	for _, name := range []string{"ok", "stale", "changed", "failed", "expired", "posted", "canceled", "new_sequence", "other_heartbeat"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			r := &rebootReview{pins: pins}
			r.checkpoint.Baseline = base
			calls := 0
			r.read = func(context.Context) (rebootHealthRow, error) {
				calls++
				next := q
				next.at = q.at.Add(time.Duration(calls) * time.Second)
				if calls == 2 {
					switch name {
					case "stale":
						next.at = q.at.Add(time.Second)
					case "changed":
						next.valid.Time = q.valid.Time.Add(time.Minute)
					case "failed":
						return rebootHealthRow{}, ErrRecoveryRequired
					case "expired":
						next.valid.Time = next.at
					case "posted":
						next.digest, next.receipt = "", nil
						next.accepted, next.valid = sql.NullTime{}, sql.NullTime{}
					case "canceled":
						cancel()
					case "new_sequence":
						next.sequence++
					case "other_heartbeat":
						next.heartbeat = q.heartbeat.Add(time.Microsecond)
					}
				}
				return next, nil
			}
			observed := q
			if r.confirmAcceptance(ctx, &observed) != nil || !observed.at.Equal(q.at.Add(time.Second)) {
				t.Fatal("fresh first read refused")
			}
			err := r.confirmAcceptance(ctx, &observed)
			if calls != 2 || (err == nil) != (name == "ok") || err != nil && !observed.at.Equal(q.at.Add(time.Second)) {
				t.Fatal("incorrect or repeated final read", calls, err)
			}
		})
	}
}

func TestINS01RebootHealthBaseline(t *testing.T) {
	p, b, before, _ := ins01RebootHealthFixture(t)
	if !p.fresh() || !b.valid(p) || !before.baseline(p, b) {
		t.Fatal("valid baseline refused")
	}
	for name, mutate := range map[string]func(*INS01RebootBaseline){
		"sequence":          func(b *INS01RebootBaseline) { b.Sequence++ },
		"epoch":             func(b *INS01RebootBaseline) { b.Epoch++ },
		"heartbeat":         func(b *INS01RebootBaseline) { b.HeartbeatAt = b.HeartbeatAt.Add(time.Microsecond) },
		"future_capture":    func(b *INS01RebootBaseline) { b.CapturedAt = before.at.Add(time.Second) },
		"stale_capture":     func(b *INS01RebootBaseline) { b.CapturedAt = b.HeartbeatAt.Add(2 * time.Minute) },
		"capabilities":      func(b *INS01RebootBaseline) { b.CapabilitiesSHA256 = hash(nil) },
		"binding":           func(b *INS01RebootBaseline) { b.BindingSHA256 = hash(nil) },
		"overflow_sequence": func(b *INS01RebootBaseline) { b.Sequence = math.MaxInt64 },
		"overflow_epoch":    func(b *INS01RebootBaseline) { b.Epoch = math.MaxInt64 },
	} {
		t.Run(name, func(t *testing.T) {
			changed := b
			mutate(&changed)
			if before.baseline(p, changed) {
				t.Fatal("accepted changed baseline")
			}
		})
	}
	for name, mutate := range map[string]func(*INS01RebootHealthPins){
		"node":         func(p *INS01RebootHealthPins) { p.Node = strings.Repeat("d", 32) },
		"schema":       func(p *INS01RebootHealthPins) { p.Schema = "another_schema" },
		"installation": func(p *INS01RebootHealthPins) { p.InstallSHA256 = hash(nil) },
		"issuer":       func(p *INS01RebootHealthPins) { p.IssuerHeadSHA256 = hash(nil) },
		"generation":   func(p *INS01RebootHealthPins) { p.SourceGeneration = hash(nil) },
		"certificate":  func(p *INS01RebootHealthPins) { p.Certificate[0]++ },
		"expiry":       func(p *INS01RebootHealthPins) { p.CertificateExpires = p.CertificateExpires.Add(time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			changed := p
			mutate(&changed)
			if b.valid(changed) {
				t.Fatal("baseline survived changed source authority")
			}
		})
	}
}

func TestINS01RebootHealthProgress(t *testing.T) {
	p, b, before, q := ins01RebootHealthFixture(t)
	if done, err := before.check(p, b, nil); done || err != nil {
		t.Fatal("unchanged pre-start heartbeat did not wait")
	}
	post := q
	post.challenge, post.digest, post.receipt = "", "", nil
	post.issued, post.expires, post.accepted, post.valid = sql.NullTime{}, sql.NullTime{}, sql.NullTime{}, sql.NullTime{}
	if done, err := post.check(p, b, nil); done || err != nil {
		t.Fatal("first ordinary POST did not wait for qualification")
	}
	pending := q
	pending.digest, pending.receipt, pending.accepted, pending.valid = "", nil, sql.NullTime{}, sql.NullTime{}
	if done, err := pending.check(p, b, &post); done || err != nil {
		t.Fatal("unaccepted challenge did not wait")
	}
	if done, err := q.check(p, b, &post); !done || err != nil {
		t.Fatal("accepted restricted qualification refused")
	}
	// Ordinary qualification can finish before the first inspector sample.
	if done, err := q.check(p, b, nil); !done || err != nil {
		t.Fatal("fresh accepted first POST incorrectly required a held protocol")
	}
	for name, mutate := range map[string]func(*ins01RebootHealthRow){
		"earlier_sequence":       func(r *ins01RebootHealthRow) { r.sequence-- },
		"later_sequence":         func(r *ins01RebootHealthRow) { r.sequence++ },
		"intervening_generation": func(r *ins01RebootHealthRow) { r.epoch++ },
		"unchanged_epoch":        func(r *ins01RebootHealthRow) { r.epoch-- },
		"wrong_generation":       func(r *ins01RebootHealthRow) { r.generation = p.SourceGeneration },
		"wrong_invocation":       func(r *ins01RebootHealthRow) { r.invocation = strings.Repeat("d", 32) },
		"before_recovery":        func(r *ins01RebootHealthRow) { r.heartbeat = p.RecoveredAt.Add(-time.Second) },
		"changed_heartbeat":      func(r *ins01RebootHealthRow) { r.heartbeat = r.heartbeat.Add(time.Microsecond) },
		"changed_inventory":      func(r *ins01RebootHealthRow) { r.capabilities = []byte(`{}`) },
		"expired_certificate":    func(r *ins01RebootHealthRow) { r.at = p.CertificateExpires },
		"stale_post":             func(r *ins01RebootHealthRow) { r.at = r.heartbeat.Add(2 * time.Minute) },
		"missing_challenge":      func(r *ins01RebootHealthRow) { r.challenge = "" },
		"old_challenge":          func(r *ins01RebootHealthRow) { r.issued.Time = r.heartbeat.Add(-time.Microsecond) },
		"future_issue":           func(r *ins01RebootHealthRow) { r.issued.Time = r.at.Add(time.Second) },
		"partial_acceptance":     func(r *ins01RebootHealthRow) { r.accepted.Valid = false },
		"future_acceptance":      func(r *ins01RebootHealthRow) { r.accepted.Time = r.at.Add(time.Second) },
		"expired_challenge":      func(r *ins01RebootHealthRow) { r.expires.Time = r.accepted.Time },
		"expired_qualification":  func(r *ins01RebootHealthRow) { r.valid.Time = r.at },
		"wrong_digest":           func(r *ins01RebootHealthRow) { r.digest = hash(nil) },
		"missing_receipt":        func(r *ins01RebootHealthRow) { r.receipt = nil },
		"malformed_receipt":      func(r *ins01RebootHealthRow) { r.receipt = []byte(`{}`); r.digest = hash(r.receipt) },
	} {
		t.Run(name, func(t *testing.T) {
			r := q
			mutate(&r)
			if done, err := r.check(p, b, &post); done || err == nil {
				t.Fatal("accepted changed recovery observation")
			}
		})
	}
	for name, mutate := range map[string]func(*hostruntime.Receipt){
		"boot":               func(r *hostruntime.Receipt) { r.HostGeneration.BootID = "11234567-89ab-cdef-0123-456789abcdef" },
		"helper":             func(r *hostruntime.Receipt) { r.HostGeneration.HelperSHA256 = hash(nil) },
		"restricted_network": func(r *hostruntime.Receipt) { r.Evidence.Network.MetadataDenied = false },
		"storage":            func(r *hostruntime.Receipt) { r.Evidence.Storage.ReopenedVerified = false },
		"old_smoke":          func(r *hostruntime.Receipt) { r.StartedAt = q.issued.Time.Add(-time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			var receipt hostruntime.Receipt
			if err := json.Unmarshal(q.receipt, &receipt); err != nil {
				t.Fatal(err)
			}
			mutate(&receipt)
			r := q
			var err error
			r.receipt, err = json.Marshal(receipt)
			if err != nil {
				t.Fatal(err)
			}
			r.digest = hash(r.receipt)
			if done, err := r.check(p, b, &post); done || err == nil {
				t.Fatal("accepted invalid qualification evidence")
			}
		})
	}
}

func TestINS01RebootHealthWait(t *testing.T) {
	p, b, _, q := ins01RebootHealthFixture(t)
	for _, name := range []string{"accepted", "cancelled", "lost_before", "lost_after", "lost_final", "read_failure", "bad_pins"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			pins := p
			if name == "cancelled" {
				cancel()
			}
			if name == "bad_pins" {
				pins.Generation = pins.SourceGeneration
			}
			calls, reads := 0, 0
			guard := func(context.Context) error {
				calls++
				if name == "lost_before" && calls == 1 || name == "lost_after" && calls == 2 || name == "lost_final" && calls == 3 {
					return ErrRecoveryRequired
				}
				return nil
			}
			got, err := waitRebootHealth(ctx, pins, b, guard, func(context.Context) (ins01RebootHealthRow, error) {
				reads++
				if name == "read_failure" {
					return ins01RebootHealthRow{}, ErrRecoveryRequired
				}
				return q, nil
			})
			if name == "accepted" {
				if err != nil || reads != 1 || calls != 3 || got.Sequence != b.Sequence+1 || got.Epoch != b.Epoch+1 ||
					got.Generation != p.Generation || got.NodeInvocation != p.NodeInvocation || got.QualificationSHA256 != q.digest {
					t.Fatal("accepted result lost exact heartbeat or qualification")
				}
			} else if err == nil || got != (INS01RebootHealth{}) {
				t.Fatal("failed observation produced health evidence")
			}
		})
	}
	if _, err := CaptureINS01RebootBaseline(t.Context(), nil, p, nil); err == nil {
		t.Fatal("nil baseline source")
	}
	if err := CheckINS01RebootDrained(t.Context(), nil, p, b, nil); err == nil {
		t.Fatal("nil drain source")
	}
	if _, err := WaitINS01RebootHealth(t.Context(), nil, p, b, nil); err == nil {
		t.Fatal("nil health source")
	}
}
