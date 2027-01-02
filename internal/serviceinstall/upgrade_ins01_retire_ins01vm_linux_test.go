//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01fleet && ins01report && ins01retire && !ins01rollback && !ins01interrupt

package serviceinstall

import (
	"bytes"
	"context"
	"encoding/base64"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func ins01RetireArmFixture() INS01ReportArm {
	public := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	return INS01ReportArm{Node: strings.Repeat("a", 32), Fingerprint: hash([]byte("leaf")), Generation: hash([]byte("generation")), FirstSequence: 7,
		Head: machines.UpgradeIssuerHead{InstallSHA256: hash([]byte("installation")), KeyID: executiongrant.KeyIDFor(public), PublicKey: public,
			HeadSHA256: hash([]byte("issuer")), Sequence: 1, CanonicalBytes: 1024},
		Report: upgradegrant.Terminal{Authorization: hash([]byte("authorization")), Plan: hash([]byte("plan")), Receipt: hash([]byte("receipt")), Outcome: "completed"}}
}

func TestINS01RetireReadback(t *testing.T) {
	for _, mode := range []string{"accepted", "nil", "refused", "wrong-node", "wrong-report", "lost", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			arm, live, calls := ins01RetireArmFixture(), true, 0
			readback := INS01ReportReadback(func(step context.Context, got INS01ReportArm) (upgradegrant.SettlementAck, error) {
				calls++
				until, ok := step.Deadline()
				if !ok || time.Until(until) <= 0 || time.Until(until) > 75*time.Second || got != arm || calls != 1 {
					t.Fatal("readback not scoped")
				}
				ack := upgradegrant.SettlementAck{Node: arm.Node, Report: arm.Report}
				switch mode {
				case "refused":
					return ack, ErrRecoveryRequired
				case "wrong-node":
					ack.Node = strings.Repeat("b", 32)
				case "wrong-report":
					ack.Report.Receipt = hash([]byte("different receipt"))
				case "lost":
					live = false
				case "canceled":
					cancel()
				}
				return ack, nil
			})
			if mode == "nil" {
				readback = nil
			}
			ack, err := ins01AwaitRetirement(ctx, arm, readback, func(step context.Context) bool { return live && !upgradeReviewExpired(step) })
			if (err == nil) != (mode == "accepted") || (ack != nil) != (mode == "accepted") {
				t.Fatalf("unexpected result %v", err)
			}
			if mode == "accepted" {
				if _, err := ack.consume(ctx, arm); err != nil {
					t.Fatal(err)
				}
				if _, err := ack.consume(ctx, arm); err == nil {
					t.Fatal("ack reused")
				}
			}
		})
	}
	for _, mode := range []string{"stale", "future", "other-attempt"} {
		t.Run(mode, func(t *testing.T) {
			arm := ins01RetireArmFixture()
			ack := &ins01RetirementAck{arm: arm, ack: upgradegrant.SettlementAck{Node: arm.Node, Report: arm.Report}, received: time.Now()}
			want := arm
			switch mode {
			case "stale":
				ack.received = ack.received.Add(-16 * time.Second)
			case "future":
				ack.received = ack.received.Add(time.Minute)
			case "other-attempt":
				want.FirstSequence++
			}
			if _, err := ack.consume(t.Context(), want); err == nil {
				t.Fatal("unscoped ack")
			}
			ack.received = time.Now()
			if _, err := ack.consume(t.Context(), arm); err == nil {
				t.Fatal("failed confirmation retried")
			}
		})
	}
}

func TestINS01RetireHistoryPins(t *testing.T) {
	c := newLockedCatalogFixture(t, "initial")
	for _, mode := range []string{"accepted", "proof", "witness", "publisher", "install", "head", "challenge"} {
		t.Run(mode, func(t *testing.T) {
			source := c.s.clonePins()
			reply := upgradeCurrentReply{Envelope: c.head.Envelope, Proofs: []string{string(upgradeJSON(t, upgradeHistoricalProof{c.f.e, c.f.now}))}}
			pinned, err := ins01PinRetirementHistory(source, reply)
			journalOK(t, err)
			original := pinned.reply.digest()
			switch mode {
			case "proof":
				reply.Proofs[0] += " "
			case "witness":
				source.Witness[0] ^= 1
			case "publisher":
				for _, archive := range source.Releases {
					archive.Key[0] ^= 1
					break
				}
			case "install":
				source.Initial.Completion += " "
			case "head":
				reply.Envelope += " "
			case "challenge":
				reply.Signature = make([]byte, 64)
			}
			if pinned.matches(source, reply) != (mode == "accepted") {
				t.Fatal("changed independent pins accepted")
			}
			if pinned.reply.digest() != original || !reflect.DeepEqual(pinned.source.Witness, c.s.Witness) {
				t.Fatal("pinned input aliased")
			}
		})
	}
}

func TestINS01RetireChecked(t *testing.T) {
	for _, mode := range []string{"accepted", "wrong-ack", "stale-ack", "intent-before", "intent-after", "guard-before", "guard-after", "sync-failure", "history"} {
		t.Run(mode, func(t *testing.T) {
			c := newLockedCatalogFixture(t, "initial")
			r, e := completionFromCatalog(t, c, len(upgradegrant.CompletedStages()), nil)
			stage, _, _, report := publishCompletionFixture(t, r, e)
			terminal := upgradeReport(report)
			journal, err := scanUpgradeJournal(stage.data, &terminal)
			journalOK(t, err)
			historical := string(upgradeJSON(t, e.proof))
			snapshot, err := ins01CompletedSnapshot(t.Context(), c.s, c.head.Envelope, historical, report, journal)
			journalOK(t, err)
			reply := upgradeCurrentReply{Envelope: string(signUpgradeSnapshot(t, c.inventoryKey, snapshot)), Proofs: []string{historical}}
			history, err := ins01PinRetirementHistory(c.s, reply)
			journalOK(t, err)
			arm := ins01RetireArmFixture()
			arm.Node, arm.Report = c.s.NodeID, report
			ack := &ins01RetirementAck{arm: arm, ack: upgradegrant.SettlementAck{Node: arm.Node, Report: report}, received: time.Now()}
			before, err := scanUpgradeRecords(stage.data)
			journalOK(t, err)
			live, reads, syncs := true, 0, 0
			switch mode {
			case "wrong-ack":
				ack.ack.Report.Receipt = hash([]byte("other"))
			case "stale-ack":
				ack.received = ack.received.Add(-16 * time.Second)
			case "guard-before":
				live = false
			case "history":
				history.latest = hash([]byte("stale head"))
			}
			intent := func(context.Context) bool {
				reads++
				return !(mode == "intent-before" && reads == 1 || mode == "intent-after" && reads == 2)
			}
			sync := func(f *os.File) error {
				syncs++
				if mode == "sync-failure" {
					return ErrRecoveryRequired
				}
				if mode == "guard-after" {
					live = false
				}
				return f.Sync()
			}
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			why := ins01RetireChecked(ctx, stage, history, arm, ack, func(context.Context) bool { return live }, intent, sync)
			if (why == "") != (mode == "accepted") {
				t.Fatalf("unexpected verdict %q", why)
			}
			if mode == "accepted" && (reads != 2 || syncs != 3 || !ack.used.Load() || !stage.intact()) {
				t.Fatal("incomplete checked retirement")
			}
			if mode == "intent-after" && (why != "retire-intent-after" || reads != 2 || syncs != 3) {
				t.Fatal("post-mutation refusal hidden")
			}
			_, markerErr := os.Lstat(c.j.pending)
			absent := os.IsNotExist(markerErr)
			if markerErr != nil && !absent {
				t.Fatal(markerErr)
			}
			if absent != (mode == "accepted" || mode == "intent-after" || mode == "guard-after" || mode == "sync-failure") {
				t.Fatal("unexpected marker mutation")
			}
			after, err := scanUpgradeRecords(stage.data)
			journalOK(t, err)
			if !reflect.DeepEqual(before, after) {
				t.Fatal("retirement changed installation history")
			}
		})
	}
}
