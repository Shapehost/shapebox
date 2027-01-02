//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01fleet && ins01report && !ins01rollback && !ins01interrupt

package serviceinstall

import (
	"context"
	"maps"
	"reflect"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestINS01ReportExchange(t *testing.T) {
	for _, mode := range []string{"accepted", "unused", "duplicate", "nil-context", "unbounded", "long", "canceled", "no-commit", "inspection", "exchange", "lost", "late"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			live, calls := true, 0
			var late INS01ReportInspection
			inspect := func(step context.Context, raw []byte, commit func(context.Context, INS01ReportEvidence) error) error {
				calls++
				if string(raw) != "original" || mode == "inspection" {
					return ErrRecoveryRequired
				}
				return commit(step, INS01ReportEvidence{Envelope: []byte("grant"), Receipt: []byte("receipt")})
			}
			exchange := func(step context.Context, arm INS01ReportArm, visit INS01ReportInspection) error {
				late = visit
				if mode == "unused" || mode == "late" {
					return nil
				}
				var commit func(context.Context, INS01ReportEvidence) error = func(_ context.Context, e INS01ReportEvidence) error {
					if string(e.Envelope) != "grant" || string(e.Receipt) != "receipt" {
						t.Fatal("evidence changed")
					}
					if mode == "lost" {
						live = false
					}
					return nil
				}
				switch mode {
				case "nil-context":
					step = nil
				case "unbounded":
					step = context.Background()
				case "long":
					var end context.CancelFunc
					step, end = context.WithTimeout(context.Background(), 9*time.Second)
					defer end()
				case "canceled":
					cancel()
				case "no-commit":
					commit = nil
				}
				// Suppressing the callback error must still refuse the exchange.
				_ = visit(step, []byte("original"), commit)
				if mode == "duplicate" {
					_ = visit(step, []byte("original"), commit)
				}
				if mode == "exchange" {
					return ErrRecoveryRequired
				}
				return nil
			}
			err := ins01ReportExchangeOnce(ctx, INS01ReportArm{}, exchange, inspect, func(c context.Context) bool { return live && !upgradeReviewExpired(c) })
			if (err == nil) != (mode == "accepted") {
				t.Fatalf("unexpected result %v", err)
			}
			if calls > 1 {
				t.Fatal("inspection repeated")
			}
			if late(ctx, []byte("original"), func(context.Context, INS01ReportEvidence) error { t.Fatal("late commit"); return nil }) == nil {
				t.Fatal("late callback accepted")
			}
		})
	}
}

func TestINS01ReportCompletedSnapshot(t *testing.T) {
	c := newLockedCatalogFixture(t, "initial")
	r, e := completionFromCatalog(t, c, len(upgradegrant.CompletedStages()), nil)
	stage, _, _, report := publishCompletionFixture(t, r, e)
	terminal := upgradeReport(report)
	journal, err := scanUpgradeJournal(stage.data, &terminal)
	journalOK(t, err)
	historical := string(upgradeJSON(t, e.proof))
	original := maps.Clone(journal.records[journal.attempts[0]])
	for _, mode := range []string{"accepted", "signature", "initial-head", "intent", "report", "receipt", "plan", "installation", "missing-proof", "missing-attempt", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			source, first, proof, want := c.s, c.head.Envelope, historical, report
			input := *journal
			input.records = maps.Clone(journal.records)
			attempt := journal.attempts[0]
			input.records[attempt] = maps.Clone(journal.records[attempt])
			switch mode {
			case "signature":
				first += " "
			case "initial-head":
				var signed signedUpgradeSnapshot
				if !canonicalUpgradeRecord(first, &signed) {
					t.Fatal("fixture snapshot")
				}
				signed.Snapshot.HeadSHA256 = report.Receipt
				first = string(signUpgradeSnapshot(t, c.inventoryKey, signed.Snapshot))
			case "intent":
				changed := e.proof
				changed.IntentTime = changed.IntentTime.Add(time.Nanosecond)
				proof = string(upgradeJSON(t, changed))
			case "report":
				want.Authorization = hash([]byte("other authorization"))
			case "receipt":
				input.records[attempt]["receipt.json"] += " "
			case "plan":
				input.records[attempt]["plan.json"] += " "
			case "installation":
				source.Initial.Completion += " "
			case "missing-proof":
				proof = ""
			case "missing-attempt":
				input.attempts = nil
			case "canceled":
				cancel()
			}
			snapshot, err := ins01CompletedSnapshot(ctx, source, first, proof, want, &input)
			if (err == nil) != (mode == "accepted") {
				t.Fatalf("unexpected result %v", err)
			}
			if err == nil && (snapshot.HeadSHA256 != report.Receipt || snapshot.InstallReceiptSHA256 != c.f.b.FromReceiptSHA256) {
				t.Fatal("wrong completed head")
			}
			if !maps.Equal(journal.records[attempt], original) {
				t.Fatal("original journal mutated")
			}
		})
	}
}

func TestINS01ReportJournalHeartbeat(t *testing.T) {
	const state = "/var/lib/shapebox/service-agent"
	before := &upgradeJournalSnapshot{stamps: map[string]upgradeJournalStamp{
		state: {Dev: 1, Ino: 2, Size: 128}, upgradeReportMarkerName: {Dev: 1, Ino: 3, Size: 278},
		"receipt.json": {Dev: 1, Ino: 4, Size: 2268},
	}}
	for _, mode := range []string{"same", "heartbeat", "directory", "device", "marker", "receipt", "missing", "extra"} {
		t.Run(mode, func(t *testing.T) {
			after := *before
			after.stamps = maps.Clone(before.stamps)
			key := state
			switch mode {
			case "marker":
				key = upgradeReportMarkerName
			case "receipt":
				key = "receipt.json"
			case "missing":
				delete(after.stamps, state)
			case "extra":
				after.stamps["extra"] = upgradeJournalStamp{Dev: 1, Ino: 8}
			}
			if mode != "same" && mode != "missing" && mode != "extra" {
				stamp := after.stamps[key]
				stamp.Size++
				stamp.Changed.Sec++
				if mode == "directory" {
					stamp.Ino++
				}
				if mode == "device" {
					stamp.Dev++
				}
				after.stamps[key] = stamp
			}
			original := maps.Clone(after.stamps)
			if sameJournalAcrossHeartbeat(before, &after, state) != (mode == "same" || mode == "heartbeat") {
				t.Fatal("unexpected journal comparison")
			}
			if !reflect.DeepEqual(original, after.stamps) || before.stamps[state].Size != 128 {
				t.Fatal("input mutated")
			}
		})
	}
}
