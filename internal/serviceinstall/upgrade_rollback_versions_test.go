//go:build linux || darwin

package serviceinstall

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestRollbackObservationVersions(t *testing.T) {
	s, head, first, _ := rollbackSuccessorFixture(t, "/var/lib/test-service-data", 1, 12)
	var proof upgradeHistoricalProof
	var receipt upgradegrant.RollbackReceipt
	if decode([]byte(head.Proofs[0]), &proof) != nil || !canonicalUpgradeRecord(first["receipt.json"], &receipt) {
		t.Fatal("invalid source fixture")
	}
	node, plan := s.NodeID, receipt.Binding.PlanSHA256
	w, rows := healthJournalFixture()
	w.bootID = proof.Generation.BootID
	for _, row := range rows {
		row["_BOOT_ID"] = strings.ReplaceAll(w.bootID, "-", "")
	}
	const deferred = "Heartbeat accepted; qualification unavailable or awaiting recovery; continuing lifecycle reconciliation"
	rows[2]["MESSAGE"], rows[3]["MESSAGE"] = deferred, deferred
	journal := encodeHealthJournal(t, rows)
	b := nodeHealthBaseline{bootID: w.bootID, plan: plan, cursor: w.cursor, digest: anchorDigest(journal), from: w.from}
	legacy := rollbackWitnessEvidence{dispatch: w.from, historical: head.Proofs[0], receipt: first["receipt.json"], journal: string(journal), generation: receipt.Evidence.ToGenerationSHA256, window: w, baseline: b}
	v1, err := encodeRollbackObservation(node, plan, legacy)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("legacy", func(t *testing.T) {
		// Freeze the original wire layout separately from the current encoder.
		want := upgradeJSON(t, struct {
			Version                                                  int
			Node, Plan, Boot, Cursor, Anchor, Invocation, Generation string
			PID                                                      int
			From, Dispatch, Started, Until                           uint64
			Historical, Receipt, Journal                             []byte
		}{1, node, plan, b.bootID, b.cursor, b.digest, w.invocation, legacy.generation, w.pid,
			b.from, legacy.dispatch, w.started, w.until, []byte(legacy.historical), []byte(legacy.receipt), journal})
		got, err := decodeRollbackObservation(node, plan, want)
		if !bytes.Equal(v1, want) || err != nil || got != legacy {
			t.Fatal("legacy observation changed", err)
		}
	})

	modern := modernRollbackObservationFixture(t, head.Proofs[0], first["receipt.json"], hash([]byte("issuer")))
	v2, err := encodeRollbackObservation(node, plan, modern)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("modern", func(t *testing.T) {
		got, err := decodeRollbackObservation(node, plan, v2)
		if err != nil || got != modern || !bytes.HasPrefix(v2, []byte(`{"Version":2,`)) {
			t.Fatal("lost modern confirmation", err)
		}
	})
	pin := coldRollbackObserver(t, t.Context(), node, modern)
	t.Run("cold_reopen", func(t *testing.T) {
		got, err := pin.load(t.Context())
		if err != nil || got != modern || pin.Digest != hash(v2) {
			t.Fatal("changed observation after writer exit", err)
		}
	})
	t.Run("wrong_pin", func(t *testing.T) {
		stale := pin
		stale.Digest = hash(v1)
		if got, err := stale.load(t.Context()); err != ErrRecoveryRequired || got != (rollbackWitnessEvidence{}) {
			t.Fatal("legacy pin accepted modern observation")
		}
	})
	for _, name := range []string{"version_unknown", "version_downgrade", "missing", "null", "zero", "duplicate", "unknown", "offset", "wrong_invocation", "changed_binding", "partial"} {
		t.Run(name, func(t *testing.T) {
			var record storedRollbackObservation
			if decode(v2, &record) != nil || record.Confirmation == nil {
				t.Fatal("invalid modern record")
			}
			var raw []byte
			switch name {
			case "version_unknown":
				record.Version = 3
			case "version_downgrade":
				record.Version = 1
			case "missing":
				record.Confirmation = nil
			case "null":
				raw = bytes.Replace(v2, upgradeJSON(t, modern.confirmation), []byte("null"), 1)
			case "zero":
				record.Confirmation = &upgradegrant.RollbackHeartbeatConfirmation{}
			case "duplicate":
				raw = bytes.Replace(v2, []byte(`"Confirmation":`), []byte(`"Confirmation":null,"Confirmation":`), 1)
			case "unknown":
				raw = bytes.Replace(v2, []byte(`"Confirmation":`), []byte(`"Other":1,"Confirmation":`), 1)
			case "offset":
				record.Confirmation.AcceptedAt = modern.confirmation.AcceptedAt.In(time.FixedZone("east", 3600))
			case "wrong_invocation":
				record.Confirmation.Invocation = strings.Repeat("c", 32)
			case "changed_binding":
				record.Confirmation.Registration.Binding.PlanSHA256 = hash(nil)
			case "partial":
				record.Confirmation.Registration.Certificate = [32]byte{}
			}
			if raw == nil {
				raw = upgradeJSON(t, record)
			}
			if got, err := decodeRollbackObservation(node, plan, raw); err != ErrRecoveryRequired || got != (rollbackWitnessEvidence{}) {
				t.Fatal("invalid observation accepted", err)
			}
		})
	}
}
