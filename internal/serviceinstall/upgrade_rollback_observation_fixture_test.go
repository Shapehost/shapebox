package serviceinstall

import (
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func modernRollbackObservationFixture(t *testing.T, historical, receiptRaw, issuerSHA256 string) rollbackWitnessEvidence {
	t.Helper()
	var proof upgradeHistoricalProof
	var receipt upgradegrant.RollbackReceipt
	if decode([]byte(historical), &proof) != nil || !canonicalUpgradeRecord(receiptRaw, &receipt) {
		t.Fatal("invalid source fixture")
	}
	node, plan := proof.NodeID, receipt.Binding.PlanSHA256
	w, rows := healthJournalFixture()
	w.bootID = proof.Generation.BootID
	for _, row := range rows {
		row["_BOOT_ID"] = strings.ReplaceAll(w.bootID, "-", "")
	}
	rows[2]["MESSAGE"] = "Controlled node startup awaiting installer verification"
	journal := encodeHealthJournal(t, rows[:3])
	b := nodeHealthBaseline{bootID: w.bootID, plan: plan, cursor: w.cursor, digest: anchorDigest(journal), from: w.from}
	modern := rollbackWitnessEvidence{dispatch: w.from, historical: historical, receipt: receiptRaw, journal: string(journal), generation: receipt.Evidence.ToGenerationSHA256, window: w, baseline: b}
	times := receipt.Evidence.StageTimes
	modern.confirmation = upgradegrant.RollbackHeartbeatConfirmation{
		Registration: upgradegrant.RollbackHeartbeatRegistration{
			Node: node, Certificate: [32]byte{1}, Expires: proof.CertificateExpires, Sequence: 29,
			Generation: modern.generation, SourceGeneration: proof.Generation.SHA256(), Binding: receipt.Binding,
			IssuerHeadSHA256: issuerSHA256, RollbackIntentSHA256: receipt.LastStageSHA256,
			Intent: proof.IntentTime, RollbackIntent: times[len(times)-1],
		},
		Invocation: w.invocation, AcceptedAt: receipt.VerifiedAt.Add(-time.Second),
	}
	return modern
}
