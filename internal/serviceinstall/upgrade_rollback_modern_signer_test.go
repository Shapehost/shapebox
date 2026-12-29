package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func testModernRollbackSigner(t *testing.T, s upgradeCurrentSource, key ed25519.PrivateKey, snapshot upgradeSnapshot, want upgradeCurrentReply, scan upgradeScanner, auth []byte, receipt string) {
	t.Helper()
	initial := snapshot
	initial.HeadSHA256 = initial.InstallReceiptSHA256
	empty := func(_ upgradeSnapshot, _ verifyUpgradeRecords) (upgradeConsumption, error) {
		return upgradeConsumption{}, nil
	}
	head := upgradeCurrentReply{Envelope: string(signUpgradeSnapshot(t, key, initial)), Proofs: []string{}}
	prior := fixtureCurrentResponder(s, key, &head, empty)
	issuer, issuerKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	prior.issuer = issuer
	prefix := initialUpgradeIssuerHead(snapshot.NodeID, snapshot.InstallReceiptSHA256)
	row := string(upgradeJSON(t, upgradeIssuerEntry{1, prefix.SHA256, strings.Repeat("c", 32), hash([]byte("request")), auth}))
	current := upgradeIssuerHead{1, hash([]byte(row))}
	proposal := rollbackSnapshotProposal{previous: head.digest(), snapshot: snapshot, proofs: want.Proofs}
	base := modernRollbackObservationFixture(t, want.Proofs[0], receipt, current.SHA256)
	for _, name := range []string{"stable", "missing", "missing_audit", "different_audit", "operator_error", "wrong_sequence", "certificate", "changed_restart", "issuer", "intent", "rollback", "late", "changed_operator", "downgrade", "cancel", "promotion_drift"} {
		t.Run("sign_"+name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			e := base
			calls, signs := 0, 0
			// The separate PostgreSQL test checks preparation from the signed
			// audit chain. Here the fixture supplies the frozen comparison.
			signer := rollbackSnapshotSigner{prior: prior, scan: scan, issuerPrefix: prefix, rows: []string{row}, audited: base.confirmation,
				observe: func(context.Context) (rollbackWitnessEvidence, error) { return e, nil },
				fetchIssuer: func(_ context.Context, node, install string, nonce [32]byte) (upgradeIssuerHead, []byte, error) {
					body := upgradeJSON(t, upgradeIssuerStatement{node, install, hash([]byte(s.Initial.RuntimeTrust)), current.Count, current.SHA256})
					msg := append([]byte(upgradeIssuerWitnessDomain), nonce[:]...)
					return current, ed25519.Sign(issuerKey, append(msg, body...)), nil
				}}
			signer.prior.sign = func(ctx context.Context, msg []byte) ([]byte, error) { signs++; return prior.sign(ctx, msg) }
			signer.operator = func(context.Context) (upgradegrant.RollbackHeartbeatConfirmation, error) {
				calls++
				c := e.confirmation
				switch name {
				case "operator_error":
					return c, ErrRecoveryRequired
				case "wrong_sequence":
					c.Registration.Sequence++
				case "certificate":
					c.Registration.Certificate[0]++
				case "changed_restart":
					c.Invocation = strings.Repeat("d", 32)
				case "changed_operator":
					if signs > 0 {
						c.AcceptedAt = c.AcceptedAt.Add(time.Nanosecond)
					}
				case "promotion_drift":
					if calls == 4 {
						c.Registration.Sequence++
					}
				case "cancel":
					cancel()
				}
				return c, nil
			}
			switch name {
			case "missing":
				signer.operator = nil
			case "missing_audit":
				signer.audited = upgradegrant.RollbackHeartbeatConfirmation{}
			case "different_audit":
				signer.audited.AcceptedAt = signer.audited.AcceptedAt.Add(time.Microsecond)
			case "issuer":
				e.confirmation.Registration.IssuerHeadSHA256 = hash(nil)
			case "intent":
				e.confirmation.Registration.Intent = e.confirmation.Registration.Intent.Add(-time.Second)
			case "rollback":
				e.confirmation.Registration.RollbackIntentSHA256 = hash(nil)
			case "late":
				e.confirmation.AcceptedAt = e.confirmation.AcceptedAt.Add(2 * time.Second)
			case "downgrade":
				e.confirmation = upgradegrant.RollbackHeartbeatConfirmation{}
				_, rows := healthJournalFixture()
				for _, row := range rows {
					row["_BOOT_ID"] = strings.ReplaceAll(e.window.bootID, "-", "")
				}
				const msg = "Heartbeat accepted; qualification unavailable or awaiting recovery; continuing lifecycle reconciliation"
				rows[2]["MESSAGE"], rows[3]["MESSAGE"] = msg, msg
				e.journal = string(encodeHealthJournal(t, rows))
				if !e.validObservation(s.NodeID, initial.HeadSHA256) {
					t.Fatal("expected independently valid legacy observation")
				}
			}
			got, err := signer.signRollback(ctx, proposal)
			if name != "stable" && name != "promotion_drift" {
				if err != ErrRecoveryRequired || got.Envelope != "" || got.Proofs != nil || got.Signature != nil || (signs != 0 && name != "changed_operator") {
					t.Fatal("released invalid successor", err, signs)
				}
				if name == "changed_operator" && (signs != 1 || calls != 2) {
					t.Fatal("missing post-sign review")
				}
				return
			}
			if err != nil || got.digest() != want.digest() || signs != 1 || calls != 2 {
				t.Fatal("missing verified signature", err, signs, calls)
			}
			pin := head.digest()
			next, err := signer.promoteRollback(ctx, func(context.Context) (upgradeCurrentReply, error) { return got, nil }, func(context.Context) (string, error) { return pin, nil }, func(_ context.Context, old, new string) error {
				if old != pin || new != want.digest() {
					t.Fatal("unexpected promotion")
				}
				pin = new
				return nil
			})
			if calls != 4 || pin != want.digest() {
				t.Fatal("missing promotion recheck", calls)
			}
			if name == "promotion_drift" {
				if err != ErrRecoveryRequired || next != "" {
					t.Fatal("released uncertain promotion")
				}
			} else if err != nil || next != pin {
				t.Fatal("promotion", err)
			}
		})
	}
}
