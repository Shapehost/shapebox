package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"os"
	"reflect"
	"testing"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Use the complete rollback and completion records on disk. A successful
// settlement must retire only the terminal marker, preserving both attempts.
func TestSignedTerminalRetirement(t *testing.T) {
	for _, name := range []string{
		"stable", "other_inode", "stale_latest", "signature", "challenge", "missing_proof",
		"reordered_proofs", "missing_publisher", "missing_source", "install_drift", "rollback_drift",
		"wrong_authorization", "wrong_ack", "late_proof", "late_catalog", "late_exchange", "canceled",
	} {
		t.Run(name, func(t *testing.T) {
			j := newUpgradeJournal(t, 0)
			root := j.data.Name()
			journalOK(t, os.Chmod(root, 0700))
			stamp, err := lockedUpgradeDataStamp(j.data)
			journalOK(t, err)
			if name == "other_inode" {
				stamp.Ino++
			}
			source, reply, rollback, completion := rollbackSuccessorFixture(t, root, stamp.Dev, stamp.Ino)
			plan, err := ParsePlan([]byte(source.Initial.Plan))
			journalOK(t, err)
			install := root + "/service-install/complete.json"
			journalOK(t, os.WriteFile(root+"/service-install/intent.json", installIntentBytes(plan), 0600))
			journalOK(t, os.WriteFile(install, []byte(source.Initial.Completion), 0600))
			var first string
			for i, records := range []map[string]string{rollback, completion} {
				dir := fmt.Sprintf("%s/service-upgrade/%04d-%s", root, i+1, hash([]byte(records["plan.json"])))
				journalOK(t, os.MkdirAll(dir, 0700))
				for file, raw := range records {
					journalOK(t, exclusive(dir+"/"+file, []byte(raw), 0600))
				}
				if i == 0 {
					first = dir + "/receipt.json"
				}
			}
			var receipt upgradeJournalReceipt
			if !canonicalUpgradeRecord(completion["receipt.json"], &receipt) || len(reply.Proofs) != 2 {
				t.Fatal("invalid successor fixture")
			}
			report := upgradegrant.Terminal{
				Authorization: receipt.Binding.AuthorizationSHA256, Plan: receipt.Binding.PlanSHA256,
				Receipt: hash([]byte(completion["receipt.json"])), Outcome: receipt.Outcome,
			}
			// Give both the marker and the caller the same incorrect value.
			// Only the authenticated history can disprove that agreement.
			if name == "wrong_authorization" {
				report.Authorization = hash(nil)
			}
			raw := upgradeJSON(t, report)
			journalOK(t, exclusive(j.pending, raw, 0400))
			journalOK(t, os.Chown(j.pending, int(UID), int(GID)))
			original, err := os.Stat(j.pending)
			journalOK(t, err)
			journalOK(t, os.Mkdir(root+"/"+terminalStageName, 0700))
			dir, err := os.Open(root + "/" + terminalStageName)
			journalOK(t, err)
			defer dir.Close()
			stage, err := pinTerminalStage(j.data, dir)
			journalOK(t, err)

			// Recompute the digest even for invalid observations so the
			// independent signature and ordered proof checks must run.
			switch name {
			case "signature":
				var signed signedUpgradeSnapshot
				if !canonicalUpgradeRecord(reply.Envelope, &signed) {
					t.Fatal("invalid snapshot")
				}
				sig, err := base64.RawURLEncoding.DecodeString(signed.Signature)
				journalOK(t, err)
				if len(sig) != ed25519.SignatureSize {
					t.Fatal("invalid fixture signature")
				}
				sig[0] ^= 1
				signed.Signature = base64.RawURLEncoding.EncodeToString(sig)
				reply.Envelope = string(upgradeJSON(t, signed))
			case "challenge":
				reply.Signature = make([]byte, ed25519.SignatureSize)
			case "missing_proof":
				reply.Proofs = reply.Proofs[1:]
			case "reordered_proofs":
				reply.Proofs[0], reply.Proofs[1] = reply.Proofs[1], reply.Proofs[0]
			case "missing_publisher":
				source.Releases = nil
			case "missing_source":
				source.rollbackSource = legacyNodeSource{}
			case "install_drift":
				journalOK(t, os.WriteFile(install, []byte("{}"), 0600))
			case "rollback_drift":
				journalOK(t, os.WriteFile(first, []byte("{}"), 0600))
			}
			latest := reply.digest()
			if name == "stale_latest" {
				latest = hash([]byte(reply.Envelope))
			}
			before, err := scanUpgradeRecords(j.data)
			journalOK(t, err)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls, syncs := 0, 0
			confirm := func(step context.Context) (upgradegrant.SettlementAck, error) {
				calls++
				if step.Err() != nil || calls != 1 || syncs != 0 {
					t.Fatal("unexpected confirmation")
				}
				ack := upgradegrant.SettlementAck{Node: source.NodeID, Report: report}
				switch name {
				case "wrong_ack":
					ack.Report.Receipt = hash([]byte(rollback["receipt.json"]))
				case "late_proof":
					reply.Proofs[0] = reply.Proofs[1]
				case "late_catalog":
					clear(source.Releases)
				case "late_exchange":
					journalOK(t, exclusive(first+".new", []byte(rollback["receipt.json"]), 0600))
					journalOK(t, os.Rename(first+".new", first))
				case "canceled":
					cancel()
				}
				return ack, nil
			}
			syncFile := func(file *os.File) error {
				syncs++
				return file.Sync()
			}
			err = retireSignedUpgradeTerminal(ctx, stage, source, latest, reply, report, confirm, syncFile)
			if name == "stable" {
				journalOK(t, err)
				if calls != 1 || syncs != 3 {
					t.Fatal("incomplete retirement", calls, syncs)
				}
				if _, err := os.Lstat(j.pending); !os.IsNotExist(err) {
					t.Fatal("marker still present", err)
				}
				if _, err := scanUpgradeJournal(j.data, nil); err != nil {
					t.Fatal("retired journal unreadable", err)
				}
			} else {
				wantCalls := 0
				if name == "late_proof" || name == "late_catalog" || name == "wrong_ack" || name == "late_exchange" || name == "canceled" {
					wantCalls = 1
				}
				if err != ErrRecoveryRequired || calls != wantCalls || syncs != 0 {
					t.Fatal("unexpected retirement", err, calls, syncs)
				}
				got, err := os.Stat(j.pending)
				journalOK(t, err)
				kept, err := os.ReadFile(j.pending)
				journalOK(t, err)
				if !os.SameFile(original, got) || !bytes.Equal(kept, raw) {
					t.Fatal("lost original marker")
				}
			}
			after, err := scanUpgradeRecords(j.data)
			journalOK(t, err)
			if !stage.intact() || len(after.attempts) != 2 || !reflect.DeepEqual(before.records, after.records) ||
				!reflect.DeepEqual(before.install, after.install) || (name != "late_exchange" && !reflect.DeepEqual(before, after)) {
				t.Fatal("changed settlement history or staging")
			}
		})
	}
}
