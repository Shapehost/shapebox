//go:build integration

package machines

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/audit"
)

func TestTeardownPairedEnrollmentHistory(t *testing.T) {
	pairedEnrollmentHistory(t, "", false)
}

func TestTeardownJointEnrolledPairedHandoff(t *testing.T) {
	pairedEnrollmentHistory(t, jointInventoryChild(t), false)
}

func TestTeardownJointEnrolledPairedRetained(t *testing.T) {
	pairedEnrollmentHistory(t, jointInventoryChild(t), true)
}

func pairedEnrollmentHistory(t *testing.T, child string, retain bool) {
	f, _, reader := assignmentReaderFixture(t)
	node := newEnrolledTeardownNode(t, t.Context(), f.Owner, child)
	inspect := func(s *Store, ctx context.Context, scope teardownReviewScope, key ed25519.PrivateKey, _ Command) {
		scope.Installation, scope.InstallPlanSHA256 = node.installation, node.pin.InstallPlanSHA256
		e, err := s.teardownEvidence(ctx, scope.Schema, scope.Actor, scope.NodeID, scope.GenerationSHA256, scope.QualificationChallengeID)
		if err != nil {
			t.Fatal(err)
		}
		authority, tip, _ := testAssignmentAuthority(t, f.Owner, reader, ctx, scope)
		tx, err := reader.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		rows, err := audit.ReadAssignmentRows(ctx, tx, scope.Schema, tip.Seq, tip.Hash)
		if err != nil {
			t.Fatal(err)
		}
		if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
		pin := node.pin
		scope.Installation.Enrollment, err = pin.enrollmentDigest(ctx, node.nodes, node.want, scope, e)
		if err != nil {
			t.Fatal(err)
		}
		witnessed, err := authority.current(ctx)
		if err != nil || witnessed != tip {
			t.Fatal("witness", err)
		}
		// Keep each negative internally consistent so chain validation alone
		// cannot explain refusal. Never change the database or witnessed tip.
		for _, action := range []string{"enrollment.ticket.issue", "enrollment.redeem", "qualification.accept"} {
			t.Run("missing "+action, func(t *testing.T) {
				copyRows := slices.DeleteFunc(slices.Clone(rows), func(r audit.Row) bool { return r.Action == action })
				if len(copyRows) != len(rows)-1 {
					t.Fatal("expected one removed event")
				}
				prev := make([]byte, 32)
				for i := range copyRows {
					r := &copyRows[i]
					r.Seq, r.PrevHash = int64(i+1), prev
					details, err := audit.CanonicalJSON(r.Details)
					if err != nil {
						t.Fatal(err)
					}
					r.Details = details
					r.RowHash = audit.Hash(*r, prev)
					prev = r.RowHash
				}
				changed := tip
				changed.Seq, changed.Hash = int64(len(copyRows)), [32]byte(prev)
				if _, _, err := auditedLifecycles(changed, copyRows, 0); err != nil {
					t.Fatal("invalid control chain", err)
				}
				if pin.matchesColdPairs(changed, copyRows, e) {
					t.Fatal("accepted incomplete history")
				}
			})
		}
		if !pin.matchesColdPairs(tip, rows, e) {
			t.Fatal("expected paired comparison", pin.qualificationSequence(tip, rows))
		}
		if _, err := teardownAssignmentDigest(tip, rows, teardownAssignmentRecords{}); err != ErrConflict {
			t.Fatal("ordinary digest accepted paired-only history")
		}
		for _, name := range []string{"omitted stop", "other node stop", "omitted suspend", "omitted resume", "checkpoint admission", "other node", "incident", "other incident", "hold leak", "normal revoke"} {
			t.Run(name, func(t *testing.T) {
				r := audit.Row{Seq: tip.Seq + 1, Schema: audit.Schema, EventID: strings.Repeat("e", 32), OccurredAt: rows[len(rows)-1].OccurredAt, PrevHash: tip.Hash[:], Action: "machine.suspend", ActorKind: "node", ActorID: pin.NodeID, AuthnMethod: "node_mtls", NodeCertFingerprint: pin.Certificate[:], Outcome: "succeeded", ProjectID: e.Owners[0].Owner.ProjectID, OperationID: strings.Repeat("d", 32), TargetKind: "machine", TargetID: strings.Repeat("e", 32), Details: fmt.Appendf(nil, `{"receipt_sha256":"%s"}`, strings.Repeat("a", 64))}
				switch name {
				case "omitted stop", "other node stop":
					r.Action = "machine.stop"
					if name == "other node stop" {
						r.ActorID = "other"
						r.NodeCertFingerprint = make([]byte, 32)
					}
				case "omitted resume":
					r.Action = "machine.resume"
				case "checkpoint admission":
					r.Action, r.ActorKind, r.ActorID, r.AuthnMethod, r.NodeCertFingerprint, r.Outcome, r.TargetID = "checkpoint.machine.delete", "user", "operator", "session", nil, "accepted", e.Owners[0].Owner.MachineID
					r.Details = fmt.Appendf(nil, `{"checkpoint_id":"%s"}`, strings.Repeat("f", 32))
				case "incident", "other incident":
					node := pin.NodeID
					if name == "other incident" {
						node = "other"
					}
					r.Action, r.ActorKind, r.ActorID, r.AuthnMethod, r.NodeCertFingerprint = "checkpoint.damage.incident", "system", "control-plane", "none", nil
					r.Details = fmt.Appendf(nil, `{"checkpoint_id":"%s","class":"damage","node_id":"%s","node_mode":"active"}`, strings.Repeat("f", 32), node)
				case "hold leak", "normal revoke":
					r.Action, r.ActorKind, r.ActorID, r.AuthnMethod, r.NodeCertFingerprint, r.TargetKind, r.TargetID, r.ProjectID, r.OperationID = "node.revoke", "user", "admin", "session", nil, "node", pin.NodeID, "", ""
					r.PlatformAdmin = true
					r.Details = []byte(`{"previous_state":"Validating"}`)
					if name == "hold leak" {
						r.Details = []byte(`{"checkpoint_hold_disk_mib":1024,"checkpoint_hold_leak":"unavailable","checkpoint_holds":1,"previous_state":"Validating"}`)
					}
				case "other node":
					r.ActorID = "other"
					r.NodeCertFingerprint = make([]byte, 32)
				}
				r.RowHash = audit.Hash(r, r.PrevHash)
				changed := tip
				changed.Seq, changed.Hash = r.Seq, [32]byte(r.RowHash)
				if pin.matchesColdPairs(changed, append(slices.Clone(rows), r), e) != (name == "other node stop" || name == "other node" || name == "other incident" || name == "normal revoke") {
					t.Fatal("wrong cold history result")
				}
			})
		}
		for _, action := range []string{"reboot.retire", "reboot.collect", "reboot.collect.repair", "publication.restore.failed", "publication.restore.abort", "publication.restore", "publication.create", "reboot.root.register"} {
			cases := []string{"reviewed machine", "unrelated"}
			switch action {
			case "reboot.collect", "publication.restore.failed":
				cases = append(cases, "reviewed node")
			case "publication.restore":
				cases = append(cases, "missing machine")
			case "publication.create", "reboot.root.register":
				cases = []string{"allowed"}
			}
			for _, name := range cases {
				t.Run(action+"/"+name, func(t *testing.T) {
					id, digest := strings.Repeat("d", 32), strings.Repeat("a", 64)
					machine := strings.Repeat("e", 32)
					if name == "reviewed machine" {
						machine = e.Owners[0].Owner.MachineID
					}
					r := audit.Row{Seq: tip.Seq + 1, Schema: audit.Schema, EventID: strings.Repeat("e", 32), OccurredAt: rows[len(rows)-1].OccurredAt, PrevHash: tip.Hash[:],
						Action: action, ActorKind: "user", ActorID: "operator", AuthnMethod: "session", Outcome: "accepted",
						ProjectID: e.Owners[0].Owner.ProjectID, OperationID: id, TargetKind: "machine", TargetID: machine}
					if name == "reviewed node" {
						r.ActorKind, r.ActorID, r.AuthnMethod, r.NodeCertFingerprint = "node", pin.NodeID, "node_mtls", pin.Certificate[:]
					}
					switch action {
					case "reboot.retire":
						r.Details = fmt.Appendf(nil, `{"fence_epoch":1,"registration_id":"%s"}`, id)
					case "reboot.collect":
						r.Details = []byte(`{"family":"machine.reboot.collect"}`)
						if name == "reviewed node" {
							// Defensive malformed input. Only user admission is emitted for reboot.collect.
							r.Outcome, r.Details = "succeeded", fmt.Appendf(nil, `{"receipt_sha256":"%s"}`, digest)
						}
					case "reboot.collect.repair":
						r.PlatformAdmin = true
						r.Details = fmt.Appendf(nil, `{"generation":2,"repair_sha256":"%s"}`, digest)
					case "publication.restore.failed":
						if name != "reviewed node" {
							r.ActorKind, r.ActorID, r.AuthnMethod, r.NodeCertFingerprint = "node", "other", "node_mtls", make([]byte, 32)
						}
						r.Details = fmt.Appendf(nil, `{"class":"failed","restore_operation_id":"%s"}`, id)
					case "publication.restore.abort":
						r.Details = fmt.Appendf(nil, `{"restore_operation_id":"%s"}`, id)
					case "publication.restore":
						r.TargetKind, r.TargetID = "publication", id
						r.Details = fmt.Appendf(nil, `{"machine_id":"%s"}`, machine)
						if name == "missing machine" {
							r.Details = []byte(`{}`)
						}
					case "publication.create":
						r.TargetKind, r.TargetID = "publication", id
						r.Details = fmt.Appendf(nil, `{"snapshot_id":"%s"}`, e.Paired.Snapshots[0].Binding.SnapshotID)
					case "reboot.root.register":
						r.PlatformAdmin, r.TargetKind, r.TargetID, r.Outcome, r.ProjectID, r.OperationID = true, "node", pin.NodeID, "succeeded", "", ""
						r.Details = fmt.Appendf(nil, `{"graph_sha256":"%s","registration_id":"%s","registration_sha256":"%s"}`, digest, id, digest)
					}
					r.RowHash = audit.Hash(r, r.PrevHash)
					changed := tip
					changed.Seq, changed.Hash = r.Seq, [32]byte(r.RowHash)
					if pin.matchesColdPairs(changed, append(slices.Clone(rows), r), e) != (name == "unrelated" || name == "allowed") {
						t.Fatal("wrong cold history result")
					}
				})
			}
		}
		for _, name := range []string{"machine", "project", "owner", "head", "deletion", "generation", "missing owner", "duplicate owner", "capture result", "delete result", "capture operation", "delete operation", "missing restore", "wrong tip", "wrong challenge", "wrong certificate"} {
			t.Run(name, func(t *testing.T) {
				c := *e
				c.Owners = slices.Clone(e.Owners)
				c.snapshotResults = maps.Clone(e.snapshotResults)
				pairs := *e.Paired
				c.Paired = &pairs
				id := pairs.Snapshots[0].Binding.SnapshotID
				results := c.snapshotResults[id]
				a, p := tip, pin
				switch name {
				case "machine":
					c.Owners[0].Owner.MachineID = strings.Repeat("d", 32)
				case "project":
					c.Owners[0].Owner.ProjectID = strings.Repeat("d", 32)
				case "owner":
					c.Owners[0].Owner.OwnerOperationID = strings.Repeat("d", 32)
				case "head":
					c.Owners[0].HeadOperationID = strings.Repeat("d", 32)
				case "deletion":
					c.Owners[0].DeleteSHA256 = strings.Repeat("d", 64)
				case "generation":
					c.Owners[0].GenerationSHA256 = strings.Repeat("d", 64)
				case "missing owner":
					c.Owners = c.Owners[:1]
				case "duplicate owner":
					c.Owners[1] = c.Owners[0]
				case "capture result":
					results.captureHash = pairs.Snapshots[0].CaptureSHA256
				case "delete result":
					results.deleteHash = pairs.Snapshots[0].DeleteSHA256
				case "capture operation":
					results.captureID = results.deleteID
				case "delete operation":
					results.deleteID = results.captureID
				case "missing restore":
					pairs.Restores = nil
				case "wrong tip":
					a.Hash[0] ^= 1
				case "wrong challenge":
					p.ChallengeID = strings.Repeat("d", 32)
				case "wrong certificate":
					p.Certificate[0] ^= 1
				}
				c.snapshotResults[id] = results
				if p.matchesColdPairs(a, rows, &c) {
					t.Fatal("accepted changed evidence")
				}
			})
		}
		checkEnrolledHandoff(t, node, reader, scope, key, true, retain)
	}
	checkMixedSnapshotOwnersOnNode(t, "authorized", inspect, node.store, t.Context(), node.template, node.receipt, node.cert)
	if node.directory != nil {
		node.directory.finish()
	}
}
