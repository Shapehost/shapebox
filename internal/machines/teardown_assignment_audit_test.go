package machines

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/teardownproof"
	"github.com/shapehost/shapebox/internal/teardownproof/assignmenttest"
)

func TestTeardownAssignmentDigest(t *testing.T) {
	vector, frozen := assignmenttest.Mixed()
	id := func(n int) string { return fmt.Sprintf("%032x", n) }
	encode := func(v any) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	seal := func(rows []audit.Row) teardownAssignmentAnchor {
		prev := make([]byte, 32)
		for i := range rows {
			r := &rows[i]
			r.Schema, r.Seq, r.EventID, r.PrevHash = audit.Schema, int64(i+1), id(500+i), prev
			r.OccurredAt = time.Unix(r.Seq, 0)
			r.RowHash = audit.Hash(*r, prev)
			prev = r.RowHash
		}
		return teardownAssignmentAnchor{NodeID: "node", InstallPlanSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("plan"))),
			GenerationSHA256: vector.GenerationSHA256, Seq: int64(len(rows)), Hash: [32]byte(prev)}
	}
	for _, tc := range []string{"mixed", "changed anchor", "rewritten chain", "missing row", "missing create", "missing restart",
		"implicit stop", "inherited stop", "missing stop admission", "missing stop completion", "wrong stop node", "wrong stop operation",
		"lost implied completion", "missing capture admission", "missing capture completion", "wrong restore project", "missing journal delete",
		"capture only", "snapshot deleted before fork shutdown", "missing fork stop", "missing fork completion",
		"missing snapshot delete admission", "missing snapshot delete completion", "wrong snapshot delete node",
		"wrong snapshot delete operation", "wrong snapshot delete project", "restore after delete", "duplicate snapshot delete",
		"duplicate assignment", "cross-machine assignment", "different template", "different artifacts", "artifact formatting",
		"duplicate assignment field", "aliased command field", "nested duplicate field", "aliased delete receipt", "duplicate artifact field",
		"missing template", "empty stop", "aliased delete detail", "null delete detail", "unexpected restart detail", "aliased snapshot detail", "aliased completion detail",
		"wrong project", "wrong actor", "wrong node generation", "wrong receipt", "wrong head command", "wrong parent command",
		"duplicate delete", "missing delete admission", "extra start", "missing preimage", "journal only"} {
		t.Run(tc, func(t *testing.T) {
			records := teardownAssignmentRecords{Deletes: map[string][]byte{}, Commands: map[string][]byte{}}
			var rows []audit.Row
			add := func(n int, restart bool, journal string) teardownproof.Assignment {
				c := snapshotCommandFixture()
				c.NodeGeneration = vector.GenerationSHA256
				project, owner, del := id(n+1), id(n+2), id(n+3)
				if journal == "snapshot.restore" && tc != "wrong restore project" {
					project = id(31)
				}
				c.MachineID, c.OperationID, c.AssignmentID = id(n), owner, id(n+4)
				admit := func(action, op string, details string) {
					rows = append(rows, audit.Row{Action: action, OperationID: op, Outcome: "accepted", ActorKind: "user", ActorID: "user",
						TargetKind: "machine", TargetID: c.MachineID, ProjectID: project, Details: []byte(details)})
				}
				complete := func(action, op, targetKind, target string) {
					rows = append(rows, audit.Row{Action: action, OperationID: op, Outcome: "succeeded", ActorKind: "node", ActorID: "node", AuthnMethod: "node_mtls", NodeCertFingerprint: make([]byte, 32),
						TargetKind: targetKind, TargetID: target, ProjectID: project, Details: encode(map[string]string{"receipt_sha256": strings.Repeat("a", 64)})})
				}
				if journal != "snapshot.restore" {
					admit("machine.create", owner, `{"template_id":"template"}`)
					records.Commands[owner] = encode(c)
				}
				stop := id(n + 8)
				if restart || journal == "snapshot.create" {
					admit("machine.stop", stop, "{}")
					complete("machine.stop", stop, "machine", c.MachineID)
				}
				if restart {
					c.PreviousCommandSHA256 = c.SHA256()
					c.Version, c.Action, c.Generation = 2, "machine.start", 2
					c.OperationID, c.PreviousOperationID, c.DiskOwnerOperationID, c.AssignmentID = id(n+5), owner, owner, id(n+6)
					// Recompute the final receipt and anchor even for inconsistent
					// but individually valid restart commands.
					switch tc {
					case "duplicate assignment":
						c.AssignmentID = id(n + 4)
					case "cross-machine assignment":
						c.AssignmentID = id(14)
					case "different template":
						c.Template.Name = "other"
					case "different artifacts":
						c.Artifacts = []byte(strings.Replace(string(c.Artifacts), strings.Repeat("1", 64), strings.Repeat("8", 64), 1))
					case "artifact formatting":
						var object map[string]any
						if err := json.Unmarshal(c.Artifacts, &object); err != nil {
							t.Fatal(err)
						}
						c.Artifacts = encode(object)
					}
					if !c.Valid() {
						t.Fatal("invalid fixture command")
					}
					admit("machine.start", c.OperationID, "{}")
					records.Commands[c.OperationID] = encode(c)
				}
				if journal != "" {
					op := id(n + 7)
					if journal == "snapshot.restore" {
						op = owner
					}
					admit(journal, op, fmt.Sprintf(`{"machine_id":"%s"}`, c.MachineID))
					row := &rows[len(rows)-1]
					row.TargetKind, row.TargetID = "snapshot", id(400)
					if journal == "snapshot.create" && tc != "missing capture completion" {
						complete(journal, op, "snapshot", id(400))
					}
				}
				if journal == "snapshot.restore" && tc != "missing fork stop" {
					admit("machine.stop", stop, "{}")
					complete("machine.stop", stop, "machine", c.MachineID)
				}
				if n == 10 && (tc == "implicit stop" || tc == "lost implied completion") {
					admit("machine.delete", del, fmt.Sprintf(`{"stop_operation_id":"%s"}`, stop))
					if tc == "implicit stop" {
						complete("machine.stop", stop, "machine", c.MachineID)
					}
				} else if n == 10 && tc == "inherited stop" {
					admit("machine.stop", stop, "{}")
					admit("machine.delete", del, "{}")
					complete("machine.stop", stop, "machine", c.MachineID)
				} else if n != 40 || tc != "missing journal delete" {
					admit("machine.delete", del, "{}")
				}
				d := hostruntime.DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: c.OperationID, DeleteOperationID: del,
					CommandSHA256: c.SHA256(), ProfileSHA256: strings.Repeat("e", 64), DeletedAt: time.Unix(100, 0).UTC(), RuntimeStopped: true, DisksRemoved: true}
				raw := encode(d)
				sum := sha256.Sum256(raw)
				if journal == "" || tc == "missing capture admission" {
					records.Deletes[del] = raw
				}
				rows = append(rows, audit.Row{Action: "machine.delete", Outcome: "succeeded", ActorKind: "node", ActorID: "node", AuthnMethod: "node_mtls",
					NodeCertFingerprint: make([]byte, 32), OperationID: del, TargetKind: "machine", TargetID: c.MachineID, ProjectID: project,
					Details: encode(map[string]string{"receipt_sha256": hex.EncodeToString(sum[:])})})
				return teardownproof.Assignment{OwnerOperationID: owner, ProjectID: project, MachineID: c.MachineID, HeadOperationID: c.OperationID, CommandSHA256: c.SHA256()}
			}
			restarted := add(20, true, "")
			ordinary := add(10, false, "")
			journalStart := len(rows)
			add(30, false, "snapshot.create")
			forkStart := len(rows)
			if tc != "missing capture admission" && tc != "capture only" {
				add(40, false, "snapshot.restore")
			}
			snapshotDelete := audit.Row{Action: "snapshot.delete", OperationID: id(401), Outcome: "accepted",
				ActorKind: "user", ActorID: "user", TargetKind: "snapshot", TargetID: id(400), ProjectID: id(31), Details: []byte("{}")}
			deleted := snapshotDelete
			deleted.Outcome, deleted.ActorKind, deleted.ActorID, deleted.AuthnMethod = "succeeded", "node", "node", "node_mtls"
			deleted.NodeCertFingerprint = make([]byte, 32)
			deleted.Details = encode(map[string]string{"receipt_sha256": strings.Repeat("a", 64)})
			switch tc {
			case "missing capture admission":
				// Without a restore or a snapshot deletion, the capture
				// completion alone still proves the history is incomplete.
				rows = slices.Delete(rows, journalStart+3, journalStart+4)
			case "missing snapshot delete admission":
				rows = append(rows, deleted)
			case "missing snapshot delete completion":
				rows = append(rows, snapshotDelete)
			case "wrong snapshot delete node":
				deleted.ActorID = "other"
				rows = append(rows, snapshotDelete, deleted)
			case "wrong snapshot delete operation":
				deleted.OperationID = id(402)
				rows = append(rows, snapshotDelete, deleted)
			case "wrong snapshot delete project":
				snapshotDelete.ProjectID = id(99)
				rows = append(rows, snapshotDelete, deleted)
			case "duplicate snapshot delete":
				rows = append(rows, snapshotDelete, deleted, snapshotDelete, deleted)
			case "missing fork completion":
				rows = append(rows[:len(rows)-1], snapshotDelete, deleted)
			case "restore after delete", "snapshot deleted before fork shutdown":
				at := forkStart
				if tc == "snapshot deleted before fork shutdown" {
					at++
				}
				rows = slices.Insert(rows, at, snapshotDelete, deleted)
			default:
				rows = append(rows, snapshotDelete, deleted)
			}
			switch tc {
			case "duplicate assignment field":
				records.Commands[id(22)] = append([]byte(`{"assignment_id":"conflict",`), records.Commands[id(22)][1:]...)
			case "aliased command field":
				records.Commands[id(22)] = append([]byte(`{"NODE_ID":"other",`), records.Commands[id(22)][1:]...)
			case "nested duplicate field":
				records.Commands[id(22)] = []byte(strings.Replace(string(records.Commands[id(22)]), `"template":{`, `"template":{"name":"other",`, 1))
			case "duplicate artifact field":
				records.Commands[id(22)] = []byte(strings.Replace(string(records.Commands[id(22)]), `"artifacts":{`, `"artifacts":{"helper":"other",`, 1))
			case "aliased delete receipt":
				records.Deletes[id(23)] = append([]byte(`{"DISKS_REMOVED":false,`), records.Deletes[id(23)][1:]...)
			case "missing template":
				rows[0].Details = []byte("{}")
			case "empty stop":
				rows[4].Details = []byte(`{"stop_operation_id":""}`)
			case "aliased delete detail":
				rows[4].Details = []byte(`{"STOP_OPERATION_ID":"conflict","stop_operation_id":""}`)
			case "null delete detail":
				rows[4].Details = []byte(`{"stop_operation_id":null}`)
			case "unexpected restart detail":
				rows[3].Details = []byte(`{"template_id":"other"}`)
			case "aliased snapshot detail":
				rows[journalStart+3].Details = []byte(fmt.Sprintf(`{"MACHINE_ID":"conflict","machine_id":"%s"}`, id(30)))
			case "aliased completion detail":
				rows[2].Details = append([]byte(`{"RECEIPT_SHA256":"conflict",`), rows[2].Details[1:]...)
			case "missing create":
				rows = rows[1:]
			case "missing stop admission":
				rows = append(rows[:1], rows[2:]...)
			case "missing stop completion":
				rows = append(rows[:2], rows[3:]...)
			case "wrong stop node":
				rows[2].ActorID = "other"
			case "wrong stop operation":
				rows[2].OperationID = id(90)
			case "missing restart":
				rows = append(rows[:3], rows[4:]...)
			case "wrong project":
				rows[3].ProjectID = id(99)
			case "wrong actor":
				rows[5].ActorKind = "user"
			case "wrong receipt":
				records.Deletes[id(23)] = records.Deletes[id(13)]
			case "wrong head command":
				records.Commands[id(25)] = records.Commands[id(22)]
			case "wrong parent command":
				var c Command
				if err := json.Unmarshal(records.Commands[id(22)], &c); err != nil {
					t.Fatal(err)
				}
				c.AssignmentID = id(99)
				records.Commands[id(22)] = encode(c)
			case "duplicate delete":
				rows = append(rows, rows[5])
			case "missing delete admission":
				rows = append(rows[:4], rows[5:]...)
			case "extra start":
				rows = append(rows, rows[3])
			case "missing preimage":
				delete(records.Deletes, id(13))
			case "journal only":
				rows = rows[journalStart:]
			}
			scope := seal(rows)
			switch tc {
			case "wrong node generation":
				scope.GenerationSHA256 = strings.Repeat("b", 64)
			case "changed anchor":
				scope.Hash[0] ^= 1
			case "rewritten chain":
				rows[0].ActorID = "other"
				seal(rows)
			case "missing row":
				rows = rows[:len(rows)-1]
			}
			got, err := teardownAssignmentDigest(scope, rows, records)
			switch tc {
			case "mixed", "capture only", "snapshot deleted before fork shutdown", "implicit stop", "inherited stop", "artifact formatting":
			default:
				if err != ErrConflict || got != "" {
					t.Fatal("partial or unsupported digest", got, err)
				}
				return
			}
			want := teardownproof.Assignments{Kind: teardownproof.AssignmentsKind, NodeID: scope.NodeID, InstallPlanSHA256: scope.InstallPlanSHA256,
				GenerationSHA256: scope.GenerationSHA256, Owners: []teardownproof.Assignment{ordinary, restarted}}
			if tc == "mixed" {
				// Exercise the challenged producer against the same immutable
				// vector the node consumes, without exposing either verifier.
				checkEnrollmentHistory(t, rows, records, want.SHA256(), seal)
				public, key, keyErr := ed25519.GenerateKey(nil)
				if keyErr != nil {
					t.Fatal(keyErr)
				}
				source := teardownAssignmentAuthority{Retained: frozen.Anchor, Witness: public}
				source.Fetch = func(_ context.Context, _ string, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
					message := append([]byte(assignmentHeadDomain), nonce[:]...)
					return scope, ed25519.Sign(key, append(message, encode(scope)...)), nil
				}
				head, verifyErr := source.verify(t.Context(), rows, records)
				if verifyErr != nil || head != frozen || !reflect.DeepEqual(want, vector) {
					t.Fatal("mixed assignment vector drift", verifyErr, head)
				}
			}
			if err != nil || got != want.SHA256() {
				t.Fatal(got, err)
			}
		})
	}
}

func TestTeardownAssignmentObject(t *testing.T) {
	// Depth four accommodates the network portion of an explicit profile.
	if !assignmentObject([]byte(`{ "template": {"runtime_profile":{"network":{"max_connections":1}}}, "version":2 }`)) {
		t.Fatal("valid nested object refused")
	}
	for _, raw := range []string{
		`{}{}`, `{"a":1}!`, `{"a":"` + "\xff" + `"}`, `{"a":[1]}`, `{"a":null}`, `{"a":1,"\u0061":1}`,
		`{"a":{"b":{"c":{"d":{}}}}}`, `{"A":1}`, `{"a":1,`, `{"a":}`, `{"a":1,}`,
	} {
		if assignmentObject([]byte(raw)) {
			t.Fatalf("malformed evidence accepted: %q", raw)
		}
	}
}
