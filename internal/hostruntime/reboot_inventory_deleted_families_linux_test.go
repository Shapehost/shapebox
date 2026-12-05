//go:build linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/executiongrant"
	"github.com/ccycv/agents-cloud/internal/guestexec"
	"github.com/ccycv/agents-cloud/internal/guestfile"
)

// Deleted-owner family composition tests (CKP-06 slice D2). The guest file
// journal and the guest exec retention fence of the deleted owner are written
// by their production writers while its head runs (PersistentManager.File,
// the live expiry fileInventory, and RetireExec), then the head is stopped by
// StopAuthorized and deleted by PersistentManager.Delete.

// deletedFamilies names what the running hook wrote: four guest file IDs (a
// completed put, a rejected operation, an expired put with its tombstone, and
// a lapsed put whose retention ended but whose expiry has not run yet) and
// the completed retirement batch with its receipt.
type deletedFamilies struct {
	put, rejected, expired, lapsed string
	retirement                     guestexec.RetirementCommand
	receipt                        guestexec.RetirementReceipt
}

func newDeletedFamilies() *deletedFamilies {
	return &deletedFamilies{put: strings.Repeat("3", 32), rejected: strings.Repeat("5", 32), expired: strings.Repeat("6", 32), lapsed: strings.Repeat("7", 32)}
}

// write is the running hook: the owner's live manager on the old boot, under
// its exclusive owner lock, which ends before the head is stopped.
func (f *deletedFamilies) write(t *testing.T) func(RecoveryInventoryRequest, string, string) {
	return func(q RecoveryInventoryRequest, owner, head string) {
		t.Helper()
		workspace := filepath.Join(q.FleetProfile.Workspace, "fleet", owner)
		var started PersistentStatus
		raw, e := os.ReadFile(filepath.Join(workspace, "persistent", head+".started.json"))
		if e != nil || json.Unmarshal(raw, &started) != nil {
			t.Fatal("started fixture", e)
		}
		key, e := executiongrant.GenerateKey()
		if e != nil {
			t.Fatal(e)
		}
		signer, e := executiongrant.NewSigner(key)
		if e != nil {
			t.Fatal(e)
		}
		m := &PersistentManager{ctx: context.Background(), p: q.FleetProfile}
		m.p.Workspace = workspace
		lock, e := persistentLock(workspace)
		if e != nil {
			t.Fatal(e)
		}
		m.lock = lock
		backend := &fileBackendFake{}
		m.session = backend
		m.active = PersistentStatus{OperationID: head, CommandSHA256: started.CommandSHA256, State: "running"}
		generation := q.OldGeneration.hash()

		// Guest files: a completed put and a rejected operation through File.
		command := func(id string, at time.Time) guestfile.Command {
			data := []byte{0, 1, 255}
			return guestfile.Command{Version: 1, FileID: id, ProjectID: strings.Repeat("d", 32), MachineID: strings.Repeat("e", 32), AssignmentID: strings.Repeat("f", 32), StartOperationID: head, StartCommandSHA256: started.CommandSHA256, NodeID: q.NodeID, NodeGenerationSHA256: generation, MachineGeneration: 1, AssignmentEpoch: 1, Action: guestfile.ActionPut, Name: "binary", Data: data, Size: len(data), ContentSHA256: guestfile.ContentHash(data), TimeoutMS: 30000, IssuedAt: at, ExpiresAt: at.Add(guestfile.CommandLifetime)}
		}
		for _, id := range []string{f.put, f.rejected} {
			c := command(id, time.Now().UTC())
			hash, e := c.SHA256()
			if e != nil {
				t.Fatal(e)
			}
			g, e := signer.SignFile(hash, c.NodeID, c.NodeGenerationSHA256, c.StartOperationID, c.FileID, time.Now().UTC())
			if e != nil {
				t.Fatal(e)
			}
			backend.incapable = id == f.rejected
			want := map[bool]string{false: "completed", true: "rejected"}[id == f.rejected]
			if r, e := m.File(context.Background(), c, g, signer.PublicKey()); e != nil || r.Status != want {
				t.Fatal("file", id, r.Status, r.ErrorCode, e)
			}
		}
		// Two old puts, written with the writer's own writeExclusive because
		// File refuses an expired command. The live reader expires the first;
		// the second lapses unexpired until after the delete.
		dir := filepath.Join(workspace, guestFileFamily)
		old := func(id string) {
			c := command(id, time.Now().UTC().Add(-2*time.Hour))
			hash, e := c.SHA256()
			if e != nil {
				t.Fatal(e)
			}
			in := guestFileIntent{1, c.FileID, hash, head, c.IssuedAt, c.ExpiresAt.Add(guestfile.ResultLifetime)}
			r := guestfile.Result{Version: 1, FileID: c.FileID, CommandSHA256: hash, Status: "completed", Size: c.Size, ContentSHA256: c.ContentSHA256, StartedAt: c.IssuedAt, CompletedAt: c.IssuedAt.Add(time.Second)}
			if e = writeExclusive(dir, c.FileID+".intent.json", in); e != nil {
				t.Fatal(e)
			}
			if e = writeExclusive(dir, c.FileID+".result.json", r); e != nil {
				t.Fatal(e)
			}
		}
		old(f.expired)
		if _, e = fileInventory(context.Background(), dir, time.Now().UTC()); e != nil {
			t.Fatal("expire", e)
		}
		old(f.lapsed)

		// Guest exec retention: an old windowed execution, written with the
		// writer's own functions, retired by the real RetireExec.
		retired := strings.Repeat("3", 32)
		at := time.Now().UTC().Add(-2 * time.Hour)
		exec := guestexec.Command{Version: 1, ExecID: retired, ProjectID: strings.Repeat("d", 32), MachineID: strings.Repeat("e", 32), AssignmentID: strings.Repeat("f", 32), StartOperationID: head, StartCommandSHA256: started.CommandSHA256, NodeID: q.NodeID, NodeGenerationSHA256: generation, MachineGeneration: 1, AssignmentEpoch: 1, Argv: []string{"/bin/echo", "once"}, Env: []string{}, Cwd: "/", TimeoutMS: 30000, MaxOutputBytes: 4096, IssuedAt: at, ExpiresAt: at.Add(5 * time.Minute), RequestWindowUnix: at.Unix()}
		hash, e := exec.SHA256()
		if e != nil {
			t.Fatal(e)
		}
		execs, e := execDirectory(workspace)
		if e != nil {
			t.Fatal(e)
		}
		in := guestExecIntent{Version: 2, ExecID: retired, CommandSHA256: hash, StartOperationID: head, StartedAt: exec.IssuedAt, RetainUntil: exec.ExpiresAt.Add(guestexec.ResultLifetime), RequestWindowUnix: exec.RequestWindowUnix}
		exit := 0
		result := guestexec.Result{Version: 1, ExecID: retired, CommandSHA256: hash, Status: "completed", RetirementVersion: 1, ExitCode: &exit, StartedAt: exec.IssuedAt, CompletedAt: exec.IssuedAt.Add(time.Second), Stdout: []byte("private")}
		if e = writeExclusive(execs, retired+".intent.json", in); e != nil {
			t.Fatal(e)
		}
		if e = writeExclusive(execs, retired+".result.json", result); e != nil {
			t.Fatal(e)
		}
		if e = preserveExecTerminal(execs, in); e != nil {
			t.Fatal(e)
		}
		var entry guestexec.RetirementEntry
		if e = execRead(filepath.Join(execs, retired+".terminal.json"), &entry); e != nil {
			t.Fatal(e)
		}
		f.retirement = guestexec.RetirementCommand{Version: 1, RetirementID: strings.Repeat("4", 32), OwnerOperationID: owner, NodeID: q.NodeID, NodeGenerationSHA256: generation, Sequence: 1, RejectThroughUnix: time.Now().UTC().Add(-31 * time.Minute).Unix(), Entries: []guestexec.RetirementEntry{entry}}
		retirementHash, e := f.retirement.SHA256()
		if e != nil {
			t.Fatal(e)
		}
		grant, e := signer.SignExecRetirement(retirementHash, q.NodeID, generation, owner, f.retirement.RetirementID, time.Now().UTC())
		if e != nil {
			t.Fatal(e)
		}
		if f.receipt, e = m.RetireExec(context.Background(), f.retirement, grant, signer.PublicKey()); e != nil {
			t.Fatal("retire", e)
		}
		m.lock = nil
		if e = lock.Close(); e != nil {
			t.Fatal(e)
		}
	}
}

// deletedFamiliesFixture is a stopped owner (optionally restarted, optionally
// beside a running peer) holding the guest file and exec retention records,
// not yet deleted.
func deletedFamiliesFixture(t *testing.T, restart, peer bool) (RecoveryInventoryRequest, string, string, *deletedFamilies) {
	t.Helper()
	f := newDeletedFamilies()
	q, owner, head := deletedOwnerFixtureRunning(t, restart, peer, f.write(t))
	return q, owner, head, f
}

func deletedFamilyPath(owner, family, leaf string) string {
	return "fleet/" + owner + "/" + family + "/" + leaf
}

// expireLapsed runs the live guest file expiry after the delete, as the
// helper's sweep or a replayed File does, under the owner lock.
func expireLapsed(t *testing.T, q RecoveryInventoryRequest, owner string) error {
	t.Helper()
	workspace := filepath.Join(q.FleetProfile.Workspace, "fleet", owner)
	lock, e := persistentLock(workspace)
	if e != nil {
		t.Fatal(e)
	}
	defer lock.Close()
	_, e = fileInventory(context.Background(), filepath.Join(workspace, guestFileFamily), time.Now().UTC())
	return e
}

// TestRebootInventoryDeletedOwnerFamilyClosures accepts a deleted owner
// holding its guest file journal and its committed exec retention fence,
// deleted through the owner and through a restart, before and after the live
// expiry runs on the deleted owner. The control-plane binding helpers bind
// exactly the committed state the writer published.
func TestRebootInventoryDeletedOwnerFamilyClosures(t *testing.T) {
	for _, restart := range []bool{false, true} {
		t.Run(map[bool]string{false: "single", true: "restarted-head"}[restart], func(t *testing.T) {
			q, owner, head, f := deletedFamiliesFixture(t, restart, false)
			receipt, e := deleteInFixture(t, q, owner, head)
			if e != nil {
				t.Fatal("delete", e)
			}
			g, nodes, edges := deletedOwnerGraph(t, q)
			root := q.FleetProfile.Workspace
			state := RebootDeletedExecRetirementPath(owner)
			raw, e := os.ReadFile(filepath.Join(root, state))
			if e != nil {
				t.Fatal(e)
			}
			sum := sha256.Sum256(raw)
			digest := hex.EncodeToString(sum[:])
			if want := RebootDeletedExecRetirementSHA256(f.retirement, f.receipt); want != digest {
				t.Fatal("control-plane digest differs from the writer's state", want, digest)
			}
			if n := nodes[state]; n.Kind != "result" || n.OwnerOperationID != owner || n.ContentSHA256 != digest {
				t.Fatalf("state node %#v", n)
			}
			if !RebootDeletedExecRetirementBound(g, owner, digest) || RebootDeletedExecRetirementBound(g, owner, "") || RebootDeletedExecRetirementBound(g, owner, strings.Repeat("0", 64)) {
				t.Fatal("exec retirement binding")
			}
			// Each fact of the binding refuses on its own.
			changed := func(change func(*RecoveryGraph)) RecoveryGraph {
				c := g
				c.Nodes = append([]RecoveryGraphNode(nil), g.Nodes...)
				change(&c)
				return c
			}
			at := func(c *RecoveryGraph) *RecoveryGraphNode {
				for i := range c.Nodes {
					if c.Nodes[i].Path == state {
						return &c.Nodes[i]
					}
				}
				t.Fatal("state node missing")
				return nil
			}
			for name, c := range map[string]RecoveryGraph{
				"kind":  changed(func(c *RecoveryGraph) { at(c).Kind = "intent" }),
				"owner": changed(func(c *RecoveryGraph) { at(c).OwnerOperationID = head + "x" }),
				"sibling": changed(func(c *RecoveryGraph) {
					n := *at(c)
					n.Path = deletedFamilyPath(owner, execRetirementFamily, "state.pending.json")
					c.Nodes = append(c.Nodes, n)
				}),
				"moved": changed(func(c *RecoveryGraph) {
					at(c).Path = deletedFamilyPath(owner, execRetirementFamily, "state.pending.json")
				}),
				"dropped": changed(func(c *RecoveryGraph) { n := at(c); n.Path = "fleet/" + owner + "/elsewhere.json" }),
				"other": changed(func(c *RecoveryGraph) {
					n := *at(c)
					n.Path = deletedFamilyPath(owner, execRetirementFamily, "other.json")
					c.Nodes = append(c.Nodes, n)
				}),
			} {
				if RebootDeletedExecRetirementBound(c, owner, digest) {
					t.Fatal("exec retirement binding ignores", name)
				}
			}
			if !edges["command_parent "+state+" fleet/"+owner+".json"] {
				t.Fatal("state edge missing")
			}
			for id, phases := range map[string][]string{f.put: {"intent", "result"}, f.rejected: {"intent", "result"}, f.expired: {"intent", "expired"}, f.lapsed: {"intent", "result"}} {
				for _, phase := range phases {
					name := deletedFamilyPath(owner, guestFileFamily, id+"."+phase+".json")
					if n := nodes[name]; n.OwnerOperationID != owner || n.Kind == "" {
						t.Fatalf("guest file node %s %#v", name, n)
					}
				}
				if !edges["command_parent "+deletedFamilyPath(owner, guestFileFamily, id+".intent.json")+" fleet/"+head+".json"] {
					t.Fatal("intent edge missing", id)
				}
			}
			digestOf := func(phase string) string {
				raw, _ := os.ReadFile(filepath.Join(root, RebootDeletedOwnerRecordPath(owner, head, phase)))
				sum := sha256.Sum256(raw)
				return hex.EncodeToString(sum[:])
			}
			b := RebootDeletedOwnerBinding{OwnerOperationID: owner, HeadOperationID: head, DeleteOperationID: deletedOwnerDeleteID, CommandSHA256: receipt.CommandSHA256, ReceiptSHA256: digestOf("receipt")}
			if !RebootDeletedOwnerBound(g, b) || RebootCollectionOwnerSubgraphSHA256(g, q.Owners[0].ProjectID, q.Owners[0].MachineID) == "" {
				t.Fatal("delete binding or collection scope lost")
			}
			// The live expiry still runs on the deleted owner.
			if e = expireLapsed(t, q, owner); e != nil {
				t.Fatal("expiry after delete", e)
			}
			after, nodes, _ := deletedOwnerGraph(t, q)
			if _, ok := nodes[deletedFamilyPath(owner, guestFileFamily, f.lapsed+".expired.json")]; !ok {
				t.Fatal("expiry tombstone not inventoried")
			}
			if _, ok := nodes[deletedFamilyPath(owner, guestFileFamily, f.lapsed+".result.json")]; ok {
				t.Fatal("expired result still inventoried")
			}
			again, e := InspectRecoveryInventory(context.Background(), q)
			if e != nil || again.SHA256() != after.SHA256() {
				t.Fatal("read-only replay differs", e)
			}
		})
	}
}

// TestRebootInventoryRefusesDeletedOwnerFamilyStates applies, to a deleted
// owner first proven accepted, every exec retention state the composition
// refuses beside a completed delete, the guest file intents a stopped start
// cannot have, and each family's own unfinished or substituted records, which
// keep their own adapter's typed reason.
func TestRebootInventoryRefusesDeletedOwnerFamilyStates(t *testing.T) {
	type tamper struct {
		name  string
		apply func(t *testing.T, root, owner, head string, f *deletedFamilies) (reason, path string)
	}
	write := func(t *testing.T, root, name string, raw []byte) {
		if e := os.WriteFile(filepath.Join(root, name), raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	readState := func(t *testing.T, root, owner string) execRetirementState {
		var s execRetirementState
		raw, e := os.ReadFile(filepath.Join(root, RebootDeletedExecRetirementPath(owner)))
		if e != nil || json.Unmarshal(raw, &s) != nil {
			t.Fatal(e)
		}
		return s
	}
	intent := func(t *testing.T, root, owner, id string, change func(*guestFileIntent)) string {
		name := deletedFamilyPath(owner, guestFileFamily, id+".intent.json")
		var in guestFileIntent
		raw, e := os.ReadFile(filepath.Join(root, name))
		if e != nil || json.Unmarshal(raw, &in) != nil {
			t.Fatal(e)
		}
		change(&in)
		inventoryJSON(t, root, name, in)
		return name
	}
	stoppedAt := func(t *testing.T, root, owner, head string) time.Time {
		var stopped PersistentStatus
		raw, e := os.ReadFile(filepath.Join(root, "fleet", owner, "persistent", head+".stopped.json"))
		if e != nil || json.Unmarshal(raw, &stopped) != nil || stopped.StoppedAt == nil {
			t.Fatal("stopped record", e)
		}
		return *stopped.StoppedAt
	}
	retirement := func(owner string) string { return "fleet/" + owner + "/" + execRetirementFamily }
	cases := []tamper{
		{"exec-retirement-pending-successor", func(t *testing.T, root, owner, head string, f *deletedFamilies) (string, string) {
			raw, _ := os.ReadFile(filepath.Join(root, RebootDeletedExecRetirementPath(owner)))
			write(t, root, retirement(owner)+"/state.pending.json", raw)
			return RecoveryRefusalDeletedOwnerExecRetirement, retirement(owner) + "/state.pending.json"
		}},
		{"exec-retirement-without-receipt", func(t *testing.T, root, owner, head string, f *deletedFamilies) (string, string) {
			s := readState(t, root, owner)
			s.Receipt = nil
			inventoryJSON(t, root, RebootDeletedExecRetirementPath(owner), s)
			return RecoveryRefusalDeletedOwnerExecRetirement, RebootDeletedExecRetirementPath(owner)
		}},
		{"exec-retirement-empty-directory", func(t *testing.T, root, owner, head string, f *deletedFamilies) (string, string) {
			if e := os.Remove(filepath.Join(root, RebootDeletedExecRetirementPath(owner))); e != nil {
				t.Fatal(e)
			}
			return RecoveryRefusalDeletedOwnerExecRetirement, retirement(owner)
		}},
		{"exec-retirement-only-pending", func(t *testing.T, root, owner, head string, f *deletedFamilies) (string, string) {
			if e := os.Rename(filepath.Join(root, RebootDeletedExecRetirementPath(owner)), filepath.Join(root, retirement(owner), "state.pending.json")); e != nil {
				t.Fatal(e)
			}
			return RecoveryRefusalDeletedOwnerExecRetirement, retirement(owner) + "/state.pending.json"
		}},
		{"exec-retirement-noncanonical", func(t *testing.T, root, owner, head string, f *deletedFamilies) (string, string) {
			raw, _ := json.MarshalIndent(readState(t, root, owner), "", " ")
			write(t, root, RebootDeletedExecRetirementPath(owner), raw)
			return RecoveryRefusalDeletedOwnerExecRetirement, RebootDeletedExecRetirementPath(owner)
		}},
		// The control plane binds the raw digest, so only the writer's exact
		// bytes are accepted: not even a trailing newline.
		{"exec-retirement-trailing-newline", func(t *testing.T, root, owner, head string, f *deletedFamilies) (string, string) {
			raw, _ := os.ReadFile(filepath.Join(root, RebootDeletedExecRetirementPath(owner)))
			write(t, root, RebootDeletedExecRetirementPath(owner), append(raw, '\n'))
			return RecoveryRefusalDeletedOwnerExecRetirement, RebootDeletedExecRetirementPath(owner)
		}},
		{"exec-retirement-torn", func(t *testing.T, root, owner, head string, f *deletedFamilies) (string, string) {
			raw, _ := os.ReadFile(filepath.Join(root, RebootDeletedExecRetirementPath(owner)))
			write(t, root, RebootDeletedExecRetirementPath(owner), raw[:len(raw)/2])
			return RecoveryRefusalDeletedOwnerExecRetirement, RebootDeletedExecRetirementPath(owner)
		}},
		{"exec-retirement-empty-state", func(t *testing.T, root, owner, head string, f *deletedFamilies) (string, string) {
			write(t, root, RebootDeletedExecRetirementPath(owner), nil)
			return RecoveryRefusalDeletedOwnerExecRetirement, RebootDeletedExecRetirementPath(owner)
		}},
		{"exec-retirement-invalid-state", func(t *testing.T, root, owner, head string, f *deletedFamilies) (string, string) {
			s := readState(t, root, owner)
			s.Version = 2
			inventoryJSON(t, root, RebootDeletedExecRetirementPath(owner), s)
			return RecoveryRefusalDeletedOwnerExecRetirement, RebootDeletedExecRetirementPath(owner)
		}},
		{"exec-retirement-nested", func(t *testing.T, root, owner, head string, f *deletedFamilies) (string, string) {
			if e := os.Mkdir(filepath.Join(root, retirement(owner), "nested"), 0700); e != nil {
				t.Fatal(e)
			}
			return RecoveryRefusalDeletedOwnerExecRetirement, retirement(owner) + "/nested"
		}},
		// A sibling the writer never names, not only its pending successor.
		{"exec-retirement-sibling-file", func(t *testing.T, root, owner, head string, f *deletedFamilies) (string, string) {
			raw, _ := os.ReadFile(filepath.Join(root, RebootDeletedExecRetirementPath(owner)))
			write(t, root, retirement(owner)+"/other.json", raw)
			return RecoveryRefusalDeletedOwnerExecRetirement, retirement(owner) + "/other.json"
		}},
		// The fence's own adapter still binds the closed state.
		{"exec-retirement-foreign-generation", func(t *testing.T, root, owner, head string, f *deletedFamilies) (string, string) {
			s := readState(t, root, owner)
			s.Command.NodeGenerationSHA256 = strings.Repeat("c", 64)
			hash, e := s.Command.SHA256()
			if e != nil {
				t.Fatal(e)
			}
			r := *s.Receipt
			r.CommandSHA256 = hash
			s.Receipt = &r
			if !s.valid() {
				t.Fatal("mutated state invalid")
			}
			inventoryJSON(t, root, RebootDeletedExecRetirementPath(owner), s)
			return RecoveryRefusalExecRetirementBinding, RebootDeletedExecRetirementPath(owner)
		}},
		{"exec-retirement-directory-mode", func(t *testing.T, root, owner, head string, f *deletedFamilies) (string, string) {
			if e := os.Chmod(filepath.Join(root, retirement(owner)), 0750); e != nil {
				t.Fatal(e)
			}
			return RecoveryRefusalExecRetirementRecord, retirement(owner)
		}},
		{"guest-file-intent-after-stop", func(t *testing.T, root, owner, head string, f *deletedFamilies) (string, string) {
			stopped := stoppedAt(t, root, owner, head)
			name := intent(t, root, owner, f.put, func(in *guestFileIntent) { in.StartedAt = stopped.Add(time.Second) })
			return RecoveryRefusalDeletedOwnerGuestFile, name
		}},
		{"guest-file-start-without-stop", func(t *testing.T, root, owner, head string, f *deletedFamilies) (string, string) {
			name := intent(t, root, owner, f.put, func(in *guestFileIntent) { in.StartOperationID = strings.Repeat("8", 32) })
			return RecoveryRefusalDeletedOwnerGuestFile, name
		}},
		// Each family's own adapter keeps its typed reasons beside a delete.
		{"guest-file-intent-only", func(t *testing.T, root, owner, head string, f *deletedFamilies) (string, string) {
			if e := os.Remove(filepath.Join(root, deletedFamilyPath(owner, guestFileFamily, f.put+".result.json"))); e != nil {
				t.Fatal(e)
			}
			return RecoveryRefusalUnfinishedGuestFile, deletedFamilyPath(owner, guestFileFamily, f.put+".intent.json")
		}},
		{"guest-file-unknown-result", func(t *testing.T, root, owner, head string, f *deletedFamilies) (string, string) {
			name := deletedFamilyPath(owner, guestFileFamily, f.put+".result.json")
			var r guestfile.Result
			raw, _ := os.ReadFile(filepath.Join(root, name))
			if e := json.Unmarshal(raw, &r); e != nil {
				t.Fatal(e)
			}
			r = guestfile.Result{Version: 1, FileID: r.FileID, CommandSHA256: r.CommandSHA256, Status: "unknown", ErrorCode: "intent_without_result", StartedAt: r.StartedAt, CompletedAt: r.CompletedAt}
			inventoryJSON(t, root, name, r)
			return RecoveryRefusalUnfinishedGuestFile, name
		}},
		{"guest-file-empty-intent", func(t *testing.T, root, owner, head string, f *deletedFamilies) (string, string) {
			name := deletedFamilyPath(owner, guestFileFamily, f.rejected+".intent.json")
			write(t, root, name, nil)
			return RecoveryRefusalUnfinishedGuestFile, name
		}},
		{"guest-file-noncanonical-intent", func(t *testing.T, root, owner, head string, f *deletedFamilies) (string, string) {
			name := deletedFamilyPath(owner, guestFileFamily, f.put+".intent.json")
			var in guestFileIntent
			raw, _ := os.ReadFile(filepath.Join(root, name))
			if e := json.Unmarshal(raw, &in); e != nil {
				t.Fatal(e)
			}
			raw, _ = json.MarshalIndent(in, "", " ")
			write(t, root, name, raw)
			return RecoveryRefusalGuestFileRecord, name
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			q, owner, head, f := deletedFamiliesFixture(t, false, false)
			if _, e := deleteInFixture(t, q, owner, head); e != nil {
				t.Fatal("delete", e)
			}
			deletedOwnerGraph(t, q)
			reason, path := c.apply(t, q.FleetProfile.Workspace, owner, head, f)
			requireDeletionRefusal(t, q, reason, path)
		})
	}
}

// TestRebootInventoryDeletedOwnerFamiliesDeleteCrashRows kills the
// production Delete of an owner holding both families before each durable
// operation: the verdicts run ordinary stopped owner, unfinished_deletion,
// then deleted, exactly as without the families.
func TestRebootInventoryDeletedOwnerFamiliesDeleteCrashRows(t *testing.T) {
	for _, restart := range []bool{false, true} {
		t.Run(map[bool]string{false: "single", true: "restarted"}[restart], func(t *testing.T) {
			runDeleteCrashRows(t, func(t *testing.T) (RecoveryInventoryRequest, string, string) {
				q, owner, head, _ := deletedFamiliesFixture(t, restart, false)
				return q, owner, head
			})
		})
	}
}

// TestRebootInventoryDeletedOwnerExpiryCrashRows kills the live guest file
// expiry that runs on a deleted owner before each durable operation. Every
// state it can leave is the deleted owner accepted, or, when the tombstone's
// exclusive write was interrupted, unfinished_guest_file at that tombstone;
// the completed expiry is accepted again. Every kill point is reached.
func TestRebootInventoryDeletedOwnerExpiryCrashRows(t *testing.T) {
	errKilled := errors.New("killed")
	t.Cleanup(func() { durableHook = nil })
	build := func() (RecoveryInventoryRequest, string, *deletedFamilies) {
		q, owner, head, f := deletedFamiliesFixture(t, false, false)
		if _, e := deleteInFixture(t, q, owner, head); e != nil {
			t.Fatal("delete", e)
		}
		deletedOwnerGraph(t, q)
		return q, owner, f
	}
	var ops []durableOp
	run := func(kill int) string {
		q, owner, f := build()
		seen := 0
		durableHook = func(op durableOp) error {
			if op.Done {
				return nil
			}
			if kill >= 0 && seen >= kill {
				seen++
				return errKilled
			}
			seen++
			if kill < 0 {
				ops = append(ops, op)
			}
			return nil
		}
		err := expireLapsed(t, q, owner)
		durableHook = nil
		if kill >= 0 && kill < len(ops) && !errors.Is(err, errKilled) {
			t.Fatalf("kill %d not observed by the writer: %v", kill, err)
		}
		_, inspectErr := InspectRecoveryInventory(context.Background(), q)
		var refusal *RecoveryInventoryRefusal
		switch {
		case inspectErr == nil:
			return "deleted"
		case errors.As(inspectErr, &refusal) && refusal.Reason == RecoveryRefusalUnfinishedGuestFile && refusal.Path == deletedFamilyPath(owner, guestFileFamily, f.lapsed+".expired.json"):
			return "unfinished"
		}
		t.Fatalf("kill %d: unexpected verdict %v", kill, inspectErr)
		return ""
	}
	if verdict := run(-1); verdict != "deleted" {
		t.Fatal("unkilled expiry", verdict)
	}
	if len(ops) == 0 {
		t.Fatal("expiry made no durable operation")
	}
	for kill := 0; kill <= len(ops); kill++ {
		run(kill)
	}
}

// rebootDeletedFamiliesCollectionFixture is a deleted owner holding both
// families (collectionOwner) beside a live peer, with its DeletedOwner
// collection execution.
func rebootDeletedFamiliesCollectionFixture(t *testing.T) rebootCollectionFixture {
	t.Helper()
	q, owner, head, _ := deletedFamiliesFixture(t, false, true)
	if owner != collectionOwner {
		t.Fatal("fixture owner differs from the collection selection")
	}
	if _, e := deleteInFixture(t, q, owner, head); e != nil {
		t.Fatal("delete", e)
	}
	return rebootDeletedCollectionFixtureFor(t, q, head)
}

func hjRebootCollectionDeletedFamilies(t *testing.T) *hjFixture {
	return hjRebootCollectionFrom(t, rebootDeletedFamiliesCollectionFixture(t))
}

// TestRebootCollectionRemovesDeletedOwnerFamilies collects a deleted owner
// holding both families with the real version 2 executor: its guest file and
// exec retention records are registered, selected and removed with the owner
// directory, and the receipt replays.
func TestRebootCollectionRemovesDeletedOwnerFamilies(t *testing.T) {
	f := rebootDeletedFamiliesCollectionFixture(t)
	found := map[string]int{}
	for _, n := range f.Execution.Graph.Nodes {
		for _, family := range []string{guestFileFamily, execRetirementFamily} {
			if strings.HasPrefix(n.Path, "fleet/"+collectionOwner+"/"+family+"/") {
				found[family]++
			}
		}
	}
	if found[guestFileFamily] != 8 || found[execRetirementFamily] != 1 {
		t.Fatal("families not registered", found)
	}
	result, e := f.run(nil)
	if e != nil {
		t.Fatal("collect", e)
	}
	f.assertCollected(t, result)
	if _, e := os.Lstat(filepath.Join(f.root(), "fleet", collectionOwner)); !os.IsNotExist(e) {
		t.Fatal("owner directory remains", e)
	}
	again, e := f.run(nil)
	if e != nil || again.CommandSHA256 != result.CommandSHA256 {
		t.Fatal("receipt replay differs", e)
	}
}
