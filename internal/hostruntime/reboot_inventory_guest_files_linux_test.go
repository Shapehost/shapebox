//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestfile"
)

// guestFileInventoryFixture builds an inventory root whose owner holds the
// exact output of the guest file writer, PersistentManager.File:
//
//   - a completed put (a receipt without bytes);
//   - a completed get (the guest's bytes and their hash);
//   - a rejected operation (the guest lacks the file capability, so the
//     writer records runtime_unavailable without sending);
//   - an old completed put, written with the writer's own writeExclusive
//     because File refuses an already-expired command, then expired by the
//     live reader fileInventory, which publishes the tombstone and removes
//     the result.
//
// A peer owner holds no journal; it provides a start route of another owner.
type guestFileInventoryFixture struct {
	q                            RecoveryInventoryRequest
	root, owner, peer, workspace string
	m                            *PersistentManager
	backend                      *fileBackendFake
	signer                       *executiongrant.Signer
	put, get, rejected, expired  string
	commands                     map[string]guestfile.Command
}

func newGuestFileInventoryFixture(t *testing.T) guestFileInventoryFixture {
	t.Helper()
	q, add := inventoryFixture(t)
	owner, peer := strings.Repeat("a", 32), strings.Repeat("c", 32)
	add(owner, owner, 65536)
	add(peer, peer, 65537)
	q.Owners = []RecoveryOwnerClaim{{owner, strings.Repeat("d", 32), strings.Repeat("e", 32)}, {peer, strings.Repeat("1", 32), strings.Repeat("2", 32)}}
	root := q.FleetProfile.Workspace
	f := guestFileInventoryFixture{q: q, root: root, owner: owner, peer: peer, workspace: filepath.Join(root, "fleet", owner), put: strings.Repeat("3", 32), get: strings.Repeat("4", 32), rejected: strings.Repeat("5", 32), expired: strings.Repeat("6", 32), commands: map[string]guestfile.Command{}}
	f.m = &PersistentManager{ctx: context.Background(), p: q.FleetProfile}
	f.m.p.Workspace = f.workspace
	f.backend = &fileBackendFake{}
	f.m.session = f.backend
	f.m.active = PersistentStatus{OperationID: owner, CommandSHA256: strings.Repeat("b", 64), State: "running"}
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	if f.signer, e = executiongrant.NewSigner(key); e != nil {
		t.Fatal(e)
	}
	f.writer(t, func() {
		for _, id := range []string{f.put, f.get, f.rejected} {
			c := f.command(id, time.Now().UTC())
			if id == f.get {
				c.Action, c.Size, c.ContentSHA256, c.Data = guestfile.ActionGet, 0, "", nil
				f.commands[id] = c
			}
			f.backend.incapable = id == f.rejected
			want := map[bool]string{false: "completed", true: "rejected"}[id == f.rejected]
			if r, e := f.file(c); e != nil || r.Status != want {
				t.Fatal("file", id, r.Status, r.ErrorCode, e)
			}
		}
		f.backend.incapable = false
		old := f.command(f.expired, time.Now().UTC().Add(-2*time.Hour))
		hash, e := old.SHA256()
		if e != nil {
			t.Fatal(e)
		}
		dir := filepath.Join(f.workspace, guestFileFamily)
		in := guestFileIntent{1, old.FileID, hash, owner, old.IssuedAt, old.ExpiresAt.Add(guestfile.ResultLifetime)}
		r := guestfile.Result{Version: 1, FileID: old.FileID, CommandSHA256: hash, Status: "completed", Size: old.Size, ContentSHA256: old.ContentSHA256, StartedAt: old.IssuedAt, CompletedAt: old.IssuedAt.Add(time.Second)}
		if e = writeExclusive(dir, old.FileID+".intent.json", in); e != nil {
			t.Fatal(e)
		}
		if e = writeExclusive(dir, old.FileID+".result.json", r); e != nil {
			t.Fatal(e)
		}
		if _, e = fileInventory(context.Background(), dir, time.Now().UTC()); e != nil {
			t.Fatal("expire", e)
		}
	})
	return f
}

func (f guestFileInventoryFixture) command(id string, at time.Time) guestfile.Command {
	data := []byte{0, 1, 255}
	c := guestfile.Command{Version: 1, FileID: id, ProjectID: strings.Repeat("d", 32), MachineID: strings.Repeat("e", 32), AssignmentID: strings.Repeat("f", 32), StartOperationID: f.owner, StartCommandSHA256: f.m.active.CommandSHA256, NodeID: f.q.NodeID, NodeGenerationSHA256: f.q.OldGeneration.hash(), MachineGeneration: 1, AssignmentEpoch: 1, Action: guestfile.ActionPut, Name: "binary", Data: data, Size: len(data), ContentSHA256: guestfile.ContentHash(data), TimeoutMS: 30000, IssuedAt: at, ExpiresAt: at.Add(guestfile.CommandLifetime)}
	f.commands[id] = c
	return c
}

func (f guestFileInventoryFixture) file(c guestfile.Command) (guestfile.Result, error) {
	hash, e := c.SHA256()
	if e != nil {
		return guestfile.Result{}, e
	}
	g, e := f.signer.SignFile(hash, c.NodeID, c.NodeGenerationSHA256, c.StartOperationID, c.FileID, time.Now().UTC())
	if e != nil {
		return guestfile.Result{}, e
	}
	return f.m.File(context.Background(), c, g, f.signer.PublicKey())
}

// writer runs body as the old boot's live manager: under the owner lock,
// which ends with that manager before the root is inventoried.
func (f guestFileInventoryFixture) writer(t *testing.T, body func()) {
	t.Helper()
	lock, e := persistentLock(f.workspace)
	if e != nil {
		t.Fatal(e)
	}
	f.m.lock = lock
	f.m.execActive = nil
	body()
	f.m.lock = nil
	if e = lock.Close(); e != nil {
		t.Fatal(e)
	}
}

func (f guestFileInventoryFixture) path(id, phase string) string {
	return filepath.Join(f.workspace, guestFileFamily, id+"."+phase+".json")
}

func (f guestFileInventoryFixture) relative(id, phase string) string {
	return "fleet/" + f.owner + "/" + guestFileFamily + "/" + id + "." + phase + ".json"
}

func (f guestFileInventoryFixture) read(t *testing.T, id, phase string, out any) {
	t.Helper()
	raw, e := os.ReadFile(f.path(id, phase))
	if e != nil {
		t.Fatal(e)
	}
	if e = json.Unmarshal(raw, out); e != nil {
		t.Fatal(e)
	}
}

func (f guestFileInventoryFixture) rewrite(t *testing.T, id, phase string, value any) {
	t.Helper()
	if e := os.Remove(f.path(id, phase)); e != nil && !os.IsNotExist(e) {
		t.Fatal(e)
	}
	inventoryJSON(t, f.root, f.relative(id, phase), value)
}

func (f guestFileInventoryFixture) remove(t *testing.T, id, phase string) {
	t.Helper()
	if e := os.Remove(f.path(id, phase)); e != nil {
		t.Fatal(e)
	}
}

func (f guestFileInventoryFixture) truncate(t *testing.T, id, phase string) {
	t.Helper()
	if e := os.Truncate(f.path(id, phase), 0); e != nil {
		t.Fatal(e)
	}
}

func (f guestFileInventoryFixture) result(t *testing.T, id string, mutate func(*guestfile.Result)) {
	t.Helper()
	var r guestfile.Result
	f.read(t, id, "result", &r)
	mutate(&r)
	f.rewrite(t, id, "result", r)
}

func (f guestFileInventoryFixture) intent(t *testing.T, id string, mutate func(*guestFileIntent)) {
	t.Helper()
	var in guestFileIntent
	f.read(t, id, "intent", &in)
	mutate(&in)
	f.rewrite(t, id, "intent", in)
}

// edit replaces the writer's bytes of one record with an alternative
// encoding of the same value.
func (f guestFileInventoryFixture) edit(t *testing.T, id, phase string, mutate func(string) string) {
	t.Helper()
	raw, e := os.ReadFile(f.path(id, phase))
	if e != nil {
		t.Fatal(e)
	}
	changed := mutate(string(raw))
	if changed == string(raw) {
		t.Fatal("edit left the record unchanged")
	}
	if e = os.WriteFile(f.path(id, phase), []byte(changed), 0600); e != nil {
		t.Fatal(e)
	}
}

func (f guestFileInventoryFixture) tombstone(t *testing.T, mutate func(*guestfile.Result)) {
	t.Helper()
	var r guestfile.Result
	f.read(t, f.expired, "expired", &r)
	mutate(&r)
	f.rewrite(t, f.expired, "expired", r)
}

func TestRebootInventoryAcceptsGuestFileWriterOutput(t *testing.T) {
	f := newGuestFileInventoryFixture(t)
	entries, e := os.ReadDir(filepath.Join(f.workspace, guestFileFamily))
	if e != nil {
		t.Fatal(e)
	}
	names := map[string]bool{}
	for _, entry := range entries {
		names[entry.Name()] = true
	}
	want := []string{f.put + ".intent.json", f.put + ".result.json", f.get + ".intent.json", f.get + ".result.json", f.rejected + ".intent.json", f.rejected + ".result.json", f.expired + ".intent.json", f.expired + ".expired.json"}
	for _, name := range want {
		if !names[name] {
			t.Fatalf("writer did not produce %s: %v", name, names)
		}
	}
	if len(names) != len(want) || f.backend.sends != 2 {
		t.Fatalf("unexpected writer output %v (sends %d)", names, f.backend.sends)
	}
	var got guestfile.Result
	f.read(t, f.get, "result", &got)
	if got.Status != "completed" || len(got.Data) == 0 {
		t.Fatal("get result carries no bytes", got)
	}
	f.read(t, f.rejected, "result", &got)
	if got.ErrorCode != "runtime_unavailable" {
		t.Fatal("rejected result", got)
	}
	graph, e := InspectRecoveryInventory(context.Background(), f.q)
	if e != nil {
		t.Fatal(e)
	}
	kinds := map[string]string{}
	for _, n := range graph.Nodes {
		kinds[n.Path] = n.Kind
	}
	for _, name := range want {
		phase := strings.Split(name, ".")[1]
		kind := map[string]string{"intent": "intent", "result": "result", "expired": "result"}[phase]
		if kinds["fleet/"+f.owner+"/"+guestFileFamily+"/"+name] != kind {
			t.Fatalf("%s not in the graph as %s: %v", name, kind, kinds)
		}
	}
	parents := map[string]string{}
	for _, edge := range graph.Edges {
		if strings.Contains(edge.From, "/"+guestFileFamily+"/") {
			parents[edge.From] = edge.To
		}
	}
	if parents[f.relative(f.put, "intent")] != "fleet/"+f.owner+".json" || parents[f.relative(f.put, "result")] != f.relative(f.put, "intent") || parents[f.relative(f.expired, "expired")] != f.relative(f.expired, "intent") {
		t.Fatalf("guest file edges %v", parents)
	}
	raw, _ := json.Marshal(graph)
	if strings.Contains(string(raw), "AAH/") {
		t.Fatal("private file bytes copied into the graph")
	}
	again, e := InspectRecoveryInventory(context.Background(), f.q)
	if e != nil || again.SHA256() != graph.SHA256() {
		t.Fatal("read-only replay differs", e)
	}

	// Nothing is re-run from an inventoried journal: the writer replays the
	// stored result for a known file ID and never sends it again.
	f.writer(t, func() {
		for _, id := range []string{f.put, f.get, f.rejected} {
			var stored guestfile.Result
			f.read(t, id, "result", &stored)
			r, e := f.file(f.commands[id])
			if e != nil || !reflect.DeepEqual(r, stored) {
				t.Fatal("replay", id, r, e)
			}
		}
	})
	if f.backend.sends != 2 {
		t.Fatal("file operation re-delivered", f.backend.sends)
	}
	after, e := InspectRecoveryInventory(context.Background(), f.q)
	if e != nil || after.SHA256() != graph.SHA256() {
		t.Fatal("replay changed the journal", e)
	}
}

// TestRebootInventoryAcceptsGuestFileClosedForms covers the other closed
// states the writer leaves: an empty journal directory (File creates it
// before it validates a command), and fileExpireAt's window between
// publishing the tombstone and removing the result, with the result valid,
// unknown, or empty from an interrupted write.
func TestRebootInventoryAcceptsGuestFileClosedForms(t *testing.T) {
	t.Run("empty_directory", func(t *testing.T) {
		q, add := inventoryFixture(t)
		owner := strings.Repeat("a", 32)
		add(owner, owner, 65536)
		q.Owners = []RecoveryOwnerClaim{{owner, strings.Repeat("d", 32), strings.Repeat("e", 32)}}
		if _, e := fileDirectory(filepath.Join(q.FleetProfile.Workspace, "fleet", owner)); e != nil {
			t.Fatal(e)
		}
		if _, e := InspectRecoveryInventory(context.Background(), q); e != nil {
			t.Fatal(e)
		}
	})
	leftovers := map[string]func(*testing.T, guestFileInventoryFixture, guestFileIntent){
		"completed": func(t *testing.T, f guestFileInventoryFixture, in guestFileIntent) {
			c := f.commands[f.expired]
			f.rewrite(t, f.expired, "result", guestfile.Result{Version: 1, FileID: in.FileID, CommandSHA256: in.CommandSHA256, Status: "completed", Size: c.Size, ContentSHA256: c.ContentSHA256, StartedAt: in.StartedAt, CompletedAt: in.StartedAt.Add(time.Second)})
		},
		"unknown": func(t *testing.T, f guestFileInventoryFixture, in guestFileIntent) {
			f.rewrite(t, f.expired, "result", guestfile.Result{Version: 1, FileID: in.FileID, CommandSHA256: in.CommandSHA256, Status: "unknown", ErrorCode: "transport_lost", StartedAt: in.StartedAt, CompletedAt: in.StartedAt.Add(time.Second)})
		},
		"empty": func(t *testing.T, f guestFileInventoryFixture, in guestFileIntent) {
			if e := os.WriteFile(f.path(f.expired, "result"), nil, 0600); e != nil {
				t.Fatal(e)
			}
		},
	}
	for name, leave := range leftovers {
		t.Run("tombstone_with_"+name+"_result", func(t *testing.T) {
			f := newGuestFileInventoryFixture(t)
			var in guestFileIntent
			f.read(t, f.expired, "intent", &in)
			leave(t, f, in)
			graph, e := InspectRecoveryInventory(context.Background(), f.q)
			if e != nil {
				t.Fatal(e)
			}
			for _, n := range graph.Nodes {
				if n.Path == f.relative(f.expired, "result") && n.Kind == "result" {
					return
				}
			}
			t.Fatal("leftover result not in the graph")
		})
	}
}

func TestRebootInventoryRefusesUnfinishedGuestFile(t *testing.T) {
	cases := []struct {
		name, id, phase string
		apply           func(*testing.T, guestFileInventoryFixture)
	}{
		// The writer's crash window between the intent and the result.
		{"intent_only", "put", "intent", func(t *testing.T, f guestFileInventoryFixture) { f.remove(t, f.put, "result") }},
		// A replay of that intent: the writer records intent_without_result
		// and does not send.
		{"intent_without_result_replay", "put", "result", func(t *testing.T, f guestFileInventoryFixture) {
			f.remove(t, f.put, "result")
			f.writer(t, func() {
				if r, e := f.file(f.commands[f.put]); e != nil || r.Status != "unknown" || r.ErrorCode != "intent_without_result" {
					t.Fatal("replay", r, e)
				}
			})
			if f.backend.sends != 2 {
				t.Fatal("replay re-delivered", f.backend.sends)
			}
		}},
		// A lost transport through the real writer.
		{"transport_lost", "new", "result", func(t *testing.T, f guestFileInventoryFixture) {
			f.backend.lost = true
			f.writer(t, func() {
				if r, e := f.file(f.command(strings.Repeat("7", 32), time.Now().UTC())); e != nil || r.Status != "unknown" || r.ErrorCode != "transport_lost" {
					t.Fatal("lost", r, e)
				}
			})
		}},
		// writeExclusive truncates a failed write to zero bytes.
		{"empty_result", "put", "result", func(t *testing.T, f guestFileInventoryFixture) { f.truncate(t, f.put, "result") }},
		{"empty_intent", "put", "intent", func(t *testing.T, f guestFileInventoryFixture) { f.truncate(t, f.put, "intent") }},
		{"empty_tombstone", "expired", "expired", func(t *testing.T, f guestFileInventoryFixture) { f.truncate(t, f.expired, "expired") }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newGuestFileInventoryFixture(t)
			if _, e := InspectRecoveryInventory(context.Background(), f.q); e != nil {
				t.Fatal("baseline refused", e)
			}
			c.apply(t, f)
			id := map[string]string{"put": f.put, "expired": f.expired, "new": strings.Repeat("7", 32)}[c.id]
			requireShutdownRefusal(t, f.q, RecoveryRefusalUnfinishedGuestFile, f.relative(id, c.phase))
		})
	}
}

func TestRebootInventoryRefusesTamperedGuestFile(t *testing.T) {
	type tamper struct {
		name, reason, id, phase string
		apply                   func(*testing.T, guestFileInventoryFixture)
	}
	record, binding := RecoveryRefusalGuestFileRecord, RecoveryRefusalGuestFileBinding
	cases := []tamper{
		// Intent.
		{"intent_version", record, "put", "intent", func(t *testing.T, f guestFileInventoryFixture) {
			f.intent(t, f.put, func(in *guestFileIntent) { in.Version = 2 })
		}},
		{"intent_file_id", record, "put", "intent", func(t *testing.T, f guestFileInventoryFixture) {
			f.intent(t, f.put, func(in *guestFileIntent) { in.FileID = f.get })
		}},
		{"intent_command_hash", record, "put", "intent", func(t *testing.T, f guestFileInventoryFixture) {
			f.intent(t, f.put, func(in *guestFileIntent) { in.CommandSHA256 = "x" })
		}},
		{"intent_retention_window", record, "put", "intent", func(t *testing.T, f guestFileInventoryFixture) {
			f.intent(t, f.put, func(in *guestFileIntent) { in.RetainUntil = in.StartedAt.Add(guestFileRetention + time.Second) })
		}},
		{"intent_retention_inverted", record, "put", "intent", func(t *testing.T, f guestFileInventoryFixture) {
			f.intent(t, f.put, func(in *guestFileIntent) { in.RetainUntil = in.StartedAt })
		}},
		{"intent_non_utc", record, "put", "intent", func(t *testing.T, f guestFileInventoryFixture) {
			f.intent(t, f.put, func(in *guestFileIntent) { in.StartedAt = in.StartedAt.In(time.FixedZone("x", 3600)) })
		}},
		{"intent_unknown_field", record, "put", "intent", func(t *testing.T, f guestFileInventoryFixture) {
			raw, e := os.ReadFile(f.path(f.put, "intent"))
			if e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(f.path(f.put, "intent"), append(raw[:len(raw)-1], []byte(`,"extra":1}`)...), 0600); e != nil {
				t.Fatal(e)
			}
		}},
		{"intent_not_canonical", record, "put", "intent", func(t *testing.T, f guestFileInventoryFixture) {
			var in guestFileIntent
			f.read(t, f.put, "intent", &in)
			raw, e := json.MarshalIndent(in, "", " ")
			if e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(f.path(f.put, "intent"), raw, 0600); e != nil {
				t.Fatal(e)
			}
		}},
		{"intent_foreign_owner_start", binding, "put", "intent", func(t *testing.T, f guestFileInventoryFixture) {
			f.intent(t, f.put, func(in *guestFileIntent) { in.StartOperationID = f.peer })
		}},
		{"intent_unrouted_start", binding, "put", "intent", func(t *testing.T, f guestFileInventoryFixture) {
			f.intent(t, f.put, func(in *guestFileIntent) { in.StartOperationID = strings.Repeat("9", 32) })
		}},
		// Result.
		{"result_without_intent", binding, "put", "result", func(t *testing.T, f guestFileInventoryFixture) { f.remove(t, f.put, "intent") }},
		{"result_command_hash", binding, "put", "result", func(t *testing.T, f guestFileInventoryFixture) {
			f.result(t, f.put, func(r *guestfile.Result) { r.CommandSHA256 = strings.Repeat("0", 64) })
		}},
		{"result_file_id", binding, "put", "result", func(t *testing.T, f guestFileInventoryFixture) {
			f.result(t, f.put, func(r *guestfile.Result) { r.FileID = f.get })
		}},
		{"result_version", binding, "put", "result", func(t *testing.T, f guestFileInventoryFixture) {
			f.result(t, f.put, func(r *guestfile.Result) { r.Version = 2 })
		}},
		{"get_bytes_substituted", record, "get", "result", func(t *testing.T, f guestFileInventoryFixture) {
			f.result(t, f.get, func(r *guestfile.Result) { r.Data = []byte{9, 9, 9} })
		}},
		{"get_size", record, "get", "result", func(t *testing.T, f guestFileInventoryFixture) {
			f.result(t, f.get, func(r *guestfile.Result) { r.Size++ })
		}},
		{"put_content_hash", record, "put", "result", func(t *testing.T, f guestFileInventoryFixture) {
			f.result(t, f.put, func(r *guestfile.Result) { r.ContentSHA256 = "" })
		}},
		{"empty_content_hash", record, "put", "result", func(t *testing.T, f guestFileInventoryFixture) {
			f.result(t, f.put, func(r *guestfile.Result) { r.Size = 0 })
		}},
		{"completed_size_bound", record, "put", "result", func(t *testing.T, f guestFileInventoryFixture) {
			f.result(t, f.put, func(r *guestfile.Result) { r.Size = guestfile.MaxFileBytes + 1 })
		}},
		{"completed_with_error", record, "put", "result", func(t *testing.T, f guestFileInventoryFixture) {
			f.result(t, f.put, func(r *guestfile.Result) { r.ErrorCode = "conflict" })
		}},
		{"completed_without_start", record, "put", "result", func(t *testing.T, f guestFileInventoryFixture) {
			f.result(t, f.put, func(r *guestfile.Result) { r.StartedAt = time.Time{} })
		}},
		{"completed_before_start", record, "put", "result", func(t *testing.T, f guestFileInventoryFixture) {
			f.result(t, f.put, func(r *guestfile.Result) { r.CompletedAt = r.StartedAt.Add(-time.Second) })
		}},
		{"completion_missing", record, "put", "result", func(t *testing.T, f guestFileInventoryFixture) {
			f.result(t, f.put, func(r *guestfile.Result) { r.CompletedAt = time.Time{} })
		}},
		{"unsupported_status", record, "put", "result", func(t *testing.T, f guestFileInventoryFixture) {
			f.result(t, f.put, func(r *guestfile.Result) { r.Status = "pending" })
		}},
		{"rejected_with_content", record, "rejected", "result", func(t *testing.T, f guestFileInventoryFixture) {
			f.result(t, f.rejected, func(r *guestfile.Result) { r.Size, r.ContentSHA256 = 3, guestfile.ContentHash([]byte{0, 1, 255}) })
		}},
		{"rejected_with_bytes", record, "rejected", "result", func(t *testing.T, f guestFileInventoryFixture) {
			f.result(t, f.rejected, func(r *guestfile.Result) { r.Data = []byte{1} })
		}},
		{"rejected_error_code", record, "rejected", "result", func(t *testing.T, f guestFileInventoryFixture) {
			f.result(t, f.rejected, func(r *guestfile.Result) { r.ErrorCode = "retry_later" })
		}},
		{"rejected_before_intent", record, "rejected", "result", func(t *testing.T, f guestFileInventoryFixture) {
			var in guestFileIntent
			f.read(t, f.rejected, "intent", &in)
			f.result(t, f.rejected, func(r *guestfile.Result) { r.StartedAt, r.CompletedAt = time.Time{}, in.StartedAt.Add(-time.Second) })
		}},
		{"rejected_non_utc", record, "rejected", "result", func(t *testing.T, f guestFileInventoryFixture) {
			f.result(t, f.rejected, func(r *guestfile.Result) { r.CompletedAt = r.CompletedAt.In(time.FixedZone("x", 3600)) })
		}},
		{"result_not_canonical", record, "put", "result", func(t *testing.T, f guestFileInventoryFixture) {
			var r guestfile.Result
			f.read(t, f.put, "result", &r)
			raw, e := json.MarshalIndent(r, "", " ")
			if e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(f.path(f.put, "result"), raw, 0600); e != nil {
				t.Fatal(e)
			}
		}},
		// Alternative encodings the decoder accepts for the same value: only
		// the writer's exact bytes are its output.
		{"intent_escaped_key", record, "put", "intent", func(t *testing.T, f guestFileInventoryFixture) {
			f.edit(t, f.put, "intent", func(s string) string { return strings.Replace(s, `"version"`, `"\u0076ersion"`, 1) })
		}},
		{"intent_folded_key", record, "put", "intent", func(t *testing.T, f guestFileInventoryFixture) {
			f.edit(t, f.put, "intent", func(s string) string { return strings.Replace(s, `"file_id"`, `"FILE_ID"`, 1) })
		}},
		{"intent_duplicate_key", record, "put", "intent", func(t *testing.T, f guestFileInventoryFixture) {
			f.edit(t, f.put, "intent", func(s string) string { return strings.Replace(s, `{"version":1,`, `{"version":2,"version":1,`, 1) })
		}},
		{"intent_key_order", record, "put", "intent", func(t *testing.T, f guestFileInventoryFixture) {
			f.edit(t, f.put, "intent", func(s string) string {
				return strings.Replace(s, `{"version":1,"file_id":"`+f.put+`"`, `{"file_id":"`+f.put+`","version":1`, 1)
			})
		}},
		{"result_escaped_value", record, "put", "result", func(t *testing.T, f guestFileInventoryFixture) {
			f.edit(t, f.put, "result", func(s string) string {
				return strings.Replace(s, `"status":"completed"`, `"status":"\u0063ompleted"`, 1)
			})
		}},
		{"result_trailing_newline", record, "put", "result", func(t *testing.T, f guestFileInventoryFixture) {
			f.edit(t, f.put, "result", func(s string) string { return s + "\n" })
		}},
		{"tombstone_escaped_value", record, "expired", "expired", func(t *testing.T, f guestFileInventoryFixture) {
			f.edit(t, f.expired, "expired", func(s string) string { return strings.Replace(s, `"result_expired"`, `"result\u005fexpired"`, 1) })
		}},
		{"partial_result", record, "put", "result", func(t *testing.T, f guestFileInventoryFixture) {
			if e := os.WriteFile(f.path(f.put, "result"), []byte(`{"version":1`), 0600); e != nil {
				t.Fatal(e)
			}
		}},
		{"partial_result_beside_tombstone", record, "expired", "result", func(t *testing.T, f guestFileInventoryFixture) {
			if e := os.WriteFile(f.path(f.expired, "result"), []byte(`{"version":1`), 0600); e != nil {
				t.Fatal(e)
			}
		}},
		// Tombstone: only the one fileExpireAt derives from the intent.
		{"tombstone_completion", binding, "expired", "expired", func(t *testing.T, f guestFileInventoryFixture) {
			f.tombstone(t, func(r *guestfile.Result) { r.CompletedAt = r.CompletedAt.Add(time.Second) })
		}},
		{"tombstone_start", binding, "expired", "expired", func(t *testing.T, f guestFileInventoryFixture) {
			f.tombstone(t, func(r *guestfile.Result) { r.StartedAt = r.StartedAt.Add(time.Second) })
		}},
		{"tombstone_status", binding, "expired", "expired", func(t *testing.T, f guestFileInventoryFixture) {
			f.tombstone(t, func(r *guestfile.Result) { r.ErrorCode = "canceled" })
		}},
		{"tombstone_command_hash", binding, "expired", "expired", func(t *testing.T, f guestFileInventoryFixture) {
			f.tombstone(t, func(r *guestfile.Result) { r.CommandSHA256 = strings.Repeat("0", 64) })
		}},
		{"tombstone_content", binding, "expired", "expired", func(t *testing.T, f guestFileInventoryFixture) {
			f.tombstone(t, func(r *guestfile.Result) { r.Data = []byte{1} })
		}},
		{"tombstone_without_intent", binding, "expired", "expired", func(t *testing.T, f guestFileInventoryFixture) { f.remove(t, f.expired, "intent") }},
		// Names, identities and bounds.
		{"unknown_phase", record, "put", "terminal", func(t *testing.T, f guestFileInventoryFixture) {
			var r guestfile.Result
			f.read(t, f.put, "result", &r)
			f.rewrite(t, f.put, "terminal", r)
		}},
		{"record_bound", record, "put", "result", func(t *testing.T, f guestFileInventoryFixture) {
			if e := os.WriteFile(f.path(f.put, "result"), []byte(strings.Repeat(" ", 65537)), 0600); e != nil {
				t.Fatal(e)
			}
		}},
		{"record_mode", record, "put", "result", func(t *testing.T, f guestFileInventoryFixture) {
			if e := os.Chmod(f.path(f.put, "result"), 0640); e != nil {
				t.Fatal(e)
			}
		}},
		{"record_owner", record, "put", "intent", func(t *testing.T, f guestFileInventoryFixture) {
			if e := os.Chown(f.path(f.put, "intent"), 65536, 65536); e != nil {
				t.Fatal(e)
			}
		}},
		{"directory_mode", record, "", "", func(t *testing.T, f guestFileInventoryFixture) {
			if e := os.Chmod(filepath.Join(f.workspace, guestFileFamily), 0750); e != nil {
				t.Fatal(e)
			}
		}},
		{"nested_directory", record, "", "nested", func(t *testing.T, f guestFileInventoryFixture) {
			if e := os.Mkdir(filepath.Join(f.workspace, guestFileFamily, "nested"), 0700); e != nil {
				t.Fatal(e)
			}
		}},
		// A second name outside the registered root (same filesystem).
		{"record_hard_link", "unsupported_object_or_byte_bound", "put", "result", func(t *testing.T, f guestFileInventoryFixture) {
			if e := os.Link(f.path(f.put, "result"), filepath.Join(filepath.Dir(f.root), "result-link.json")); e != nil {
				t.Fatal(e)
			}
		}},
		{"record_symlink", "", "", "", func(t *testing.T, f guestFileInventoryFixture) {
			f.remove(t, f.put, "result")
			if e := os.Symlink(f.get+".result.json", f.path(f.put, "result")); e != nil {
				t.Fatal(e)
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newGuestFileInventoryFixture(t)
			if _, e := InspectRecoveryInventory(context.Background(), f.q); e != nil {
				t.Fatal("baseline refused", e)
			}
			c.apply(t, f)
			path := ""
			switch {
			case c.phase == "nested":
				path = "fleet/" + f.owner + "/" + guestFileFamily + "/nested"
			case c.phase != "":
				id := map[string]string{"put": f.put, "get": f.get, "rejected": f.rejected, "expired": f.expired}[c.id]
				path = f.relative(id, c.phase)
			case c.reason != "":
				path = "fleet/" + f.owner + "/" + guestFileFamily
			}
			requireShutdownRefusal(t, f.q, c.reason, path)
		})
	}
}

// TestRebootInventoryRefusesGuestFileOfNeverLaunchedAlias binds an intent to
// a start route of this owner that never had a prepared runtime: the warm
// resume alias of a claimed attempt that never launched and was retired by
// the real executors. The same records naming the owner's own start are
// accepted, so the refusal is the prepared-runtime binding alone.
func TestRebootInventoryRefusesGuestFileOfNeverLaunchedAlias(t *testing.T) {
	for _, alias := range []bool{false, true} {
		t.Run(map[bool]string{false: "owner_start_accepted", true: "never_launched_alias_refused"}[alias], func(t *testing.T) {
			f := newRetiredResumeInventory(t, true, false)
			if _, e := InspectRecoveryInventory(context.Background(), f.q); e != nil {
				t.Fatal("baseline refused", e)
			}
			owner := f.q.Owners[0].OwnerOperationID
			start := owner
			if alias {
				start = f.id()
			}
			dir, e := fileDirectory(f.base())
			if e != nil {
				t.Fatal(e)
			}
			id := strings.Repeat("3", 32)
			started := time.Now().UTC()
			in := guestFileIntent{1, id, strings.Repeat("4", 64), start, started, started.Add(guestfile.CommandLifetime + guestfile.ResultLifetime)}
			r := guestfile.Result{Version: 1, FileID: id, CommandSHA256: in.CommandSHA256, Status: "rejected", ErrorCode: "runtime_unavailable", StartedAt: started, CompletedAt: started.Add(time.Second)}
			if e = writeExclusive(dir, id+".intent.json", in); e != nil {
				t.Fatal(e)
			}
			if e = writeExclusive(dir, id+".result.json", r); e != nil {
				t.Fatal(e)
			}
			if !alias {
				if _, e = InspectRecoveryInventory(context.Background(), f.q); e != nil {
					t.Fatal("owner start refused", e)
				}
				return
			}
			requireShutdownRefusal(t, f.q, RecoveryRefusalGuestFileBinding, "fleet/"+owner+"/"+guestFileFamily+"/"+id+".intent.json")
		})
	}
}
