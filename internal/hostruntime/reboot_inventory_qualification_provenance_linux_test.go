//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"golang.org/x/sys/unix"
)

// inventoryProvenance drives the real qualification provenance writers
// (captureQualification, AcceptQualificationProvenance) and the real prune
// against an inventory fixture root. The qualification lane lives beside the
// root, so the root keeps no lane journal of its own: only the provenance
// directory differs from an otherwise accepted root.
type inventoryProvenance struct {
	q       RecoveryInventoryRequest
	root    Profile
	lane    Profile
	observe qualificationProvenanceObserver
	receipt Receipt
	signer  *executiongrant.Signer
	fleet   *PersistentFleet
}

func newInventoryProvenance(t *testing.T) *inventoryProvenance {
	t.Helper()
	q, add := inventoryFixture(t)
	owner := strings.Repeat("a", 32)
	add(owner, owner, 65536)
	q.Owners = []RecoveryOwnerClaim{{owner, strings.Repeat("d", 32), strings.Repeat("e", 32)}}
	rootDir := q.FleetProfile.Workspace
	laneDir := filepath.Join(filepath.Dir(rootDir), "lane")
	if e := os.Mkdir(laneDir, 0700); e != nil {
		t.Fatal(e)
	}
	_, ev := transitionFixture()
	root := Profile{Workspace: rootDir, RuntimeProfile: ev.Source.Root.RuntimeProfile, RuntimeProfileSHA256: ev.Source.Root.RuntimeProfileSHA256}
	lane := root
	lane.Workspace = laneDir
	lane.PersistentNetworkMode = "restricted_ipv4_egress"
	a, e := pinQualificationWorkspace(rootDir)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	b, e := pinQualificationWorkspace(laneDir)
	if e != nil {
		t.Fatal(e)
	}
	defer b.Close()
	rg, lg := ev.Source.Root, ev.Source.Qualification
	rg.WorkspaceDevice, rg.WorkspaceInode, rg.ProfileSHA256 = a.identity.Device, a.identity.Inode, profileHash(root)
	lg.WorkspaceDevice, lg.WorkspaceInode, lg.ProfileSHA256 = b.identity.Device, b.identity.Inode, profileHash(lane)
	receipt := qualificationReceipt(t)
	receipt.HostGeneration = &lg
	receipt.GenerationSHA256 = lg.hash()
	receipt.ProfileSHA256 = lg.ProfileSHA256
	observe := func(_ context.Context, p Profile) (HostGeneration, checkpoint.Compatibility, error) {
		if p.Workspace == rootDir {
			return rg, ev.Source.Compatibility, nil
		}
		return lg, ev.Source.Compatibility, nil
	}
	key, e := executiongrant.GenerateKey()
	if e != nil {
		t.Fatal(e)
	}
	signer, e := executiongrant.NewSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	return &inventoryProvenance{q: q, root: root, lane: lane, observe: observe, receipt: receipt, signer: signer, fleet: &PersistentFleet{p: root, qualification: &qualificationLane{profile: lane}}}
}

// capture runs one renewal's capture through the real writer, and records
// the smoke journal the acceptance writer's lookup needs in the lane.
func (r *inventoryProvenance) capture(t *testing.T, id string) {
	t.Helper()
	execute := func(context.Context) (Receipt, error) {
		out := r.receipt
		out.OperationID = id
		out.StartedAt = time.Now().UTC()
		out.CompletedAt = out.StartedAt.Add(time.Nanosecond)
		return out, nil
	}
	receipt, e := captureQualification(context.Background(), r.root, r.lane, id, r.observe, execute)
	if e != nil {
		t.Fatal("capture", id, e)
	}
	journal := filepath.Join(r.lane.Workspace, "operations")
	if e = os.Mkdir(journal, 0700); e != nil && !os.IsExist(e) {
		t.Fatal(e)
	}
	if e = writeExclusive(journal, id+".intent.json", intent{GenerationSHA256: receipt.GenerationSHA256, OperationID: id, ProfileSHA256: receipt.ProfileSHA256, StartedAt: receipt.StartedAt}); e != nil {
		t.Fatal(e)
	}
	if e = writeExclusive(journal, id+".receipt.json", receipt); e != nil {
		t.Fatal(e)
	}
}

// accept writes the control plane's acceptance of id through the real writer.
func (r *inventoryProvenance) accept(t *testing.T, id string) {
	t.Helper()
	p, e := r.fleet.LookupQualificationProvenance(context.Background(), id)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	c := QualificationProvenanceAcceptance{Version: 1, NodeID: r.q.NodeID, ChallengeID: id, Epoch: 1, GenerationSHA256: p.Lane.hash(), ReceiptSHA256: p.ReceiptSHA256, ProvenanceSHA256: p.SHA256(), AcceptedAt: now, ValidUntil: now.Add(15 * time.Minute)}
	g, e := r.signer.SignCheckpoint(executiongrant.QualificationProvenanceAcceptScope, c.SHA256(), c.NodeID, c.GenerationSHA256, c.ChallengeID, now, now.Add(30*time.Second))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = r.fleet.AcceptQualificationProvenance(context.Background(), c, g, r.signer.PublicKey()); e != nil {
		t.Fatal("accept", id, e)
	}
}

func (r *inventoryProvenance) path(name string) string {
	return filepath.Join(r.q.FleetProfile.Workspace, qualificationProvenanceDirectory, name)
}

func (r *inventoryProvenance) read(t *testing.T, name string) []byte {
	t.Helper()
	raw, e := os.ReadFile(r.path(name))
	if e != nil {
		t.Fatal(e)
	}
	return raw
}

// write replaces name with raw, as root 0600, keeping the directory valid.
func (r *inventoryProvenance) write(t *testing.T, name string, raw []byte) {
	t.Helper()
	os.Remove(r.path(name))
	if e := os.WriteFile(r.path(name), raw, 0600); e != nil {
		t.Fatal(e)
	}
}

func provenanceID(i int) string { return fmt.Sprintf("%032x", 0xa000+i) }

// standardProvenance is the steady state of a renewing node: three captures,
// the older two accepted, the newest pending.
func standardProvenance(t *testing.T) *inventoryProvenance {
	t.Helper()
	r := newInventoryProvenance(t)
	for i := 0; i < 3; i++ {
		r.capture(t, provenanceID(i))
	}
	r.accept(t, provenanceID(0))
	r.accept(t, provenanceID(1))
	return r
}

func provenanceNodes(g RecoveryGraph) []RecoveryGraphNode {
	var out []RecoveryGraphNode
	for _, n := range g.Nodes {
		if n.Kind == "qualification-provenance" {
			out = append(out, n)
		}
	}
	return out
}

// withoutProvenance is the graph a root without the directory produces.
func withoutProvenance(g RecoveryGraph) RecoveryGraph {
	out := g
	out.Nodes = nil
	for _, n := range g.Nodes {
		if n.Kind != "qualification-provenance" {
			out.Nodes = append(out.Nodes, n)
		}
	}
	return out
}

func requireProvenanceRefusal(t *testing.T, q RecoveryInventoryRequest, reason, path string) {
	t.Helper()
	_, e := InspectRecoveryInventory(context.Background(), q)
	var refusal *RecoveryInventoryRefusal
	if !errors.As(e, &refusal) || !errors.Is(e, ErrRecoveryRequired) {
		t.Fatalf("not refused: %v", e)
	}
	if refusal.Reason != reason || refusal.Path != path {
		t.Fatalf("refusal %q at %q, want %q at %q", refusal.Reason, refusal.Path, reason, path)
	}
}

func TestRebootInventoryAcceptsQualificationProvenanceFromWriter(t *testing.T) {
	r := newInventoryProvenance(t)
	baseline, e := InspectRecoveryInventory(context.Background(), r.q)
	if e != nil {
		t.Fatal("baseline", e)
	}
	for i := 0; i < 3; i++ {
		r.capture(t, provenanceID(i))
	}
	r.accept(t, provenanceID(0))
	r.accept(t, provenanceID(1))
	before := map[string][]byte{}
	entries, _ := os.ReadDir(filepath.Join(r.q.FleetProfile.Workspace, qualificationProvenanceDirectory))
	for _, entry := range entries {
		before[entry.Name()] = r.read(t, entry.Name())
	}
	g, e := InspectRecoveryInventory(context.Background(), r.q)
	if e != nil {
		t.Fatal(e)
	}
	nodes := provenanceNodes(g)
	if len(nodes) != 5 || len(before) != 5 {
		t.Fatalf("provenance nodes %d, files %d, want 5", len(nodes), len(before))
	}
	for _, n := range nodes {
		if n.OwnerOperationID != "" || n.Manifest != nil || n.Route != nil || n.Transition != nil || n.UID != 0 || n.Mode != 0600 {
			t.Fatalf("provenance node binds more than its bytes: %+v", n)
		}
	}
	for _, edge := range g.Edges {
		if strings.HasPrefix(edge.From, qualificationProvenanceDirectory+"/") || strings.HasPrefix(edge.To, qualificationProvenanceDirectory+"/") {
			t.Fatalf("edge reaches provenance: %+v", edge)
		}
	}
	// A root with provenance is otherwise the same graph: an owner, route or
	// record is neither added nor bound by it.
	rest := withoutProvenance(g)
	if a, b := rebootHash("graph", rest), rebootHash("graph", baseline); a != b {
		t.Fatal("provenance changed the rest of the graph")
	}
	if !g.Valid() || g.SHA256() == "" {
		t.Fatal("graph invalid")
	}
	// Nothing re-runs: the directory is byte for byte as the writers left it,
	// and the lane gains nothing.
	after, _ := os.ReadDir(filepath.Join(r.q.FleetProfile.Workspace, qualificationProvenanceDirectory))
	if len(after) != len(before) {
		t.Fatal("inspection changed the directory")
	}
	for name, raw := range before {
		if !bytes.Equal(r.read(t, name), raw) {
			t.Fatal("inspection changed", name)
		}
	}
	lane, _ := os.ReadDir(filepath.Join(r.lane.Workspace, "operations"))
	if len(lane) != 6 {
		t.Fatalf("lane journal has %d records, want 6", len(lane))
	}
}

// The writer's directory exists before its first record (captureDirectory,
// then create), so a crash between leaves it empty.
func TestRebootInventoryAcceptsEmptyQualificationProvenanceDirectory(t *testing.T) {
	r := newInventoryProvenance(t)
	pin, e := pinQualificationWorkspace(r.root.Workspace)
	if e != nil {
		t.Fatal(e)
	}
	defer pin.Close()
	fd, e := pin.captureDirectory(true)
	if e != nil {
		t.Fatal(e)
	}
	unix.Close(fd)
	g, e := InspectRecoveryInventory(context.Background(), r.q)
	if e != nil || len(provenanceNodes(g)) != 0 {
		t.Fatal("empty provenance directory refused", e)
	}
}

// The prune removes a capture before its acceptance. Every midpoint, and its
// completed state, is accepted.
func TestRebootInventoryAcceptsQualificationProvenancePruneMidpoints(t *testing.T) {
	t.Run("orphan_acceptance", func(t *testing.T) {
		r := standardProvenance(t)
		// The prune's first unlink of a superseded accepted pair.
		if e := os.Remove(r.path(provenanceID(0) + ".capture.json")); e != nil {
			t.Fatal(e)
		}
		g, e := InspectRecoveryInventory(context.Background(), r.q)
		if e != nil || len(provenanceNodes(g)) != 4 {
			t.Fatal("orphan acceptance refused", e)
		}
	})
	t.Run("completed_prune", func(t *testing.T) {
		r := newInventoryProvenance(t)
		n := qualificationProvenanceRetainNewest + 3
		for i := 0; i < n; i++ {
			r.capture(t, provenanceID(i))
			r.accept(t, provenanceID(i))
		}
		pin, e := pinQualificationWorkspace(r.root.Workspace)
		if e != nil {
			t.Fatal(e)
		}
		defer pin.Close()
		// Long after every acceptance's grace: only the newest are kept.
		removed, e := pruneQualificationProvenance(context.Background(), pin, nil, "", time.Now().Add(3*time.Hour))
		if e != nil || removed == 0 {
			t.Fatal("prune", removed, e)
		}
		g, e := InspectRecoveryInventory(context.Background(), r.q)
		if e != nil || len(provenanceNodes(g)) != 2*qualificationProvenanceRetainNewest {
			t.Fatal("pruned provenance refused", e, len(provenanceNodes(g)))
		}
	})
}

// Each case changes one thing the writers never leave. Every case is refused
// as qualification_provenance_record at the changed path.
func TestRebootInventoryRefusesTamperedQualificationProvenance(t *testing.T) {
	capture := func(i int) string { return provenanceID(i) + ".capture.json" }
	accepted := func(i int) string { return provenanceID(i) + ".accepted.json" }
	recode := func(t *testing.T, r *inventoryProvenance, name string, edit func(map[string]any)) {
		var v map[string]any
		if e := json.Unmarshal(r.read(t, name), &v); e != nil {
			t.Fatal(e)
		}
		edit(v)
		raw, _ := json.Marshal(v)
		r.write(t, name, raw)
	}
	editCapture := func(t *testing.T, r *inventoryProvenance, name string, edit func(*QualificationProvenance)) {
		var p QualificationProvenance
		if e := decode(r.read(t, name), &p); e != nil {
			t.Fatal(e)
		}
		edit(&p)
		raw, _ := json.Marshal(p)
		r.write(t, name, raw)
	}
	editAcceptance := func(t *testing.T, r *inventoryProvenance, name string, edit func(*AcceptedQualificationProvenance)) {
		var a AcceptedQualificationProvenance
		if e := decode(r.read(t, name), &a); e != nil {
			t.Fatal(e)
		}
		edit(&a)
		raw, _ := json.Marshal(a)
		r.write(t, name, raw)
	}
	cases := []struct {
		name   string
		path   string // relative to the provenance directory; "" is the directory
		tamper func(*testing.T, *inventoryProvenance)
	}{
		{"unknown_name", "notes.json", func(t *testing.T, r *inventoryProvenance) { r.write(t, "notes.json", []byte("{}")) }},
		{"unknown_suffix", provenanceID(0) + ".pending.json", func(t *testing.T, r *inventoryProvenance) {
			r.write(t, provenanceID(0)+".pending.json", r.read(t, capture(0)))
		}},
		{"short_id", "abc.capture.json", func(t *testing.T, r *inventoryProvenance) { r.write(t, "abc.capture.json", r.read(t, capture(0))) }},
		{"not_json", provenanceID(9) + ".capture", func(t *testing.T, r *inventoryProvenance) { r.write(t, provenanceID(9)+".capture", []byte("x")) }},
		{"nested_directory", provenanceID(9), func(t *testing.T, r *inventoryProvenance) {
			if e := os.Mkdir(r.path(provenanceID(9)), 0700); e != nil {
				t.Fatal(e)
			}
		}},
		{"directory_mode", "", func(t *testing.T, r *inventoryProvenance) {
			if e := os.Chmod(filepath.Join(r.q.FleetProfile.Workspace, qualificationProvenanceDirectory), 0750); e != nil {
				t.Fatal(e)
			}
		}},
		{"directory_owner", "", func(t *testing.T, r *inventoryProvenance) {
			if e := os.Chown(filepath.Join(r.q.FleetProfile.Workspace, qualificationProvenanceDirectory), 65536, 65536); e != nil {
				t.Fatal(e)
			}
		}},
		{"capture_mode", capture(1), func(t *testing.T, r *inventoryProvenance) {
			if e := os.Chmod(r.path(capture(1)), 0640); e != nil {
				t.Fatal(e)
			}
		}},
		{"acceptance_mode", accepted(1), func(t *testing.T, r *inventoryProvenance) {
			if e := os.Chmod(r.path(accepted(1)), 0400); e != nil {
				t.Fatal(e)
			}
		}},
		{"capture_owner", capture(2), func(t *testing.T, r *inventoryProvenance) {
			if e := os.Chown(r.path(capture(2)), 65536, 65536); e != nil {
				t.Fatal(e)
			}
		}},
		{"capture_trailing_newline", capture(1), func(t *testing.T, r *inventoryProvenance) {
			r.write(t, capture(1), append(r.read(t, capture(1)), '\n'))
		}},
		{"capture_indented", capture(1), func(t *testing.T, r *inventoryProvenance) {
			var out bytes.Buffer
			json.Indent(&out, r.read(t, capture(1)), "", " ")
			r.write(t, capture(1), out.Bytes())
		}},
		{"capture_case_folded_key", capture(1), func(t *testing.T, r *inventoryProvenance) {
			r.write(t, capture(1), bytes.Replace(r.read(t, capture(1)), []byte(`"version":`), []byte(`"Version":`), 1))
		}},
		{"capture_escaped_key", capture(1), func(t *testing.T, r *inventoryProvenance) {
			r.write(t, capture(1), bytes.Replace(r.read(t, capture(1)), []byte(`"receipt_sha256":`), []byte(`"receipt\u005fsha256":`), 1))
		}},
		{"capture_reordered_keys", capture(1), func(t *testing.T, r *inventoryProvenance) {
			recode(t, r, capture(1), func(map[string]any) {})
		}},
		{"capture_unknown_field", capture(1), func(t *testing.T, r *inventoryProvenance) {
			recode(t, r, capture(1), func(v map[string]any) { v["pid"] = 1 })
		}},
		{"capture_of_another_challenge", capture(7), func(t *testing.T, r *inventoryProvenance) {
			r.write(t, capture(7), r.read(t, capture(2)))
		}},
		{"capture_receipt_digest", capture(2), func(t *testing.T, r *inventoryProvenance) {
			editCapture(t, r, capture(2), func(p *QualificationProvenance) { p.ReceiptSHA256 = strings.Repeat("0", 64) })
		}},
		{"capture_invalid_version", capture(2), func(t *testing.T, r *inventoryProvenance) {
			editCapture(t, r, capture(2), func(p *QualificationProvenance) { p.Version = 2 })
		}},
		{"capture_of_another_root", capture(2), func(t *testing.T, r *inventoryProvenance) {
			editCapture(t, r, capture(2), func(p *QualificationProvenance) { p.Root.WorkspaceInode++ })
		}},
		{"capture_of_another_root_device", capture(2), func(t *testing.T, r *inventoryProvenance) {
			editCapture(t, r, capture(2), func(p *QualificationProvenance) { p.Root.WorkspaceDevice++ })
		}},
		// Consistent in itself (Valid), but of a root on another filesystem.
		{"capture_of_another_root_filesystem", capture(2), func(t *testing.T, r *inventoryProvenance) {
			editCapture(t, r, capture(2), func(p *QualificationProvenance) {
				p.Root.WorkspaceDevice++
				p.Lane.WorkspaceDevice++
				lane := p.Lane
				p.Receipt.HostGeneration = &lane
				p.Receipt.GenerationSHA256 = lane.hash()
				p.ReceiptSHA256 = snapshotHash(p.Receipt)
				if !p.Valid() {
					t.Fatal("edited capture is not Valid: the case would not isolate the root binding")
				}
			})
		}},
		{"capture_oversize", capture(2), func(t *testing.T, r *inventoryProvenance) {
			r.write(t, capture(2), append(r.read(t, capture(2)), bytes.Repeat([]byte(" "), qualificationCaptureMaxBytes)...))
		}},
		{"acceptance_trailing_newline", accepted(0), func(t *testing.T, r *inventoryProvenance) {
			r.write(t, accepted(0), append(r.read(t, accepted(0)), '\n'))
		}},
		{"acceptance_reordered_keys", accepted(0), func(t *testing.T, r *inventoryProvenance) {
			recode(t, r, accepted(0), func(map[string]any) {})
		}},
		{"acceptance_version", accepted(0), func(t *testing.T, r *inventoryProvenance) {
			editAcceptance(t, r, accepted(0), func(a *AcceptedQualificationProvenance) { a.Version = 2 })
		}},
		{"acceptance_invalid", accepted(0), func(t *testing.T, r *inventoryProvenance) {
			editAcceptance(t, r, accepted(0), func(a *AcceptedQualificationProvenance) { a.Acceptance.Epoch = 0 })
		}},
		{"acceptance_other_node", accepted(0), func(t *testing.T, r *inventoryProvenance) {
			editAcceptance(t, r, accepted(0), func(a *AcceptedQualificationProvenance) { a.Acceptance.NodeID = "other" })
		}},
		{"acceptance_of_another_challenge", accepted(2), func(t *testing.T, r *inventoryProvenance) {
			r.write(t, accepted(2), r.read(t, accepted(0)))
		}},
		// Named for capture 2, but bound to capture 0's receipt.
		{"acceptance_unbound_to_capture", accepted(2), func(t *testing.T, r *inventoryProvenance) {
			r.write(t, accepted(2), r.read(t, accepted(0)))
			editAcceptance(t, r, accepted(2), func(a *AcceptedQualificationProvenance) { a.Acceptance.ChallengeID = provenanceID(2) })
		}},
		{"orphan_acceptance_other_node", accepted(0), func(t *testing.T, r *inventoryProvenance) {
			os.Remove(r.path(capture(0)))
			editAcceptance(t, r, accepted(0), func(a *AcceptedQualificationProvenance) { a.Acceptance.NodeID = "other" })
		}},
		{"orphan_acceptance_invalid", accepted(0), func(t *testing.T, r *inventoryProvenance) {
			os.Remove(r.path(capture(0)))
			editAcceptance(t, r, accepted(0), func(a *AcceptedQualificationProvenance) { a.Acceptance.Epoch = 0 })
		}},
		{"orphan_acceptance_version", accepted(0), func(t *testing.T, r *inventoryProvenance) {
			os.Remove(r.path(capture(0)))
			editAcceptance(t, r, accepted(0), func(a *AcceptedQualificationProvenance) { a.Version = 2 })
		}},
		// The writer refuses a grant outside the acceptance window; that
		// bound needs no key, so the unverified grant is held to it.
		{"acceptance_grant_after_window", accepted(0), func(t *testing.T, r *inventoryProvenance) {
			editAcceptance(t, r, accepted(0), func(a *AcceptedQualificationProvenance) {
				a.Grant.Payload.ExpiresAt = a.Acceptance.ValidUntil.Add(time.Second)
			})
		}},
		{"orphan_acceptance_grant_before_window", accepted(0), func(t *testing.T, r *inventoryProvenance) {
			os.Remove(r.path(capture(0)))
			editAcceptance(t, r, accepted(0), func(a *AcceptedQualificationProvenance) {
				a.Grant.Payload.IssuedAt = a.Acceptance.AcceptedAt.Add(-time.Second)
			})
		}},
		{"orphan_acceptance_named_for_another", accepted(8), func(t *testing.T, r *inventoryProvenance) {
			r.write(t, accepted(8), r.read(t, accepted(0)))
		}},
		{"acceptance_oversize", accepted(0), func(t *testing.T, r *inventoryProvenance) {
			r.write(t, accepted(0), append(r.read(t, accepted(0)), bytes.Repeat([]byte(" "), qualificationAcceptanceMaxBytes)...))
		}},
		// Canonical and structurally valid, but larger than the writer's
		// 4 KiB bound: its grant is not verified, so only the bound refuses it.
		{"orphan_acceptance_oversize", accepted(0), func(t *testing.T, r *inventoryProvenance) {
			os.Remove(r.path(capture(0)))
			editAcceptance(t, r, accepted(0), func(a *AcceptedQualificationProvenance) {
				a.Grant.Signature = strings.Repeat("A", qualificationAcceptanceMaxBytes)
			})
		}},
		{"capture_ceiling", "", func(t *testing.T, r *inventoryProvenance) {
			raw := r.read(t, capture(2))
			for i := 3; i <= qualificationProvenanceMaxRecords; i++ {
				r.write(t, capture(i), raw)
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := standardProvenance(t)
			if _, e := InspectRecoveryInventory(context.Background(), r.q); e != nil {
				t.Fatal("baseline refused", e)
			}
			c.tamper(t, r)
			want := qualificationProvenanceDirectory
			if c.path != "" {
				want += "/" + c.path
			}
			requireProvenanceRefusal(t, r.q, RecoveryRefusalQualificationProvenanceRecord, want)
		})
	}
}

// A record whose bytes were never completely written. Both writers create the
// name first and empty a record whose write or fsync failed
// (poisonQualificationRecord).
func TestRebootInventoryRefusesUnfinishedQualificationProvenance(t *testing.T) {
	for _, name := range []string{provenanceID(2) + ".capture.json", provenanceID(1) + ".accepted.json"} {
		for _, form := range []string{"poisoned", "torn"} {
			t.Run(form+"/"+name, func(t *testing.T) {
				r := standardProvenance(t)
				raw := r.read(t, name)
				if form == "poisoned" {
					raw = nil
				} else {
					raw = raw[:len(raw)/2]
				}
				r.write(t, name, raw)
				requireProvenanceRefusal(t, r.q, RecoveryRefusalUnfinishedQualificationProvenance, qualificationProvenanceDirectory+"/"+name)
			})
		}
	}
}

// The graph rule a control plane applies to a provenance node: unbound root
// context of its writer's shape, never anything more.
func TestRebootGraphQualificationProvenanceNodeRule(t *testing.T) {
	r := standardProvenance(t)
	g, e := InspectRecoveryInventory(context.Background(), r.q)
	if e != nil {
		t.Fatal(e)
	}
	index := -1
	for i, n := range g.Nodes {
		// The pending capture: no acceptance shares its challenge.
		if n.Kind == "qualification-provenance" && n.Path == qualificationProvenanceDirectory+"/"+provenanceID(2)+".capture.json" {
			index = i
			break
		}
	}
	if index < 0 {
		t.Fatal("no capture node")
	}
	mutate := func(edit func(*RecoveryGraph)) bool {
		var copied RecoveryGraph
		raw, _ := json.Marshal(g)
		json.Unmarshal(raw, &copied)
		edit(&copied)
		sort.Slice(copied.Nodes, func(i, j int) bool { return copied.Nodes[i].key() < copied.Nodes[j].key() })
		sort.Slice(copied.Edges, func(i, j int) bool { return copied.Edges[i].key() < copied.Edges[j].key() })
		return copied.Valid()
	}
	if !mutate(func(*RecoveryGraph) {}) {
		t.Fatal("copied graph invalid")
	}
	other := ""
	for _, n := range g.Nodes {
		if n.Kind == "ownership" {
			other = n.Path
			break
		}
	}
	for name, edit := range map[string]func(*RecoveryGraph){
		"owner":    func(c *RecoveryGraph) { c.Nodes[index].OwnerOperationID = c.Owners[0].OwnerOperationID },
		"mode":     func(c *RecoveryGraph) { c.Nodes[index].Mode = 0640 },
		"uid":      func(c *RecoveryGraph) { c.Nodes[index].UID = 1 },
		"empty":    func(c *RecoveryGraph) { c.Nodes[index].Size = 0 },
		"oversize": func(c *RecoveryGraph) { c.Nodes[index].Size = qualificationCaptureMaxBytes + 1 },
		"path":     func(c *RecoveryGraph) { c.Nodes[index].Path = qualificationProvenanceDirectory + "/x.json" },
		"other_kind": func(c *RecoveryGraph) {
			c.Nodes[index].Kind = "result"
			c.Nodes[index].OwnerOperationID = c.Owners[0].OwnerOperationID
		},
		"kind_elsewhere": func(c *RecoveryGraph) { c.Nodes[index].Path = "runtime-base-profile.json.capture.json" },
		// A network node carries an owner and no path rule of its own.
		"network_kind": func(c *RecoveryGraph) {
			c.Nodes[index].Kind = "network"
			c.Nodes[index].OwnerOperationID = c.Owners[0].OwnerOperationID
		},
		"edge_from": func(c *RecoveryGraph) {
			c.Edges = append(c.Edges, RecoveryGraphEdge{"command_parent", c.Nodes[index].Path, other})
		},
		"edge_to": func(c *RecoveryGraph) {
			c.Edges = append(c.Edges, RecoveryGraphEdge{"command_parent", other, c.Nodes[index].Path})
		},
		"acceptance_size": func(c *RecoveryGraph) {
			c.Nodes[index].Path = strings.Replace(c.Nodes[index].Path, ".capture.", ".accepted.", 1)
			c.Nodes[index].Size = qualificationAcceptanceMaxBytes + 1
		},
	} {
		if (name == "edge_from" || name == "edge_to") && other == "" {
			t.Fatal("no ownership node")
		}
		if mutate(edit) {
			t.Errorf("%s: graph accepted", name)
		}
	}
}
