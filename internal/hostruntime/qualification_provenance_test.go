package hostruntime

import (
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func qualificationProvenanceFixture(t *testing.T) (Profile, Profile, qualificationProvenanceObserver, func(context.Context) (Receipt, error)) {
	t.Helper()
	parent, e := os.UserHomeDir()
	if e != nil {
		t.Fatal(e)
	}
	rootDir, e := os.MkdirTemp(parent, ".qualification-provenance-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(rootDir) })
	laneDir := filepath.Join(rootDir, "qualification")
	if e = os.Mkdir(laneDir, 0700); e != nil {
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
	rg.WorkspaceDevice = a.identity.Device
	rg.WorkspaceInode = a.identity.Inode
	rg.ProfileSHA256 = profileHash(root)
	lg.WorkspaceDevice = b.identity.Device
	lg.WorkspaceInode = b.identity.Inode
	lg.ProfileSHA256 = profileHash(lane)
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
	execute := func(context.Context) (Receipt, error) {
		r := receipt
		r.StartedAt = time.Now().UTC()
		r.CompletedAt = r.StartedAt.Add(time.Nanosecond)
		return r, nil
	}
	return root, lane, observe, execute
}
func TestQualificationProvenanceFreshCaptureAndPinnedRead(t *testing.T) {
	root, lane, observe, execute := qualificationProvenanceFixture(t)
	r, e := captureQualification(context.Background(), root, lane, testID, observe, execute)
	if e != nil {
		t.Fatal(e)
	}
	pin, e := pinQualificationWorkspace(root.Workspace)
	if e != nil {
		t.Fatal(e)
	}
	defer pin.Close()
	p, e := readQualificationProvenance(pin, testID)
	if e != nil || !p.Valid() || p.ReceiptSHA256 != snapshotHash(r) {
		t.Fatal("capture", e)
	}
	journal := filepath.Join(lane.Workspace, "operations")
	if e = os.Mkdir(journal, 0700); e != nil {
		t.Fatal(e)
	}
	if e = writeExclusive(journal, testID+".intent.json", intent{GenerationSHA256: r.GenerationSHA256, OperationID: testID, ProfileSHA256: r.ProfileSHA256, StartedAt: r.StartedAt}); e != nil {
		t.Fatal(e)
	}
	if e = writeExclusive(journal, testID+".receipt.json", r); e != nil {
		t.Fatal(e)
	}
	fleet := &PersistentFleet{p: root, qualification: &qualificationLane{profile: lane}}
	resolved, e := fleet.LookupQualificationProvenance(context.Background(), testID)
	if e != nil || resolved.SHA256() != p.SHA256() {
		t.Fatal("historical resolver", e)
	}
	if _, e = p.EnvironmentForCompatibility(p.RootCompatibility); e != nil {
		t.Fatal(e)
	}
	bad := p.RootCompatibility
	bad.DeviceLayoutSHA256 = profileHash(Profile{})
	if _, e = p.EnvironmentForCompatibility(bad); e == nil {
		t.Fatal("unobserved device layout")
	}
	if e = writeQualificationProvenance(pin, p); !os.IsExist(e) {
		t.Fatal("capture replaced", e)
	}
	if e = os.Rename(root.Workspace, root.Workspace+"-moved"); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(root.Workspace + "-moved") })
	if e = os.Mkdir(root.Workspace, 0700); e != nil {
		t.Fatal(e)
	}
	if _, e = readQualificationProvenance(pin, testID); e == nil {
		t.Fatal("renamed root accepted")
	}
}
func TestQualificationProvenanceRejectsDriftAndIncompleteEvidence(t *testing.T) {
	for _, kind := range []string{"root-drift", "lane-drift", "receipt-generation", "receipt-id", "missing-envelope", "renamed-lane"} {
		t.Run(kind, func(t *testing.T) {
			root, lane, observe, execute := qualificationProvenanceFixture(t)
			calls := 0
			wrapped := func(ctx context.Context, p Profile) (HostGeneration, checkpoint.Compatibility, error) {
				g, c, e := observe(ctx, p)
				calls++
				if kind == "missing-envelope" {
					g.ResourceEnvelope = nil
				}
				if (kind == "root-drift" && calls == 3) || (kind == "lane-drift" && calls == 4) {
					g.CgroupInode++
				}
				return g, c, e
			}
			run := func(ctx context.Context) (Receipt, error) {
				r, e := execute(ctx)
				if kind == "receipt-id" {
					r.OperationID = "ffffffffffffffffffffffffffffffff"
				}
				if kind == "receipt-generation" {
					r.GenerationSHA256 = profileHash(Profile{})
				}
				if kind == "renamed-lane" {
					os.Rename(lane.Workspace, lane.Workspace+"-moved")
					os.Mkdir(lane.Workspace, 0700)
				}
				return r, e
			}
			_, e := captureQualification(context.Background(), root, lane, testID, wrapped, run)
			if kind != "missing-envelope" && kind != "receipt-generation" && e == nil {
				t.Fatal("unsafe capture accepted")
			}
			if _, e = os.Stat(filepath.Join(root.Workspace, "qualification-provenance", testID+".capture.json")); !os.IsNotExist(e) {
				t.Fatal("refusal wrote provenance", e)
			}
		})
	}
}
func TestQualificationProvenanceNeverBackfillsHistoricalReceipt(t *testing.T) {
	root, lane, observe, execute := qualificationProvenanceFixture(t)
	r, _ := execute(context.Background())
	dir := filepath.Join(lane.Workspace, "operations")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	if e := writeExclusive(dir, testID+".intent.json", intent{GenerationSHA256: r.GenerationSHA256, OperationID: testID, ProfileSHA256: r.ProfileSHA256, StartedAt: r.StartedAt}); e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(r)
	if e := os.WriteFile(filepath.Join(dir, testID+".receipt.json"), raw, 0600); e != nil {
		t.Fatal(e)
	}
	calls := 0
	observer := func(ctx context.Context, p Profile) (HostGeneration, checkpoint.Compatibility, error) {
		calls++
		return observe(ctx, p)
	}
	_, e := captureQualification(context.Background(), root, lane, testID, observer, func(context.Context) (Receipt, error) { return r, nil })
	// A complete historical journal returns without new observation or capture.
	if e != nil {
		t.Fatal(e)
	}
	if calls != 0 {
		t.Fatal("observed after existing receipt")
	}
	if _, e = os.Stat(filepath.Join(root.Workspace, "qualification-provenance")); !os.IsNotExist(e) {
		t.Fatal("retroactive capture")
	}
}
