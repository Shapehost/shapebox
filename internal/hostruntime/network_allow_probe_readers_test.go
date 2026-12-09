package hostruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/shapehost/shapebox/internal/revs3frozen"
)

// The helper's provenance sidecar embeds the receipt: a retried receipt is
// captured, read back strictly and resolved through the lane journal, and a
// REV_S3 reader refuses the embedded receipt (section 4.5, rollback row).
func TestQualificationProvenanceSidecarKeepsRetryRecord(t *testing.T) {
	root, lane, observe, execute := qualificationProvenanceFixture(t)
	retried := func(ctx context.Context) (Receipt, error) {
		r, e := execute(ctx)
		r.Evidence.Network = validRetryNetwork()
		return r, e
	}
	r, e := captureQualification(context.Background(), root, lane, testID, observe, retried)
	if e != nil || r.Evidence.Network.AllowRetry == nil {
		t.Fatal(e)
	}
	pin, e := pinQualificationWorkspace(root.Workspace)
	if e != nil {
		t.Fatal(e)
	}
	defer pin.Close()
	p, e := readQualificationProvenance(pin, testID)
	if e != nil || !p.Valid() || p.ReceiptSHA256 != snapshotHash(r) || !reflect.DeepEqual(p.Receipt.Evidence.Network.AllowRetry, r.Evidence.Network.AllowRetry) {
		t.Fatal("retried capture", e)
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
		t.Fatal("retried receipt not resolved through the journal", e)
	}
	raw, _ := json.Marshal(p)
	var sidecar struct {
		Receipt json.RawMessage `json:"receipt"`
	}
	if e = json.Unmarshal(raw, &sidecar); e != nil {
		t.Fatal(e)
	}
	var frozen revs3frozen.Receipt
	if revs3frozen.Decode(sidecar.Receipt, &frozen) == nil {
		t.Fatal("REV_S3 reader accepted the sidecar's retried receipt")
	}
}

// Durable reboot-retirement graphs embed the fleet profile: an opted-in
// profile round-trips through the strict decoder with its digest, and a
// REV_S3 reader refuses it.
func TestRecoveryGraphFleetProfileCarriesOptIn(t *testing.T) {
	p := Profile{Version: 1, Workspace: "/srv/agents-cloud", UID: 61001, GID: 61001, RestrictedNetwork: true, QualificationAllowProbeRetry: true}
	g := RecoveryGraph{Version: 2, FleetProfile: p, FleetProfileSHA256: profileHash(p)}
	raw, e := json.Marshal(g)
	if e != nil {
		t.Fatal(e)
	}
	var back RecoveryGraph
	if e = decode(raw, &back); e != nil || !back.FleetProfile.QualificationAllowProbeRetry || profileHash(back.FleetProfile) != g.FleetProfileSHA256 {
		t.Fatal(e)
	}
	again, _ := json.Marshal(back)
	if !bytes.Equal(again, raw) {
		t.Fatal("graph bytes changed")
	}
	var embedded struct {
		FleetProfile json.RawMessage `json:"fleet_profile"`
	}
	_ = json.Unmarshal(raw, &embedded)
	var frozen revs3frozen.Profile
	if revs3frozen.Decode(embedded.FleetProfile, &frozen) == nil {
		t.Fatal("REV_S3 reader accepted an opted-in fleet profile")
	}
	p.QualificationAllowProbeRetry = false
	plain, _ := json.Marshal(p)
	if e = revs3frozen.Decode(plain, &frozen); e != nil {
		t.Fatal(e)
	}
}

// The lane passes the installed event sink to the smoke's probe, and a
// missing sink drops events.
func TestQualificationProbeRetryReportReachesProbe(t *testing.T) {
	var got []AllowProbeRetryEvent
	ctx := withAllowProbeRetryReport(context.Background(), func(e AllowProbeRetryEvent) { got = append(got, e) })
	if report := allowProbeRetryReport(ctx); report == nil {
		t.Fatal("report lost")
	} else {
		report(AllowProbeRetryEvent{Outcome: "not_needed"})
	}
	if len(got) != 1 || allowProbeRetryReport(context.Background()) != nil || allowProbeRetryReport(withAllowProbeRetryReport(context.Background(), nil)) != nil {
		t.Fatal(got)
	}
	f := &PersistentFleet{qualification: &qualificationLane{}}
	if e := f.SetQualificationProbeRetryReport(func(AllowProbeRetryEvent) {}); e != nil || f.qualification.probeRetryReport == nil {
		t.Fatal(e)
	}
	if e := (&PersistentFleet{}).SetQualificationProbeRetryReport(nil); e == nil {
		t.Fatal("report installed without a lane")
	}
}
