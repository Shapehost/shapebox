package nodeteardown

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/serviceinstall"
)

// Model a previously reviewed v1 file. The graph and request pins are
// synthetic. No issuer or reader should be contacted by a v1 resume.
func TestApplyInventoryAuthorityRequired(t *testing.T) {
	for _, state := range []string{"fresh", "creating", "committed", "partial", "completed", "invalid receipt"} {
		t.Run(state, func(t *testing.T) {
			f := newApplyFixture(t, applyOptions{workspace: true})
			f.mkdir(laneWS, 0700, 0, 0)
			f.replan()
			q := hostruntime.RecoveryInventoryRequest{NodeID: fxNodeID, FleetProfile: hostruntime.Profile{Workspace: laneWS}}
			request := FileSHA256(dvJSON(t, q))
			found := false
			for i, o := range f.plan.Objects {
				if o.Path == laneWS && o.Class == ClassRuntime && o.Disposition == DispositionRetain {
					f.plan.Objects[i].Evidence = inventoryWorkspaceEvidence(request, FileSHA256([]byte("fixture graph")))
					found = true
				}
			}
			if !found {
				t.Fatal("missing retained workspace")
			}
			f.plan.Digest = f.plan.digest()
			var err error
			f.planBytes, err = Encode(f.plan)
			if err != nil {
				t.Fatal(err)
			}
			f.planSHA = FileSHA256(f.planBytes)
			receipt := seedInventoryApplyJournal(t, f, state)
			before, calls, rollbacks := outsideSnapshot(t, f.root, nil), len(f.calls), f.rollbacks
			f.env.Drain = func(context.Context, hostruntime.Profile) error {
				t.Fatal("unexpected planner reconstruction")
				return nil
			}
			for _, supplied := range []bool{true, false} {
				env := f.env
				if supplied {
					env.InventoryRequest, env.InventoryRequestSHA256 = &q, request
				}
				for _, check := range []bool{true, false} {
					in := f.applyInput()
					in.Check = check
					locks := f.locks
					got, err := Apply(t.Context(), env, in)
					if f.locks != locks+1 || outsideSnapshot(t, f.root, nil) != before || len(f.calls) != calls || f.rollbacks != rollbacks {
						t.Fatal("missing lock or changed state", supplied, check)
					}
					switch state {
					case "completed":
						if err != nil || got.Status != StatusAlreadyApplied || got.Receipt == nil || got.Receipt.Digest != receipt {
							t.Fatal("completed receipt not verified", got.Status, err)
						}
					case "invalid receipt":
						if refusal(err) != RefusalRecoveryRequired || got != (ApplyResult{}) {
							t.Fatal("invalid receipt not refused", got.Status, err)
						}
					default:
						var r *Refusal
						if !errors.As(err, &r) || r.Reason != RefusalInventoryAuthorityRequired || r.Path != laneWS || got != (ApplyResult{}) {
							t.Fatal("expected inventory authority refusal", supplied, check, got.Status, err)
						}
					}
				}
			}
		})
	}
}

// Use the original journal writers under the fixture prefix to reproduce
// pre-existing interruptions and completed archives without a live apply.
func seedInventoryApplyJournal(t *testing.T, f *applyFixture, state string) string {
	t.Helper()
	if state == "fresh" {
		return ""
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	fs, err := openFS(f.root, f.env.RootUID)
	must(err)
	defer fs.close()
	layout := serviceinstall.TeardownLayoutOf(f.ip)
	fs.owned = map[string]uint32{layout.State: f.env.ServiceUID}
	a := applier{
		ctx: t.Context(), env: f.env, fs: fs, plan: f.plan, ip: f.ip, sha: f.planSHA, layout: layout,
		journal: filepath.Join(layout.DataDir, JournalDirName, f.planSHA),
		results: map[int]stepRecord{}, anchors: map[string]Anchor{}, moved: map[string]string{}, objects: map[string]Object{},
	}
	for _, o := range f.plan.Objects {
		a.objects[o.Path] = o
	}
	if state == "creating" {
		a.env.Fault = func(point string) error {
			if point == "journal:before-commit" {
				return errCrash
			}
			return nil
		}
		if err := a.commitJournal(f.planBytes, journalAbsent); !errors.Is(err, errCrash) {
			t.Fatal("expected uncommitted journal", err)
		}
		return ""
	}
	must(a.commitJournal(f.planBytes, journalAbsent))
	if state == "committed" {
		return ""
	}
	if state == "invalid receipt" {
		f.write(a.journal+"/receipt.json", []byte("{}"), 0600, 0, 0)
		return ""
	}
	for _, action := range f.plan.Actions {
		must(a.runStep(action))
		if state == "partial" {
			return ""
		}
	}
	r, err := a.writeReceipt()
	must(err)
	return r.Digest
}

func TestApplyUnusedInventoryRequest(t *testing.T) {
	f := newApplyFixture(t, applyOptions{workspace: true})
	f.mkdir(laneWS, 0700, 0, 0)
	f.replan()
	q := hostruntime.RecoveryInventoryRequest{NodeID: fxNodeID, FleetProfile: hostruntime.Profile{Workspace: laneWS}}
	f.env.InventoryRequest, f.env.InventoryRequestSHA256 = &q, FileSHA256(dvJSON(t, q))
	f.env.Inventory = func(context.Context, hostruntime.RecoveryInventoryRequest) (hostruntime.RecoveryGraph, error) {
		t.Fatal("empty workspace should not use inventory")
		return hostruntime.RecoveryGraph{}, nil
	}
	before := outsideSnapshot(t, f.root, nil)
	in := f.applyInput()
	in.Check = true
	result, err := Apply(t.Context(), f.env, in)
	if err != nil || result.Status != StatusChecked || outsideSnapshot(t, f.root, nil) != before || len(f.calls) != 0 {
		t.Fatal("unused request changed empty workspace check", result.Status, err)
	}
}
