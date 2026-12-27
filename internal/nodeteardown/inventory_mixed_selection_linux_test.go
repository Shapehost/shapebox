package nodeteardown

import (
	"context"
	"crypto/ed25519"
	"io"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/serviceinstall"
)

func TestMixedApplySelection(t *testing.T) {
	f := newApplyFixture(t, applyOptions{workspace: true})
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	f.env.Lock = func(data string) (io.Closer, error) {
		f.locks++
		return serviceinstall.LockInstallData(f.host(data))
	}
	before := outsideSnapshot(t, f.root, nil)
	for _, tc := range []struct {
		name     string
		ordinary *ordinaryApplyReview
		paired   *pairedApplyReview
		locks    int
	}{
		{"both assignments", &ordinaryApplyReview{}, nil, 0},
		{"both journals", nil, &pairedApplyReview{}, 0},
		{"all", &ordinaryApplyReview{}, &pairedApplyReview{}, 0},
		{"ordinary plan", nil, nil, 1},
		{"check only", nil, nil, 0},
		{"caller inventory", nil, nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, in := f.env, f.applyInput()
			in.Check = tc.name == "check only"
			if tc.name == "caller inventory" {
				env.InventoryRequest = &hostruntime.RecoveryInventoryRequest{}
			}
			locks := f.locks
			err := compareSelectedInventoryBeforeApply(ctx, env, in, tc.ordinary, tc.paired, &mixedApplyReview{})
			if err != errInventoryPreview || f.locks != locks+tc.locks || len(f.calls) != 0 || f.rollbacks != 0 || outsideSnapshot(t, f.root, nil) != before {
				t.Fatal("mixed selection reached the wrong stage or changed state", err, f.locks-locks)
			}
		})
	}
}

func TestInventoryApplyWindow(t *testing.T) {
	start := time.Now().UTC().Truncate(time.Second)
	expiry := start.Add(3 * time.Minute)
	for _, name := range []string{"ordinary", "mixed", "paired"} {
		t.Run(name, func(t *testing.T) {
			var ordinary *ordinaryApplyReview
			var mixed *mixedApplyReview
			var paired *pairedApplyReview
			var assignment inventoryRevalidation
			var journal pairedInventoryRevalidation
			switch name {
			case "ordinary":
				ordinary = &ordinaryApplyReview{}
				ordinary.review.review.revalidation = &assignment
			case "mixed":
				mixed = &mixedApplyReview{}
				mixed.review.review.revalidation = &assignment
			case "paired":
				paired = &pairedApplyReview{}
				paired.review.pairedRefresh = &journal
			}
			selectWindow := func() inventoryApplyWindow { return selectedApplyWindow(ordinary, paired, mixed) }
			if selectWindow() != (inventoryApplyWindow{}) {
				t.Fatal("unexpected initial bounds")
			}
			assignment.expected.IssuedAt, assignment.expected.ExpiresAt = start.Unix(), expiry.Unix()
			journal.expected.IssuedAt, journal.expected.ExpiresAt = start.Unix(), expiry.Unix()
			window := selectWindow()
			// Widen the caller's copy after selection. The final callback
			// must still be bounded by the original signed seconds.
			assignment.expected.IssuedAt--
			assignment.expected.ExpiresAt++
			journal.expected.IssuedAt--
			journal.expected.ExpiresAt++
			if window == selectWindow() {
				t.Fatal("missed changed authority")
			}
			for _, tc := range []struct {
				name            string
				deadline, after time.Time
				called, want    bool
			}{
				{"issued", expiry, start, true, true},
				{"last instant", expiry, expiry.Add(-time.Nanosecond), true, true},
				{"rollback", expiry, start.Add(-time.Nanosecond), true, false},
				{"expired", expiry, expiry, true, false},
				{"caller deadline", start.Add(time.Minute), start.Add(time.Minute), true, false},
				{"extended deadline", expiry.Add(time.Nanosecond), start, false, false},
				{"canceled", expiry, start, true, false},
				{"journal changed", expiry, start, true, false},
			} {
				ctx, cancel := context.WithDeadline(t.Context(), tc.deadline)
				now, calls := start, 0
				fresh := func() bool {
					calls++
					now = tc.after
					if tc.name == "canceled" {
						cancel()
					}
					return tc.name != "journal changed"
				}
				got := window.confirm(ctx, fresh, func() time.Time { return now })
				cancel()
				if got != tc.want || calls > 1 || (calls == 1) != tc.called {
					t.Errorf("%s: got %t with %d final observations", tc.name, got, calls)
				}
			}
		})
	}
}

func TestInventoryComparisonSnapshot(t *testing.T) {
	f := newApplyFixture(t, applyOptions{workspace: true})
	request := f.applyInput()
	original := request.InstallPlan
	profile := *original.SmokeProfile
	artifact := original.Config.Installer.Artifacts[0].Path
	env := f.env
	calls := 0
	env.Facts = func(_ context.Context, plan serviceinstall.Plan) (HostFacts, error) {
		calls++
		if *plan.SmokeProfile != profile || plan.Config.Installer.Artifacts[0].Path != artifact {
			t.Fatal("host callback received changed evidence")
		}
		plan.SmokeProfile.Path = "callback"
		plan.Config.Installer.Artifacts[0].Path = "callback"
		return HostFacts{}, nil
	}
	if !freezeComparisonPlan(&request, &env) {
		t.Fatal("valid install plan refused")
	}
	original.SmokeProfile.Path = "caller"
	original.Config.Installer.Artifacts[0].Path = "caller"
	for range 2 {
		if _, err := env.Facts(t.Context(), request.InstallPlan); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := env.Facts(t.Context(), original); err != errInventoryPreview || calls != 2 {
		t.Fatal("changed input reached host callback")
	}
}

func TestInventoryReviewSnapshot(t *testing.T) {
	key := func(value byte) ed25519.PublicKey {
		k := make(ed25519.PublicKey, ed25519.PublicKeySize)
		k[0] = value
		return k
	}
	var original ordinaryAssignmentReview
	original.local.Decision = []byte("decision")
	original.local.Owners = []inventoryOwnerEvidence{{HeadOperationID: "head"}}
	original.signed = inventoryExport{Body: []byte("export"), Signature: make([]byte, ed25519.SignatureSize)}
	original.generation.ResourceEnvelope = &hostruntime.ResourceEnvelope{Cgroups: []hostruntime.ResourceCgroup{{Path: "path"}}}
	original.review.witness = &inventoryWitness{key: key(1)}
	original.review.revalidation = &inventoryRevalidation{key: key(2)}
	original.review.revalidation.expected.Snapshot = 3
	frozen := original
	if !freezeAssignmentInputs(&frozen) {
		t.Fatal("failed to detach assignment inputs")
	}
	original.local.Decision[0] = 'x'
	original.local.Owners[0].HeadOperationID = "changed"
	original.signed.Body[0] = 'x'
	original.signed.Signature[0] = 1
	original.generation.ResourceEnvelope.Cgroups[0].Path = "changed"
	original.review.witness.key[0] = 4
	original.review.revalidation.key[0] = 5
	original.review.revalidation.expected.Snapshot++
	if string(frozen.local.Decision) != "decision" || frozen.local.Owners[0].HeadOperationID != "head" ||
		string(frozen.signed.Body) != "export" || frozen.signed.Signature[0] != 0 ||
		frozen.generation.ResourceEnvelope.Cgroups[0].Path != "path" ||
		frozen.review.witness.key[0] != 1 || frozen.review.revalidation.key[0] != 2 ||
		frozen.review.revalidation.expected.Snapshot != 3 {
		t.Fatal("assignment snapshot changed after caller buffer reuse")
	}
	paired := inventoryReview{pairedRefresh: &pairedInventoryRevalidation{key: key(6)}}
	selected := paired
	signed := original.signed
	if !freezeReviewInputs(&selected, &signed) {
		t.Fatal("failed to detach paired inputs")
	}
	paired.pairedRefresh.key[0] = 7
	paired.pairedRefresh.preApply = true
	if selected.pairedRefresh.key[0] != 6 || selected.pairedRefresh.preApply {
		t.Fatal("paired review followed caller mutation")
	}
}
