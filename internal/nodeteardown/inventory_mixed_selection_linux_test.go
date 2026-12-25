package nodeteardown

import (
	"context"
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
