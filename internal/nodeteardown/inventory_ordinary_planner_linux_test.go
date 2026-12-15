package nodeteardown

import (
	"context"
	"errors"
	"io"
	"reflect"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/serviceinstall"
)

func TestOrdinaryPlannerLockedReview(t *testing.T) {
	for _, name := range []string{"stable", "blocked", "no lock", "request", "journal", "unbound", "skipped rebuild", "digest drift", "new blocker", "cancelled", "comparison failed"} {
		t.Run(name, func(t *testing.T) {
			f := newApplyFixture(t, applyOptions{workspace: true})
			drillTwoWorkspace(f.fixture)
			f.env.Lock = func(data string) (io.Closer, error) { return serviceinstall.LockInstallData(f.host(data)) }
			in := f.input(&f.decision)
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			before, err := Build(ctx, f.env, in)
			if err != nil || !before.Applicable {
				t.Fatal("ordinary fixture", err, before.Unattributed)
			}
			if _, err := buildWithLockedReview(ctx, f.env, in, func(*planner, Host, func() bool) error {
				t.Fatal("paired review received applicable plan")
				return nil
			}); !errors.Is(err, errInventoryPreview) {
				t.Fatal("paired review opened", err)
			}
			wantReview := false
			switch name {
			case "blocked":
				f.mkdir(laneWS+"/paired-snapshots", 0700, 0, 0)
			case "no lock":
				f.env.Lock = nil
			case "request":
				f.env.InventoryRequest = &hostruntime.RecoveryInventoryRequest{}
			case "journal":
				in.ownJournal = "resume"
			case "unbound":
				in.Decision = nil
			default:
				wantReview = true
			}
			called := false
			got, err := buildForReview(ctx, f.env, in, nil, func(p *planner, host Host, revalidate func() bool) error {
				called = true
				if p.env.heldData == nil || host != before.Host {
					t.Fatal("missing original lock or host")
				}
				if other, err := f.env.Lock(fxData); err == nil {
					other.Close()
					t.Fatal("lock not held")
				}
				switch name {
				case "skipped rebuild":
					return nil
				case "digest drift":
					s := f.units[serviceinstall.NodeUnitName]
					s.UnitFileState += "-changed"
					f.units[serviceinstall.NodeUnitName] = s
				case "new blocker":
					f.mkdir(laneWS+"/snapshot-restores", 0700, 0, 0)
				}
				if revalidate() != (name != "digest drift" && name != "new blocker") {
					t.Fatal("unexpected rebuild result")
				}
				if name == "cancelled" {
					cancel()
				}
				if name == "comparison failed" {
					return errInventoryPreview
				}
				return nil
			})
			if called != wantReview || !reflect.DeepEqual(got, Plan{}) || (err == nil) != (name == "stable") ||
				err != nil && !errors.Is(err, errInventoryPreview) || len(f.calls) != 0 || f.rollbacks != 0 {
				t.Fatalf("called=%t plan=%+v err=%v calls=%v rollbacks=%d", called, got, err, f.calls, f.rollbacks)
			}
			lock, err := serviceinstall.LockInstallData(f.host(fxData))
			if err != nil {
				t.Fatal("leaked lock", err)
			}
			lock.Close()
		})
	}
}
