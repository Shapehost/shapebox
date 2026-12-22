//go:build integration

package nodeteardown

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/teardownproof"
	"github.com/shapehost/shapebox/internal/teardownproof/jointtest"
	"golang.org/x/sys/unix"
)

// Capture completion before enrollment under a separate DATA lock.
// Hold the review lock across all subsequent SQL observations.
func TestTeardownEnrolledDirectoryChild(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_ISOLATED_TEARDOWN") != "1" {
		t.Skip("requires isolated joint fixture")
	}
	requireRoot(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	scanner := bufio.NewScanner(os.Stdin)
	receive := func() string {
		t.Helper()
		if !scanner.Scan() {
			t.Fatal("missing directory review input", scanner.Err())
		}
		var s string
		must(json.Unmarshal(scanner.Bytes(), &s))
		return s
	}
	node := receive()
	f := newFixture(t, fixtureOptions{workspace: true})
	mount, err := statxMountID(unix.AT_FDCWD, f.host(fxData))
	must(err)
	f.ip.Snapshot.MountID = strconv.FormatUint(mount, 10)
	f.live(func(h *liveHost) { h.MountID = f.ip.Snapshot.MountID })
	f.ip = serviceinstall.SealPlan(f.ip)
	raw, err := json.MarshalIndent(f.ip, "", "  ")
	must(err)
	raw = append(raw, '\n')
	ip, err := serviceinstall.ParsePlan(raw)
	must(err)
	f.complete()
	f.env.Lock = func(data string) (io.Closer, error) { return serviceinstall.LockInstallData(f.host(data)) }
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()

	expected, baseline := jointOriginalInstallation(t, ctx, f, node, raw, "")
	_, err = fmt.Printf("%s%s\n", jointtest.Prefix, dvJSON(t, baseline))
	must(err)
	if receive() != "enrolled" {
		t.Fatal("missing enrollment confirmation")
	}
	f.enroll(node)
	drillTwoWorkspace(f)
	decision := Decision{
		Version: DecisionVersion, Kind: DecisionKind, Use: UseLabDrill, Hostname: "td-host", MachineIDHash: fxMachine,
		InstallPlanDigest: ip.Digest, Enrollment: EnrollmentEnrolled, NodeID: node, WorkloadTeardown: WorkloadTeardownCompleted,
		Reason: "disposable fixture", DecidedBy: "reviewer", Reference: "test",
	}
	in := Input{InstallPlan: ip, InstallPlanFileSHA256: FileSHA256(raw), Decision: &decision, DecisionSHA256: FileSHA256(dvJSON(t, decision))}
	before, err := Build(ctx, f.env, in)
	must(err)
	if !before.Applicable || before.Install != expected.Journal {
		t.Fatal("installation changed after enrollment", before.Unattributed)
	}
	stable, refused := 0, 0
	plan, err := buildForReview(ctx, f.env, in, nil, func(p *planner, host Host, revalidate func() bool) error {
		// The planner's final revalidation is single-use. Rebuild under its
		// held descriptor on each read and reserve that check for the end.
		locked := p.env
		locked.Lock = nil
		rebuild := func() bool {
			next, err := Build(ctx, locked, in)
			return err == nil && next.Applicable && next.Digest == before.Digest
		}
		drift := false
		send := func() {
			t.Helper()
			observed, valid := p.compareOriginalInstallation(raw, expected, host, rebuild)
			if !p.installationLockMatches(host) || valid == drift {
				t.Fatal("unexpected locked installation result", valid, drift)
			}
			if drift {
				if observed != (teardownproof.Installation{}) {
					t.Fatal("partial installation after journal drift")
				}
				refused++
			} else {
				if observed != baseline {
					t.Fatal("review differs from original installation")
				}
				stable++
			}
			_, err := fmt.Printf("%s%s\n", jointtest.Prefix, dvJSON(t, observed))
			must(err)
		}
		for {
			switch receive() {
			case "observe":
				send()
			case "drift":
				if drift || stable < 2 || !p.installationLockMatches(host) {
					t.Fatal("unexpected journal change")
				}
				must(os.WriteFile(f.host(fxData+"/service-install/complete.json"), []byte("{}"), 0600))
				drift = true
			case "done":
				if refused < 2 || revalidate() || !p.installationLockMatches(host) {
					t.Fatal("expected final locked reconstruction to refuse changed journal")
				}
				return nil
			default:
				t.Fatal("unexpected directory review command")
			}
		}
	})
	if err != errInventoryPreview || refused < 2 || ctx.Err() != nil || !reflect.DeepEqual(plan, Plan{}) {
		t.Fatal("changed installation exposed a plan or skipped review", err)
	}
	lock, err := f.env.Lock(fxData)
	must(err)
	must(lock.Close())
}
