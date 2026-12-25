//go:build stopverificationjoint && linux

package hostruntime

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

// The parent owns the database and signer. Only this process holds the
// original fleet, manager, session, workspace locks and one-shot challenge.
func TestStopVerificationJointFixture(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_ISOLATED_STOP") != "1" {
		t.Skip("requires the isolated stop verification fixture")
	}
	if os.Geteuid() != 0 {
		t.Fatal("expected isolated root-owned fixture")
	}
	lines := bufio.NewScanner(os.Stdin)
	read := func(v any) {
		t.Helper()
		if !lines.Scan() {
			t.Fatal("missing joint fixture input", lines.Err())
		}
		d := json.NewDecoder(bytes.NewReader(lines.Bytes()))
		d.DisallowUnknownFields()
		if d.Decode(v) != nil || d.Decode(new(any)) != io.EOF {
			t.Fatal("invalid joint fixture input")
		}
	}
	var start struct {
		stopBindingIDs
		Public   string
		Scenario string
	}
	read(&start)
	if start.Public == "" {
		t.Fatal("missing pinned approval key")
	}
	f, a, guest := stopFleetBindingWithIDs(t, true, &start.stopBindingIDs)
	m, s := a.manager, a.session
	request := a.request
	if a.spent || a.route == nil || guest.calls != 1 || request.NodeID != start.Node ||
		request.NodeGenerationSHA256 != start.Generation || request.OperationID != start.Start ||
		request.CommandSHA256 != start.Command || request.StopOperationID != start.Stop ||
		request.ShutdownRequestSHA256 != a.proof.RequestSHA256 || a.proof.GuestBootID != start.Boot {
		t.Fatal("challenge does not bind the pending stop")
	}
	data, err := json.Marshal(request)
	ownershipMust(t, err)
	_, err = fmt.Printf("CHALLENGE %s %s\n", a.created.UTC().Format(time.RFC3339Nano), data)
	ownershipMust(t, err)
	var approval executiongrant.StopVerificationApproval
	read(&approval)
	// Let the slower fixture clock catch up. Never change signed times.
	if wait := time.Until(approval.IssuedAt); wait > 0 && wait <= time.Second {
		time.Sleep(wait)
	}
	ownershipMust(t, executiongrant.VerifyStopVerification(start.Public, approval, request, time.Now()))

	// Identify the exact descriptors and require successful completion of
	// each barrier in order. Only an uninterrupted check may reach the
	// workspace barrier and final fleet route read.
	barriers := []struct {
		label, kind string
		object      ObjectIdentity
	}{
		{"stop-verification:root.ext4", "fsync", s.ownership.RootDisk},
		{"stop-verification:data.ext4", "fsync", s.ownership.DataDisk},
		{"stop-verification-work", "dirfsync", s.ownership.Work},
		{"stop-verification-workspace", "dirfsync", ObjectIdentity{}},
	}
	attempt, cancel := context.WithCancel(t.Context())
	defer cancel()
	completed, routeReads, routeSyncs := 0, 0, 0
	allowIO, injected := false, false
	metrics := new(GenerationMetrics)
	requireSourcesAndFence := func() {
		t.Helper()
		checks := metrics.Snapshot().Artifacts[generationOperationIndex("stop")]
		for _, role := range []int{rootDiskRole, dataDiskRole} {
			if c := checks[role]; c.Count != 1 || c.Outcomes[0] != 1 || c.Bytes != 4 {
				t.Fatalf("expected one successful source check for role %d: %+v", role, c)
			}
		}
		if guest.calls != 1 || !a.spent || a.request != request || s.verification != a ||
			!s.verificationOwner(m) || !m.unfinishedShutdown || m.active.State != "running" || m.active.Shutdown != nil || s.stopped {
			t.Fatal("verification changed the original shutdown fence")
		}
	}
	prev := durableHook
	defer func() { durableHook = prev }()
	durableHook = func(op durableOp) error {
		if !allowIO || !a.spent || (op.Kind != "fsync" && op.Kind != "dirfsync") {
			t.Fatal("unexpected verification I/O", op)
		}
		if completed > 0 && completed < len(barriers) && op.Kind == "dirfsync" && op.FD == int(f.lock.Fd()) {
			t.Fatal("fleet sync before workspace barrier")
		}
		// The final route scan syncs the entry and directory once during
		// enumeration and once again when confirming the exact route.
		if completed == len(barriers) {
			switch {
			case op.Kind == "fsync" && op.Label == "read:"+s.id+".json" && op.Done:
				ownershipMust(t, op.Err)
				if routeReads != routeSyncs || routeReads >= 2 {
					t.Fatal("unexpected final route read")
				}
				routeReads++
			case op.Kind == "dirfsync" && op.FD == int(f.lock.Fd()):
				if routeReads != routeSyncs+1 {
					t.Fatal("unexpected final fleet sync")
				}
				if op.Done {
					ownershipMust(t, op.Err)
					routeSyncs++
				} else if start.Scenario == "failed_route_sync" && routeReads == 2 {
					allowIO, injected = false, true
					return os.ErrPermission
				}
			}
		}
		if !strings.HasPrefix(op.Label, "stop-verification") {
			return nil
		}
		if completed >= len(barriers) || op.Label != barriers[completed].label || op.Kind != barriers[completed].kind {
			t.Fatal("unexpected barrier", op)
		}
		if op.Done {
			ownershipMust(t, op.Err)
			completed++
			if start.Scenario == "exit_after_work" && op.Label == "stop-verification-work" {
				// Stop inside the completed sync hook. Do not return through
				// verification, cancellation, deferred closes or test cleanup.
				if completed != 3 || attempt.Err() != nil {
					t.Fatal("wrong process exit boundary")
				}
				requireSourcesAndFence()
				ownershipMust(t, executiongrant.VerifyStopVerification(start.Public, approval, request, time.Now()))
				_, err := fmt.Println("EXIT_AFTER_WORK")
				ownershipMust(t, err)
				os.Exit(83)
			}
			if start.Scenario == "interrupted_work" && op.Label == "stop-verification-work" {
				// Both disk checks and the work directory sync completed.
				// No further route or workspace barrier is permitted.
				allowIO = false
				cancel()
			}
		} else if op.Label == "stop-verification-workspace" {
			if op.FD != int(a.lock.Fd()) {
				t.Fatal("workspace descriptor changed")
			}
		} else {
			id, _, err := ownershipObjectFD(op.FD)
			ownershipMust(t, err)
			if id != barriers[completed].object {
				t.Fatal("barrier target changed", op.Label)
			}
		}
		return nil
	}
	verify := func(parent context.Context, reply executiongrant.StopVerificationApproval) error {
		_, err := metrics.Measure(parent, "stop", func(ctx context.Context) (GenerationObservation, error) {
			return GenerationObservation{}, f.verifyStopStorageLocked(ctx, m, start.Public, reply)
		})
		return err
	}
	changed := approval
	changed.Request.ShutdownRequestSHA256 = strings.Repeat("0", 64)
	if changed.Request.ShutdownRequestSHA256 == request.ShutdownRequestSHA256 {
		changed.Request.ShutdownRequestSHA256 = strings.Repeat("1", 64)
	}
	if verify(t.Context(), changed) != ErrRecoveryRequired || a.spent {
		t.Fatal("altered approval accepted or consumed the challenge")
	}
	allowIO = true
	err = verify(attempt, approval)
	allowIO = false
	marker := "VERIFIED"
	switch start.Scenario {
	case "interrupted_work":
		if err != ErrRecoveryRequired || attempt.Err() != context.Canceled || completed != 3 || routeReads != 0 || routeSyncs != 0 {
			t.Fatal("unexpected interrupted verification", err, completed, routeReads, routeSyncs)
		}
		marker = "INTERRUPTED_WORK"
	case "failed_route_sync":
		if err != ErrRecoveryRequired || attempt.Err() != nil || completed != len(barriers) || routeReads != 2 || routeSyncs != 1 || !injected {
			t.Fatal("wrong final route sync failure", err, completed, routeReads, routeSyncs, injected)
		}
		marker = "FAILED_ROUTE_SYNC"
	case "verified":
		if err != nil || completed != len(barriers) || routeReads != 2 || routeSyncs != 2 {
			t.Fatal("incomplete verification", err, completed, routeReads, routeSyncs)
		}
	default:
		t.Fatal("unknown verification scenario")
	}
	// Replay with a live parent and valid approval, so cancellation or
	// expiration cannot explain refusal of the spent challenge.
	ownershipMust(t, t.Context().Err())
	ownershipMust(t, executiongrant.VerifyStopVerification(start.Public, approval, request, time.Now()))
	if !a.spent || verify(t.Context(), approval) != ErrRecoveryRequired {
		t.Fatal("unspent challenge or replayed approval")
	}
	requireSourcesAndFence()
	_, err = fmt.Println(marker)
	ownershipMust(t, err)
}
