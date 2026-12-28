//go:build stopverificationjoint && linux

package hostruntime

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"golang.org/x/sys/unix"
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
		Public    string
		Scenario  string
		Workspace string
		Intent    string
		Terminal  string
	}
	read(&start)
	if start.Scenario == "reopen" {
		// Fresh process, no inherited descriptors or approval. Only inspect
		// the named fixture workspace after the original owner has exited.
		if !operationPattern.MatchString(start.Start) || !digestPattern.MatchString(start.Intent) ||
			!strings.HasPrefix(start.Workspace, "/root/TestStopVerificationJointFixture") ||
			filepath.Clean(start.Workspace) != start.Workspace || !strings.HasSuffix(start.Workspace, "/fleet/"+start.Start) {
			t.Fatal("invalid fixture workspace")
		}
		root, err := openTrustedRoot(start.Workspace)
		ownershipMust(t, err)
		defer root.Close()
		lock, err := persistentLockAt(root)
		ownershipMust(t, err)
		defer lock.Close()
		dir, err := openPersistentJournal(root, persistentJournalName)
		ownershipMust(t, err)
		defer dir.Close()
		intent, err := readJournalAt(dir, start.Start+".stop-intent.json", true)
		ownershipMust(t, err)
		if fmt.Sprintf("%x", sha256.Sum256(intent)) != start.Intent {
			t.Fatal("reopened intent differs from running observation")
		}
		raw, err := readJournalAt(dir, start.Start+".stopped.json", true)
		if start.Terminal == "absent" {
			if !os.IsNotExist(err) {
				t.Fatal("unexpected terminal after owner exit", err)
			}
		} else if err != nil || fmt.Sprintf("%x", sha256.Sum256(raw)) != start.Terminal {
			t.Fatal("reopened terminal differs from published bytes", err)
		}
		ownershipMust(t, syncJournalDir(dir))
		fmt.Println("REOPENED", start.Start, start.Terminal)
		return
	}
	if start.Public == "" {
		t.Fatal("missing pinned approval key")
	}
	var stopID string
	start.admit = func(active PersistentStatus) string {
		data, err := json.Marshal(active)
		ownershipMust(t, err)
		_, err = fmt.Printf("RUNNING %s\n", data)
		ownershipMust(t, err)
		read(&stopID)
		return stopID
	}
	f, a, guest := stopFleetBindingWithIDs(t, true, &start.stopBindingIDs)
	m, s := a.manager, a.session
	request := a.request
	if a.spent || a.route == nil || guest.calls != 1 || request.NodeID != start.Node ||
		request.NodeGenerationSHA256 != start.Generation || request.OperationID != start.Start ||
		request.CommandSHA256 != start.Command || request.StopOperationID != stopID ||
		request.ShutdownRequestSHA256 != a.proof.RequestSHA256 || a.proof.GuestBootID != start.Boot {
		t.Fatal("challenge does not bind the pending stop")
	}
	data, err := json.Marshal(request)
	ownershipMust(t, err)
	_, err = fmt.Printf("CHALLENGE %s %s\n", a.created.UTC().Format(time.RFC3339Nano), data)
	ownershipMust(t, err)
	exitIntent := start.Scenario == "exit_after_intent"
	exitTerminal := start.Scenario == "exit_after_terminal"
	publish := start.Scenario == "published" || start.Scenario == "completed" || exitIntent || exitTerminal
	var grant executiongrant.Grant
	wantRouteReads := 2
	if publish {
		read(&grant)
		// Publication rechecks the route again before the first write.
		wantRouteReads += 2
	}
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
	running, proof, lock, jail := m.active, a.proof, m.lock, s.jailfd
	encode := func(value any) []byte {
		raw, err := json.Marshal(value)
		ownershipMust(t, err)
		return raw
	}
	intent := encode(running)
	requireSources := func() {
		t.Helper()
		checks := metrics.Snapshot().Artifacts[generationOperationIndex("stop")]
		for _, role := range []int{rootDiskRole, dataDiskRole} {
			if c := checks[role]; c.Count != 1 || c.Outcomes[0] != 1 || c.Bytes != 4 {
				t.Fatalf("expected one successful source check for role %d: %+v", role, c)
			}
		}
		if guest.calls != 1 || !a.spent || a.request != request || s.verification != a {
			t.Fatal("unexpected shutdown or verification count")
		}
	}
	requireSourcesAndFence := func() {
		t.Helper()
		requireSources()
		if !s.verificationOwner(m) || !m.unfinishedShutdown || m.active.State != "running" || m.active.Shutdown != nil || s.stopped {
			t.Fatal("verification changed the original shutdown fence")
		}
	}
	prev := durableHook
	defer func() { durableHook = prev }()
	var publication, expected []string
	for _, suffix := range []string{".stop-intent.json", ".stopped.json"} {
		for _, kind := range []string{"create", "write", "fsync"} {
			expected = append(expected, kind+" exclusive:"+s.id+suffix)
		}
		expected = append(expected, "dirfsync dir:"+persistentJournalName)
	}
	// The helper still owns the original session at each completed
	// directory barrier. Process exit releases its locks without sending
	// any success response or completing the pending control-plane stop.
	exitPublication := func() {
		t.Helper()
		requireSourcesAndFence()
		if !a.storageVerified || attempt.Err() != nil || routeReads != wantRouteReads ||
			strings.Join(publication, ",") != strings.Join(expected[:len(publication)], ",") {
			t.Fatal("wrong publication exit boundary", publication)
		}
		if _, err := persistentLock(m.p.Workspace); err != ErrBusy {
			t.Fatal("workspace unlocked before helper exit", err)
		}
		ownershipMust(t, executiongrant.VerifyStopVerification(start.Public, approval, request, time.Now()))
		ownershipMust(t, executiongrant.VerifyStopFor(start.Public, grant, start.Command, start.Node, start.Generation, start.Start, stopID, time.Now()))
		base := filepath.Join(m.p.Workspace, persistentJournalName, s.id)
		raw, err := os.ReadFile(base + ".stop-intent.json")
		ownershipMust(t, err)
		if !bytes.Equal(raw, intent) {
			t.Fatal("wrong durable intent")
		}
		if exitIntent {
			if _, err = os.Lstat(base + ".stopped.json"); !os.IsNotExist(err) {
				t.Fatal("unexpected terminal at intent boundary", err)
			}
			_, err = fmt.Println("REOPEN", m.p.Workspace, "absent")
			ownershipMust(t, err)
			_, err = fmt.Println("EXIT_AFTER_INTENT")
			ownershipMust(t, err)
			os.Exit(84)
		}
		raw, err = os.ReadFile(base + ".stopped.json")
		ownershipMust(t, err)
		var status PersistentStatus
		ownershipMust(t, json.Unmarshal(raw, &status))
		want := running
		want.State, want.StoppedAt, want.Shutdown = "stopped", status.StoppedAt, &proof
		want.Evidence.CleanupVerified = true
		if !status.ValidObservation() || status.StoppedAt == nil || !bytes.Equal(raw, encode(want)) {
			t.Fatal("wrong durable terminal")
		}
		_, err = fmt.Printf("REOPEN %s %x\n", m.p.Workspace, sha256.Sum256(raw))
		ownershipMust(t, err)
		_, err = fmt.Println("EXIT_AFTER_TERMINAL")
		ownershipMust(t, err)
		os.Exit(85)
	}
	durableHook = func(op durableOp) error {
		if !allowIO || !a.spent {
			t.Fatal("unexpected verification I/O", op)
		}
		if publish && (strings.HasPrefix(op.Label, "exclusive:") || len(publication)%4 == 3 && op.Label == "dir:"+persistentJournalName) {
			if completed != len(barriers) || routeSyncs != wantRouteReads || m.lock != lock || m.session != s ||
				!m.unfinishedShutdown || !bytes.Equal(encode(m.active), intent) {
				t.Fatal("premature publication or release", op)
			}
			if op.Done {
				ownershipMust(t, op.Err)
				if op.Kind != "create" {
					var actual, named unix.Stat_t
					ownershipMust(t, unix.Fstat(op.FD, &actual))
					path := filepath.Join(m.p.Workspace, persistentJournalName)
					if op.Kind == "dirfsync" {
						original := a.storage.journals.start.dir
						if actual.Dev != original.Dev || actual.Ino != original.Ino {
							t.Fatal("different lifecycle directory")
						}
					} else {
						path = filepath.Join(path, strings.TrimPrefix(op.Label, "exclusive:"))
					}
					ownershipMust(t, unix.Lstat(path, &named))
					if !inventorySameStat(actual, named) {
						t.Fatal("publication descriptor differs from named entry", op)
					}
				}
				publication = append(publication, op.Kind+" "+op.Label)
				if (exitIntent && len(publication) == 4) || (exitTerminal && len(publication) == 8) {
					exitPublication()
				}
			}
			return nil
		}
		if op.Kind != "fsync" && op.Kind != "dirfsync" {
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
				if routeReads != routeSyncs || routeReads >= wantRouteReads {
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
			if publish {
				key := func() string { return start.Public }
				return GenerationObservation{}, f.verifyAndPublishStopLocked(ctx, m, key, reply, grant)
			}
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
	case "published", "completed":
		if err != nil || completed != len(barriers) || routeReads != wantRouteReads || routeSyncs != wantRouteReads {
			t.Fatal("incomplete publication", err, completed, routeReads, routeSyncs)
		}
		if strings.Join(publication, ",") != strings.Join(expected, ",") {
			t.Fatal("wrong publication barriers", publication)
		}
		marker = "PUBLISHED"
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
	if publish {
		ownershipMust(t, executiongrant.VerifyStopFor(start.Public, grant, start.Command, start.Node, start.Generation, start.Start, stopID, time.Now()))
	}
	if !a.spent || verify(t.Context(), approval) != ErrRecoveryRequired {
		t.Fatal("unspent challenge or replayed approval")
	}
	if publish {
		requireSources()
		if !a.storageVerified || !s.stopped || s.jailfd != -1 || m.unfinishedShutdown || m.session != nil ||
			m.lock != nil || lock.Fd() != ^uintptr(0) || !m.active.ValidObservation() || m.active.StoppedAt == nil ||
			m.active.StoppedAt.Before(approval.IssuedAt) || m.active.StoppedAt.Before(grant.Payload.IssuedAt) {
			t.Fatal("incomplete terminal or retained owner")
		}
		var st unix.Stat_t
		if unix.Fstat(jail, &st) == nil && inventorySameStat(st, a.storage.owner.jail) {
			t.Fatal("original jail descriptor retained")
		}
		reopened, err := persistentLock(m.p.Workspace)
		ownershipMust(t, err)
		ownershipMust(t, reopened.Close())
		running.State, running.StoppedAt, running.Shutdown = "stopped", m.active.StoppedAt, &proof
		running.Evidence.CleanupVerified = true
		terminal := encode(running)
		if !bytes.Equal(encode(m.active), terminal) {
			t.Fatal("published terminal differs from original shutdown")
		}
		// Model a lost response. An empty manager must recover the exact
		// timestamp and proof through ordinary history without another write.
		fresh := &PersistentManager{p: m.p}
		replay, err := fresh.StopAuthorized(t.Context(), start.Start, start.Command, stopID)
		ownershipMust(t, err)
		if !bytes.Equal(encode(replay), terminal) || guest.calls != 1 {
			t.Fatal("lost response changed terminal")
		}
		other := strings.Repeat("0", 32)
		for i := 1; other == start.Start || other == stopID; i++ {
			other = strings.Repeat(fmt.Sprint(i), 32)
		}
		if _, err := fresh.StopAuthorized(t.Context(), start.Start, start.Command, other); err != ErrProfileConflict {
			t.Fatal("replayed different stop", err)
		}
		for suffix, want := range map[string][]byte{".stop-intent.json": intent, ".stopped.json": terminal} {
			raw, err := os.ReadFile(filepath.Join(m.p.Workspace, persistentJournalName, s.id+suffix))
			ownershipMust(t, err)
			if !bytes.Equal(raw, want) {
				t.Fatal("wrong durable publication", suffix)
			}
		}
		requirePublishedStopInventory(t, f, s.id, intent, terminal)
		if start.Scenario == "completed" {
			_, err = fmt.Printf("TERMINAL %s\n", terminal)
			ownershipMust(t, err)
		}
	} else {
		requireSourcesAndFence()
	}
	_, err = fmt.Println(marker)
	ownershipMust(t, err)
}

// Exercise the inventory reader for the two journal families only. The
// simulated session lacks the pinned runtime binaries required for a full
// reboot graph. Walk the fleet under its original lock after owner release.
func requirePublishedStopInventory(t *testing.T, f *PersistentFleet, id string, running, terminal []byte) {
	t.Helper()
	snapshot := recoveryInventorySnapshot{root: f.p.Workspace, files: map[string]*recoveryInventoryFile{}, dirs: map[string]RecoveryRootComponent{}}
	defer snapshot.close()
	fd := int(f.lock.Fd())
	directory, _, err := ownershipObjectFD(fd)
	ownershipMust(t, err)
	ownershipMust(t, snapshot.walk(t.Context(), fd, "fleet", directory.Device))
	var route RecoveryFleetRoute
	ownershipMust(t, snapshot.consume(snapshot.routePath(id), "fleet", id, &route))
	if route.Version != 1 || route.OperationID != id || route.Owner != id || route.ProfileSHA256 != profileHash(f.p) {
		t.Fatal("wrong inventory route")
	}

	base := "fleet/" + id + "/"
	prefix := base + persistentJournalName + "/"
	read := func(phase string) PersistentStatus {
		t.Helper()
		var status PersistentStatus
		ownershipMust(t, snapshot.consume(prefix+id+"."+phase+".json", "result", id, &status))
		if status.OperationID != id || status.CommandSHA256 != route.CommandSHA256 || status.NetworkMode != route.NetworkMode ||
			status.ProfileSHA256 != profileHash(f.ownerProfile(fleetEntry(route))) || !sameRuntimeProfile(status.RuntimeProfile, route.RuntimeProfile) {
			t.Fatal("inventory lifecycle identity mismatch", phase)
		}
		return status
	}
	intent, started := read("intent"), read("started")
	stopIntent, stopped := read("stop-intent"), read("stopped")
	expected := started
	expected.State, expected.GuestBootID, expected.Evidence = "starting", "", Evidence{}
	if snapshotHash(intent) != snapshotHash(expected) || !started.ValidObservation() || started.State != "running" ||
		snapshotHash(started) != snapshotHash(stopIntent) || !stopped.ValidObservation() || stopped.State != "stopped" ||
		stopped.Shutdown == nil || !started.StartedAt.Equal(stopped.StartedAt) ||
		!bytes.Equal(snapshot.files[prefix+id+".started.json"].raw, running) || !bytes.Equal(snapshot.files[prefix+id+".stopped.json"].raw, terminal) {
		t.Fatal("inventory lifecycle differs from publication")
	}
	for name, file := range snapshot.files {
		if strings.HasPrefix(name, prefix) && !file.used {
			t.Fatal("unexpected inventory lifecycle record", name)
		}
	}

	owner := RecoveryOwnerProfile{OwnerOperationID: route.Owner}
	// The same shutdown records without a terminal must be refused.
	refusal, ok := snapshot.inspectShutdownHistory(owner, nil).(*RecoveryInventoryRefusal)
	if !ok || refusal.Reason != RecoveryRefusalUnfinishedShutdown {
		t.Fatal("inventory accepted shutdown without terminal", refusal)
	}
	ownershipMust(t, snapshot.inspectShutdownHistory(owner, map[string]PersistentStatus{id: stopped}))
	want := map[string]bool{"intent": true, "request": true}
	for _, edge := range snapshot.edges {
		for phase := range want {
			if edge.Kind == "command_parent" && edge.From == base+persistentShutdownFamily+"/"+id+"."+phase+".json" && edge.To == snapshot.routePath(id) {
				delete(want, phase)
			}
		}
	}
	if len(snapshot.edges) != 2 || len(want) != 0 {
		t.Fatal("shutdown provenance does not bind both phases to the original route")
	}
	ownershipMust(t, snapshot.revalidateMetadata(t.Context()))
}
