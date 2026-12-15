package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestVerifyNoPairedHistoryAt(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned inventory fixture")
	}
	q, owner, head := deletedOwnerFixtureWith(t, true, true)
	_, err := deleteInFixture(t, q, owner, head)
	deletedPairCheck(t, err)
	root := q.FleetProfile.Workspace
	ws, err := os.Open(root)
	deletedPairCheck(t, err)
	defer ws.Close()
	check := func(ctx context.Context, want error) {
		t.Helper()
		before := deletedOwnerTree(t, root)
		err := VerifyNoPairedHistoryAt(ctx, ws)
		if !errors.Is(err, want) || before != deletedOwnerTree(t, root) {
			t.Fatalf("error %v, want %v, or tree changed", err, want)
		}
	}
	ctx := t.Context()
	check(ctx, nil)
	if got, err := VerifyDeletedSnapshotOwnersAt(ctx, ws); got != nil || !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("paired verifier accepted missing history", got, err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	check(cancelled, context.Canceled)
	check(nil, ErrInvalid)
	for _, name := range []string{snapshotArtifactDirectory, snapshotExportDirectory, snapshotRestoreDirectory, importAbortArtifactDirectory, importAllocationFamily} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(root, name)
			deletedPairCheck(t, os.Mkdir(path, 0700))
			check(ctx, ErrRecoveryRequired)
			deletedPairCheck(t, os.Remove(path))
			deletedPairCheck(t, os.Symlink("missing", path))
			check(ctx, ErrRecoveryRequired)
			deletedPairCheck(t, os.Remove(path))
		})
	}
	for _, name := range []string{restoreMarkerName, restorePreparedMarkerName, importMarkerName, importPreparedMarkerName, importDisksMarkerName, importAllocationFamily} {
		path := filepath.Join(root, "fleet", collectionPeer, name)
		deletedPairCheck(t, unix.Mkfifo(path, 0600))
		check(ctx, ErrRecoveryRequired)
		deletedPairCheck(t, os.Remove(path))
	}

	live := filepath.Join(root, "fleet", head+".json")
	raw, err := os.ReadFile(live)
	deletedPairCheck(t, err)
	var route fleetEntry
	if !nodeHeldDecode(raw, &route) {
		t.Fatal("invalid fixture route")
	}
	retired := filepath.Join("fleet", owner, fleetRetiredRouteFamily, head+".json")
	inventoryJSON(t, root, retired, route)
	check(ctx, nil)
	deletedPairCheck(t, os.Remove(live))
	check(ctx, nil)
	route.RestoreManifestSHA256 = strings.Repeat("c", 64)
	inventoryJSON(t, root, retired, route)
	check(ctx, ErrRecoveryRequired)
	deletedPairCheck(t, os.Rename(filepath.Join(root, retired), live))
	check(ctx, ErrRecoveryRequired)
	deletedPairCheck(t, os.WriteFile(live, append(raw, ' '), 0600))
	check(ctx, ErrRecoveryRequired)
	deletedPairCheck(t, os.WriteFile(live, raw, 0600))
	check(ctx, nil)
	deletedPairCheck(t, os.Remove(filepath.Join(root, "fleet", collectionPeer+".json")))
	check(ctx, ErrRecoveryRequired)
	_, err = ws.Stat()
	deletedPairCheck(t, err)
}

func TestNoPairedHistoryRechecksAbsence(t *testing.T) {
	q, add := inventoryFixture(t)
	owner := strings.Repeat("a", 32)
	add(owner, owner, 65536)
	root := q.FleetProfile.Workspace
	ws, err := os.Open(root)
	deletedPairCheck(t, err)
	defer ws.Close()
	for _, name := range []string{snapshotRestoreDirectory, filepath.Join("fleet", owner, restorePreparedMarkerName)} {
		st, err := journalStat(ws)
		deletedPairCheck(t, err)
		r := deletedSnapshotReader{ctx: t.Context(), root: ws, stats: map[string]unix.Stat_t{".": st}}
		deletedPairCheck(t, r.noPairedHistory())
		deletedPairCheck(t, r.unchanged())
		path := filepath.Join(root, name)
		deletedPairCheck(t, os.Mkdir(path, 0700))
		if !errors.Is(r.unchanged(), ErrRecoveryRequired) {
			t.Fatalf("missed new evidence at %s", name)
		}
		deletedPairCheck(t, os.Remove(path))
	}
}
