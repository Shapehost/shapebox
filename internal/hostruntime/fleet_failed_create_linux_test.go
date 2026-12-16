package hostruntime

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// Once the route and intent exist, cancellation alone cannot free either
// reservation. Exercise the clean prelaunch failure path without a guest.
func TestFleetFailedCreateReservationRelease(t *testing.T) {
	for _, cause := range []error{context.Canceled, context.DeadlineExceeded} {
		t.Run(cause.Error(), func(t *testing.T) {
			f := fleetTestFixture(t)
			if err := f.acquireRuntime(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if f.runtimeLock != nil {
					f.runtimeLock.Close()
				}
			}()
			v := fleetTestRoute(t, f, testID, testID)
			m := f.managers[testID]
			intent := fleetTestTerminal(t, m, v, false)
			removeID := strings.Repeat("d", 32)
			if _, err := f.Delete(t.Context(), testID, v.CommandSHA256, removeID); !errors.Is(err, ErrRecoveryRequired) {
				t.Fatal("delete accepted before cleanup proof", err)
			}
			if f.runtimeLock == nil {
				t.Fatal("uncertain start released the runtime lock")
			}

			dir := sec90Genuine(t, filepath.Join(m.p.Workspace, persistentJournalName))
			stopped, err := m.failedCleanStart(dir, intent, cause)
			if !errors.Is(err, cause) || !stopped.ValidObservation() || stopped.StartedSuccessfully() || !stopped.Evidence.CleanupVerified {
				t.Fatal("missing failed-start terminal or launch cause", err)
			}
			f.releaseIdle()
			if f.runtimeLock != nil {
				t.Fatal("verified cleanup kept the runtime lock")
			}
			check := func(retained int64) {
				t.Helper()
				entries, err := f.entries()
				if err != nil || len(entries) != 1 || !sameFleetEntry(entries[testID], v) {
					t.Fatal("lost original route", err)
				}
				active, owners, usage, err := f.resourceUsage(entries)
				if err != nil || active != 0 || owners != retained || usage != (fleetResources{DiskMiB: retained * 768}) {
					t.Fatal("unexpected failed-start accounting", active, owners, usage, err)
				}
			}
			check(1)
			replay, err := f.Start(t.Context(), testID, v.CommandSHA256)
			if err != nil || !reflect.DeepEqual(replay, stopped) || m.session != nil {
				t.Fatal("retry did not return the same terminal", err)
			}
			canceled, cancel := context.WithCancel(t.Context())
			cancel()
			if _, err := f.Delete(canceled, testID, v.CommandSHA256, removeID); !errors.Is(err, context.Canceled) {
				t.Fatal("expected canceled deletion", err)
			}
			check(1)
			receipt, err := f.Delete(t.Context(), testID, v.CommandSHA256, removeID)
			if err != nil || !receipt.Valid() || receipt.OriginalOperationID != testID ||
				receipt.CommandSHA256 != v.CommandSHA256 || receipt.DeleteOperationID != removeID {
				t.Fatal("missing bound deletion receipt", err)
			}
			check(0)
		})
	}
}
