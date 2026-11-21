package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func recoveryFixture(t *testing.T) (*PersistentManager, RecoveryRequest) {
	t.Helper()
	work, prepared := ownershipFixture(t)
	p := Profile{Workspace: work, UID: 61001, GID: 61001}
	m := &PersistentManager{ctx: context.Background(), p: p}
	started := observationFixture()
	started.StartedAt = time.Now().UTC().Add(-time.Minute)
	started.ProfileSHA256 = profileHash(p)
	prepared.OperationID = started.OperationID
	prepared.CommandSHA256 = started.CommandSHA256
	prepared.ProfileSHA256 = started.ProfileSHA256
	prepared.RuntimeProfileSHA256 = p.RuntimeShape().SHA256()
	prepared.PreparedAtUTC = started.StartedAt.Add(time.Second)
	dir := filepath.Join(work, "persistent")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	intent := started
	intent.State = "starting"
	intent.GuestBootID = ""
	intent.Evidence = Evidence{}
	if e := writeExclusive(dir, started.OperationID+".intent.json", intent); e != nil {
		t.Fatal(e)
	}
	if e := writeExclusive(dir, started.OperationID+".started.json", started); e != nil {
		t.Fatal(e)
	}
	if e := writePersistentPrepared(work, prepared); e != nil {
		t.Fatal(e)
	}
	h, e := prepared.SHA256()
	if e != nil {
		t.Fatal(e)
	}
	launched := LaunchedOwnership{Version: 1, Scope: "persistent_linux_launch", OperationID: prepared.OperationID, PreparedSHA256: h, Process: ProcessIdentity{2000000125, 44}, Executable: ObjectIdentity{1, 9}, LaunchedAt: prepared.PreparedAtUTC.Add(time.Second)}
	if e = writePersistentLaunched(work, prepared, launched); e != nil {
		t.Fatal(e)
	}
	return m, RecoveryRequest{OperationID: started.OperationID, CommandSHA256: started.CommandSHA256, RecoveryID: strings.Repeat("e", 32)}
}
func recoveryOK(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error { return nil }
func TestRecoverStoppedDurableIntentFailureRetryAndReceiptReplay(t *testing.T) {
	m, r := recoveryFixture(t)
	calls := 0
	cleanup := func(ctx context.Context, p Profile, prepared PersistentOwnership, launched LaunchedOwnership) error {
		calls++
		if _, e := os.Stat(filepath.Join(p.Workspace, "persistent-recovery", r.OperationID+".intent.json")); e != nil {
			t.Fatal("cleanup before durable intent", e)
		}
		if calls == 1 {
			return ErrRecoveryRequired
		}
		return nil
	}
	if _, e := m.recoverStopped(context.Background(), r, recoveryOK, cleanup); e == nil {
		t.Fatal("failed cleanup accepted")
	}
	if _, e := m.history(); e == nil {
		t.Fatal("uncertain cleanup released reservation")
	}
	if _, e := os.Stat(filepath.Join(m.p.Workspace, "persistent", r.OperationID+".stopped.json")); !os.IsNotExist(e) {
		t.Fatal("premature stopped publication", e)
	}
	receipt, e := m.recoverStopped(context.Background(), r, recoveryOK, cleanup)
	if e != nil || !receipt.Valid() {
		t.Fatal("recovery", e, receipt.Valid())
	}
	if calls != 2 {
		t.Fatal("cleanup call count", calls)
	}
	// Simulate crash after receipt fsync but before ordinary stopped publication.
	if e = os.Remove(filepath.Join(m.p.Workspace, "persistent", r.OperationID+".stopped.json")); e != nil {
		t.Fatal(e)
	}
	forbidden := func(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error {
		t.Fatal("receipt replay attempted cleanup")
		return nil
	}
	replay, e := m.recoverStopped(context.Background(), r, forbidden, cleanup)
	if e != nil || !reflect.DeepEqual(replay, receipt) {
		t.Fatal("receipt replay", e)
	}
	if calls != 3 {
		t.Fatal("receipt gap did not revalidate cleanup", calls)
	}
	if _, e = m.recoverStopped(context.Background(), r, forbidden, forbidden); e != nil {
		t.Fatal("historical receipt replay", e)
	}
	history, e := m.history()
	if e != nil || !history[r.OperationID].ValidObservation() {
		t.Fatal("terminal proof", e)
	}
	r.RecoveryID = strings.Repeat("f", 32)
	if _, e = m.recoverStopped(context.Background(), r, recoveryOK, recoveryOK); e == nil {
		t.Fatal("conflicting recovery accepted")
	}
}
func TestRecoverStoppedRejectsOtherUnfinishedAndBindingsBeforeProof(t *testing.T) {
	for _, kind := range []string{"other", "hash", "started", "pending", "cancelled", "ownership"} {
		t.Run(kind, func(t *testing.T) {
			m, r := recoveryFixture(t)
			ctx := context.Background()
			switch kind {
			case "other":
				s := observationFixture()
				s.OperationID = strings.Repeat("1", 32)
				s.ProfileSHA256 = profileHash(m.p)
				if e := writeExclusive(filepath.Join(m.p.Workspace, "persistent"), s.OperationID+".intent.json", s); e != nil {
					t.Fatal(e)
				}
			case "hash":
				r.CommandSHA256 = strings.Repeat("2", 64)
			case "started":
				if e := os.Remove(filepath.Join(m.p.Workspace, "persistent", r.OperationID+".started.json")); e != nil {
					t.Fatal(e)
				}
			case "pending":
				m.execActive = &guestExecActivity{done: make(chan struct{})}
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "ownership":
				if e := os.Remove(filepath.Join(m.p.Workspace, "persistent-ownership", r.OperationID+".launched.json")); e != nil {
					t.Fatal(e)
				}
			}
			forbidden := func(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error {
				t.Fatal("invalid request reached resource proof")
				return nil
			}
			if _, e := m.recoverStopped(ctx, r, forbidden, forbidden); e == nil {
				t.Fatal("invalid recovery accepted")
			}
		})
	}
}
func TestRecoverStoppedProofDenialCreatesNoRecoveryIntent(t *testing.T) {
	m, r := recoveryFixture(t)
	denied := func(context.Context, Profile, PersistentOwnership, LaunchedOwnership) error { return ErrBusy }
	if _, e := m.recoverStopped(context.Background(), r, denied, recoveryOK); !errors.Is(e, ErrBusy) {
		t.Fatal(e)
	}
	if _, e := os.Stat(filepath.Join(m.p.Workspace, "persistent-recovery", r.OperationID+".intent.json")); !os.IsNotExist(e) {
		t.Fatal("intent created without proof", e)
	}
}
func TestRecoverStoppedRefusesUnsafeRecoveryJournal(t *testing.T) {
	for _, kind := range []string{"symlink", "mode", "unknown"} {
		t.Run(kind, func(t *testing.T) {
			m, r := recoveryFixture(t)
			path := filepath.Join(m.p.Workspace, "persistent-recovery")
			if kind == "symlink" {
				if e := os.Symlink(t.TempDir(), path); e != nil {
					t.Fatal(e)
				}
			} else {
				if e := os.Mkdir(path, 0700); e != nil {
					t.Fatal(e)
				}
				if kind == "mode" {
					if e := os.Chmod(path, 0755); e != nil {
						t.Fatal(e)
					}
				} else {
					if e := os.WriteFile(filepath.Join(path, "foreign"), []byte("{}"), 0600); e != nil {
						t.Fatal(e)
					}
				}
			}
			if _, e := m.recoverStopped(context.Background(), r, recoveryOK, recoveryOK); e == nil {
				t.Fatal("unsafe journal accepted")
			}
		})
	}
}
