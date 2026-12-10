//go:build linux

package hostruntime

// SEC-90 slice 5c: the authorized stop as a durable sequence of the M5-05
// journal fault matrices ("persistent-shutdown", opt-in like slices 5a and
// 5b: it runs only when SHAPEBOX_HJ_SEQUENCES names it, so the CI lanes keep
// their partition). It stops a running start in a workspace without a
// shutdown journal: the journal's creation and its workspace barrier, the
// exclusive shutdown intent and request (the fake backend writes the
// request through the record callback, as the session's shutdown protocol
// does), then the stop intent and the stopped record with the shutdown
// proof. A retry after a stop whose session already ended releases the
// owner lock first, as the owner does when its session is gone. The lookup
// is a durable read of the stopped record. The builder uses only functions
// the base already had, so the same sequence runs on the base (path form)
// and on the slice (descriptor form) and their counts compare.

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func hjPersistentShutdown(t *testing.T) *hjFixture {
	t.Helper()
	p, _ := fixture(t)
	p.Workspace, _ = hjRootDir(t)
	m := &PersistentManager{ctx: context.Background(), p: p}
	t.Cleanup(func() {
		m.session = nil
		m.releaseLock()
	})
	dir := filepath.Join(p.Workspace, "persistent")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	running := observationFixture()
	running.OperationID = testID
	running.ProfileSHA256 = profileHash(p)
	intent := running
	intent.State, intent.GuestBootID, intent.Evidence = "starting", "", Evidence{}
	if err := writeExclusive(dir, testID+".intent.json", intent); err != nil {
		t.Fatal(err)
	}
	if err := writeExclusive(dir, testID+".started.json", running); err != nil {
		t.Fatal(err)
	}
	stop := strings.Repeat("d", 32)
	digest := func(s PersistentStatus) string { raw, _ := json.Marshal(s); return string(raw) }
	stopped := filepath.Join(dir, testID+".stopped.json")
	return &hjFixture{
		roots:   []string{p.Workspace},
		intents: []string{filepath.Join(p.Workspace, "persistent-shutdown", testID+".intent.json")},
		attempt: func(first bool) (string, error) {
			if first {
				lock, err := persistentProfileLock(p)
				if err != nil {
					return "", err
				}
				m.lock, m.session, m.active = lock, &authorizedShutdownFake{}, running
			} else if m.session == nil {
				m.releaseLock()
			}
			s, err := m.StopAuthorized(context.Background(), testID, running.CommandSHA256, stop)
			return digest(s), err
		},
		lookup: func() (string, bool, error) {
			raw, err := readJournalMode(stopped, true)
			if os.IsNotExist(err) {
				return "", false, nil
			}
			if err != nil {
				return "", false, err
			}
			var s PersistentStatus
			if err = decode(raw, &s); err != nil {
				return "", false, err
			}
			return digest(s), true, nil
		},
		refused: hjRefusedRecovery,
	}
}

func init() {
	hjOptInSequences = append(hjOptInSequences, hjSequence{"persistent-shutdown", hjPersistentShutdown})
}
