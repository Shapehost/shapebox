//go:build linux

package hostruntime

// SEC-90 slice 5b: the persistent delete as a durable sequence of the M5-05
// journal fault matrices ("persistent-delete", opt-in like slice 5a's: it
// runs only when SHAPEBOX_HJ_SEQUENCES names it, so the CI lanes keep their
// partition). It deletes a cleanly stopped start in a workspace without a
// deletion journal: the journal's creation and its workspace barriers, the
// exclusive intent and its barrier, and the exclusive receipt. The lookup
// is a durable read of the receipt. The builder uses only functions the base
// already had, so the same sequence runs on the base (path form) and on the
// slice (descriptor form) and their counts compare. The start and stop
// writes of the lifecycle journal are the create sequences'
// (create-isolated, create-restricted; persistent_create_interrupt_linux_test.go).

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func hjPersistentDelete(t *testing.T) *hjFixture {
	t.Helper()
	p, _ := fixture(t)
	p.Workspace, _ = hjRootDir(t)
	m := &PersistentManager{ctx: context.Background(), p: p}
	dir := filepath.Join(p.Workspace, "persistent")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	command := strings.Repeat("a", 64)
	at := time.Now().UTC().Add(-time.Hour)
	r := PersistentStatus{RuntimeProfile: cloneRuntimeProfile(p.RuntimeProfile), RuntimeProfileSHA256: p.RuntimeProfileSHA256, Version: 1, Scope: "persistent_linux_runtime", OperationID: testID, ProfileSHA256: profileHash(p), CommandSHA256: command, StartedAt: at, State: "starting", NetworkMode: persistentNetworkMode(p)}
	if err := writeExclusive(dir, testID+".intent.json", r); err != nil {
		t.Fatal(err)
	}
	end := at.Add(time.Second)
	r.State, r.StoppedAt, r.Evidence.CleanupVerified = "stopped", &end, true
	if err := writeExclusive(dir, testID+".stopped.json", r); err != nil {
		t.Fatal(err)
	}
	op := strings.Repeat("d", 32)
	digest := func(d DeleteReceipt) string { raw, _ := json.Marshal(d); return string(raw) }
	receipt := filepath.Join(p.Workspace, "persistent-deletions", testID+".receipt.json")
	return &hjFixture{
		roots:   []string{p.Workspace},
		intents: []string{filepath.Join(p.Workspace, "persistent-deletions", testID+".intent.json")},
		attempt: func(bool) (string, error) {
			d, err := m.Delete(context.Background(), testID, command, op)
			return digest(d), err
		},
		lookup: func() (string, bool, error) {
			raw, err := readJournalMode(receipt, true)
			if os.IsNotExist(err) {
				return "", false, nil
			}
			if err != nil {
				return "", false, err
			}
			var d DeleteReceipt
			if err = decode(raw, &d); err != nil {
				return "", false, err
			}
			return digest(d), true, nil
		},
		refused: hjRefusedRecovery,
	}
}

func init() {
	hjOptInSequences = append(hjOptInSequences, hjSequence{"persistent-delete", hjPersistentDelete})
}
