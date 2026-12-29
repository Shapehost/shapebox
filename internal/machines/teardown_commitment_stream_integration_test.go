//go:build integration && (linux || darwin)

package machines

import (
	"context"
	"encoding/hex"
	"os"
	"os/exec"
	"testing"
	"time"
)

// Each HTTPS administrator has a separate recipient process. Its local
// memory models acceptance only, not durable installed custody.
func TestTeardownCommitmentRecipient(t *testing.T) {
	actor := os.Getenv("SHAPEBOX_TEST_COMMITMENT_ACTOR")
	if actor == "" {
		return
	}
	key, err := hex.DecodeString(os.Getenv("SHAPEBOX_TEST_COMMITMENT_KEY"))
	if err != nil || len(key) != 32 {
		t.Fatal("missing recipient key")
	}
	var saved teardownCommitment
	conn := coldFixtureConn(t, os.NewFile(3, "approval commitment"))
	err = receiveTeardownCommitment(t.Context(), conn, actor, [32]byte(key), func(ctx context.Context, c teardownCommitment) error {
		if ctx.Err() != nil || saved != (teardownCommitment{}) {
			return ErrConflict
		}
		saved = c
		return nil
	})
	if err != nil || saved.Actor != actor || saved.Key != [32]byte(key) || !commandHash.MatchString(saved.Digest) {
		t.Fatal("commitment refused")
	}
}

func DeliverTeardownFixtureCommitment(t *testing.T, ctx context.Context, actor string, key [32]byte, c TeardownFixtureCommitment) (TeardownFixtureCommitment, error) {
	t.Helper()
	var zero teardownCommitment
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	step, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(step, exe, "-test.run=^TestTeardownCommitmentRecipient$")
	cmd.Env = []string{"SHAPEBOX_TEST_COMMITMENT_ACTOR=" + actor, "SHAPEBOX_TEST_COMMITMENT_KEY=" + hex.EncodeToString(key[:]), "GORACE=atexit_sleep_ms=0"}
	cmd.Dir = t.TempDir()
	streams := restartWitnessStreams(t, cmd, 1)
	defer streams.close()
	if err := cmd.Start(); err != nil {
		return zero, ErrConflict
	}
	streams.started()
	got, deliveryErr := sendTeardownCommitment(step, streams.servers[0], c)
	if err := cmd.Wait(); err != nil || deliveryErr != nil || !pairedCustodyLive(step) {
		return zero, ErrConflict
	}
	return got, nil
}
