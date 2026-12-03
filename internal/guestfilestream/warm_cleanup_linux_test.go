//go:build linux

package guestfilestream

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// This exercises real guest filesystem semantics, not a VM snapshot or host
// lineage authorization. The latter remain separate integration gates.
func TestInterruptedStageReleaseReplayPreservesSuccessorFile(t *testing.T) {
	engine, root := engineFixture(t)
	original := engineCommand("1", bytes.Repeat([]byte("a"), 128<<10))
	if _, err := engine.Prepare(context.Background(), original); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reader, writer := io.Pipe()
	defer writer.Close()
	finished := make(chan error, 1)
	go func() { _, err := engine.Write(ctx, original, reader); finished <- err }()
	prefix := bytes.Repeat([]byte("a"), 32<<10)
	if _, err := writer.Write(prefix); err != nil {
		t.Fatal(err)
	}
	payload := filepath.Join(root, ".agents-cloud-file-stream", original.TransferID, "payload")
	deadline := time.Now().Add(30 * time.Second)
	for {
		info, err := os.Stat(payload)
		if err == nil && info.Size() == int64(len(prefix)) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("partial bytes were not observed on disk", err)
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case err := <-finished:
		if err == nil {
			t.Fatal("partial write succeeded")
		}
	case <-time.After(30 * time.Second):
		t.Fatal("canceled write did not join")
	}
	if err := engine.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewEngine(root, func(context.Context) (string, string, error) { return original.GuestBootID, original.AgentEpoch, nil })
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close(context.Background())
	status, err := reopened.Lookup(context.Background(), original)
	if err != nil || status.State != "allocated" || status.Descriptor != nil || status.Receipt != nil {
		t.Fatal("partial journal falsely prepared", status, err)
	}
	nextBytes := []byte("new generation published content")
	next := engineCommand("2", nextBytes)
	next.MachineGeneration = 3
	next.AssignmentID = strings.Repeat("3", 32)
	next.StartOperationID = strings.Repeat("4", 32)
	next.StartCommandSHA256 = strings.Repeat("5", 64)
	if _, err := reopened.Prepare(context.Background(), next); err != ErrCapacity {
		t.Fatal("old stage did not retain capacity", err)
	}
	receipt, err := reopened.Release(context.Background(), original)
	if err != nil || !receipt.ValidFor(original) || receipt.DescriptorSHA256 != "" {
		t.Fatal("partial release", err)
	}
	if _, err := os.Stat(payload); !os.IsNotExist(err) {
		t.Fatal("partial payload retained", err)
	}
	descriptor := preparedPut(t, reopened, next, nextBytes)
	if _, err := reopened.Commit(context.Background(), next, descriptor); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "workspace", next.Name)
	before, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	replay, err := reopened.Release(context.Background(), original)
	if err != nil || replay != receipt {
		t.Fatal("release replay changed", err)
	}
	after, err := os.Stat(target)
	if err != nil || !os.SameFile(before, after) {
		t.Fatal("successor inode changed", err)
	}
	data, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(data, nextBytes) {
		t.Fatal("successor content changed", err)
	}
	status, err = reopened.Lookup(context.Background(), original)
	if err != nil || status.State != "released" || status.Receipt == nil || *status.Receipt != receipt {
		t.Fatal("released lookup changed", err)
	}
}
