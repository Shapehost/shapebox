//go:build linux

package guestfilestream

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// SEC-15 part 4: warm file-stream lookup and release. The host helper keeps no
// state for them; its grant binds the transfer, the historical command, the
// current runtime and the checkpoint chain (executiongrant
// TestSEC15Part4GrantBindsExactlyItsOperation), and the helper sends the
// original command to the guest, which serves it from its own transfer
// journal. The original command has expired by then; the guest journal, not
// the command window, makes release one-shot. A replayed release (also to a
// reopened engine, a restarted guest bridge) returns the recorded receipt and
// changes no journal byte; a replayed lookup only reads; a write or commit
// after the release is refused.
func TestSEC15FileStreamWarmReleaseReplayReturnsTheRecordedReceipt(t *testing.T) {
	e, root := engineFixture(t)
	data := bytes.Repeat([]byte("warm"), 1000)
	c := engineCommand("2", data)
	d := preparedPut(t, e, c, data)
	journal := filepath.Join(root, ".agents-cloud-file-stream", c.TransferID)
	files := func() map[string]string {
		out := map[string]string{}
		entries, err := os.ReadDir(journal)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			raw, err := os.ReadFile(filepath.Join(journal, entry.Name()))
			if err != nil {
				t.Fatal(err)
			}
			out[entry.Name()] = string(raw)
		}
		return out
	}
	r, err := e.Release(context.Background(), c)
	if err != nil || !r.ValidFor(c) || r.State != "released" {
		t.Fatal("release", r, err)
	}
	if _, err = os.Lstat(filepath.Join(journal, "payload")); !os.IsNotExist(err) {
		t.Fatal("release kept the staged payload", err)
	}
	recorded := files()
	reopened, err := NewEngine(root, func(context.Context) (string, string, error) { return c.GuestBootID, c.AgentEpoch, nil })
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close(context.Background())
	for _, engine := range []*Engine{e, reopened} {
		for i := 0; i < 2; i++ {
			again, err := engine.Release(context.Background(), c)
			if err != nil || again != r {
				t.Fatal("release replay", i, again, err)
			}
			status, err := engine.Lookup(context.Background(), c)
			if err != nil || status.State != "released" || status.Receipt == nil || *status.Receipt != r {
				t.Fatal("lookup replay", i, status.State, err)
			}
		}
		if _, err = engine.Write(context.Background(), c, io.NopCloser(bytes.NewReader(data))); err == nil {
			t.Fatal("write after release accepted")
		}
		if _, err = engine.Commit(context.Background(), c, d); err == nil {
			t.Fatal("commit after release accepted")
		}
	}
	after := files()
	if len(after) != len(recorded) {
		t.Fatal("replay changed the transfer journal", len(recorded), len(after))
	}
	for name, raw := range recorded {
		if after[name] != raw {
			t.Fatal("replay changed", name)
		}
	}
	if _, err = os.Lstat(filepath.Join(root, "workspace", c.Name)); !os.IsNotExist(err) {
		t.Fatal("released transfer published a file", err)
	}
}
