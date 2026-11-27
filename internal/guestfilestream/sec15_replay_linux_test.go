//go:build linux

package guestfilestream

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// SEC-15: the host helper keeps no file-stream state; a transfer is one-shot
// in the guest's own journal (intent, prepared, committed), which a helper
// restart does not touch. A replayed write grant for a staged transfer is
// refused (the payload is not written again), a replayed commit returns the
// recorded receipt, and a write replay after the commit is refused too, also
// by a reopened engine over the same guest journal (a restarted guest bridge).
func TestSEC15FileStreamWriteReplayIsRefusedByTheGuestJournal(t *testing.T) {
	e, root := engineFixture(t)
	data := bytes.Repeat([]byte("abc"), 1000)
	c := engineCommand("1", data)
	d := preparedPut(t, e, c, data)
	journal := filepath.Join(root, ".agents-cloud-file-stream", c.TransferID)
	payload := func() []byte {
		raw, err := os.ReadFile(filepath.Join(journal, "payload"))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	staged := payload()
	other := bytes.Repeat([]byte("xyz"), 1000)
	for i := 0; i < 2; i++ {
		if _, err := e.Write(context.Background(), c, io.NopCloser(bytes.NewReader(other))); !errors.Is(err, ErrUncertain) {
			t.Fatal("staged write replayed", i, err)
		}
	}
	if !bytes.Equal(staged, payload()) {
		t.Fatal("write replay changed the staged payload")
	}
	r, err := e.Commit(context.Background(), c, d)
	if err != nil || !r.ValidFor(c) {
		t.Fatal(err)
	}
	target := filepath.Join(root, "workspace", c.Name)
	reopened, err := NewEngine(root, func(context.Context) (string, string, error) { return c.GuestBootID, c.AgentEpoch, nil })
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close(context.Background())
	for _, engine := range []*Engine{e, reopened} {
		if _, err = engine.Write(context.Background(), c, io.NopCloser(bytes.NewReader(other))); err == nil {
			t.Fatal("write replay after commit accepted")
		}
		again, err := engine.Commit(context.Background(), c, d)
		if err != nil || again != r {
			t.Fatal("commit replay", err)
		}
	}
	got, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatal("published content changed", err)
	}
}
