//go:build linux

package guestfilestream

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

type finalizingStream struct {
	bytes.Buffer
	calls    atomic.Int32
	finalize func() error
}

func (s *finalizingStream) Close() error {
	if s.calls.Add(1) != 1 {
		return errors.New("duplicate endpoint close")
	}
	return s.finalize()
}

func reopenTransferEngine(t *testing.T, e *Engine, root string) *Engine {
	t.Helper()
	if err := e.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewEngine(root, e.epochs)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := reopened.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	return reopened
}

func TestDownloadEndpointFinalizationRecovery(t *testing.T) {
	for _, fault := range []string{"close_error", "cancel", "epoch_change"} {
		t.Run(fault, func(t *testing.T) {
			e, root := engineFixture(t)
			original := bytes.Repeat([]byte{0, 255, 'a'}, MaxChunkBytes+1)
			c := engineCommand("1", original)
			d := preparedPut(t, e, c, original)
			if _, err := e.Commit(t.Context(), c, d); err != nil {
				t.Fatal(err)
			}
			get := engineCommand("2", nil)
			get.Action, get.ContentSHA256, get.MaxBytes = ActionGet, "", MaxFileBytes
			gd, err := e.Prepare(t.Context(), get)
			if err != nil || gd.ContentSHA256 != c.ContentSHA256 {
				t.Fatal("spool digest", err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			epoch := get.AgentEpoch
			e.epochs = func(context.Context) (string, string, error) { return get.GuestBootID, epoch, nil }
			out := &finalizingStream{finalize: func() error {
				switch fault {
				case "close_error":
					return io.ErrClosedPipe
				case "cancel":
					cancel()
				case "epoch_change":
					epoch = strings.Repeat("f", 32)
				}
				return nil
			}}
			want := map[string]error{"close_error": ErrUncertain, "cancel": context.Canceled, "epoch_change": ErrConflict}
			if r, err := e.Read(ctx, get, gd, out); !errors.Is(err, want[fault]) || r != (Receipt{}) {
				t.Errorf("finalization failure earned receipt %q: %v", r.State, err)
			}
			if !bytes.Equal(out.Bytes(), original) || out.calls.Load() != 1 {
				t.Errorf("sent %d bytes, closed %d times", out.Len(), out.calls.Load())
			}
			epoch = get.AgentEpoch
			e = reopenTransferEngine(t, e, root)
			replacement := []byte("replacement")
			path := filepath.Join(root, "workspace", get.Name)
			if err := os.WriteFile(path, replacement, 0600); err != nil {
				t.Fatal(err)
			}
			retry := &finalizingStream{finalize: func() error { return nil }}
			r, err := e.Read(t.Context(), get, gd, retry)
			if err != nil || r.State != "streamed" || !r.ValidFor(get) || !bytes.Equal(retry.Bytes(), original) || retry.calls.Load() != 1 {
				t.Errorf("spool replay state %q closes %d: %v", r.State, retry.calls.Load(), err)
			}
			if released, err := e.Release(t.Context(), get); err != nil || released.State != "released" {
				t.Fatal("release", err)
			}
			if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, replacement) {
				t.Fatal("release affected replacement", err)
			}
		})
	}
}

func TestUploadEndpointFinalizationRecovery(t *testing.T) {
	e, root := engineFixture(t)
	data := bytes.Repeat([]byte{0, 255, 'a'}, MaxChunkBytes+1)
	c := engineCommand("1", data)
	d, err := e.Prepare(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	in := &finalizingStream{finalize: func() error { return io.ErrClosedPipe }}
	in.Write(data)
	if got, err := e.Write(t.Context(), c, in); !errors.Is(err, io.ErrClosedPipe) || got != (Descriptor{}) {
		t.Error("failed close prepared upload", err)
	}
	if in.Len() != 0 || in.calls.Load() != 1 {
		t.Errorf("unread %d, closed %d times", in.Len(), in.calls.Load())
	}
	e = reopenTransferEngine(t, e, root)
	state, err := e.Lookup(t.Context(), c)
	if err != nil || state.State != "allocated" || state.Descriptor != nil || state.Receipt != nil {
		t.Fatalf("unexpected stage %q: %v", state.State, err)
	}
	if _, err := e.Commit(t.Context(), c, d); !errors.Is(err, ErrUncertain) {
		t.Fatal("interrupted upload could commit", err)
	}
	path := filepath.Join(root, "workspace", c.Name)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("published incomplete upload", err)
	}
	if _, err := e.Write(t.Context(), c, io.NopCloser(bytes.NewReader(data))); !errors.Is(err, ErrUncertain) {
		t.Fatal("duplicate write accepted", err)
	}
	released, err := e.Release(t.Context(), c)
	if err != nil || released.State != "released" {
		t.Fatal("release", err)
	}
	if replay, err := e.Release(t.Context(), c); err != nil || replay != released {
		t.Fatal("different release receipt", err)
	}
	fresh := engineCommand("2", data)
	next := preparedPut(t, e, fresh, data)
	if _, err := e.Commit(t.Context(), fresh, next); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, data) {
		t.Fatal("fresh upload mismatch", err)
	}
}
