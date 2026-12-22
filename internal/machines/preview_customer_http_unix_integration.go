//go:build integration && unix

package machines

import (
	"context"
	"crypto/ed25519"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/previeworigin"
)

func customerHTTPRecordLoader(t *testing.T, s *Store, ctx context.Context, scope previeworigin.CustomerScope, dashboard, shared string, authority customerAuthority, raw []byte, pin [32]byte, inputs *CustomerFixtureInputs) func() (*CustomerPreview, error) {
	t.Helper()
	// Avoid the full test name in the Unix socket path on macOS.
	dir, err := os.MkdirTemp("", "cp-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	root, err := filepath.Abs(dir)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "record")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(root, "s")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(socket, 0600); err != nil {
		listener.Close()
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() {
		listener.Close()
		<-done
	})
	go func() {
		defer close(done)
		for {
			conn, err := listener.AcceptUnix()
			if err != nil {
				return
			}
			answerCustomerHTTPQuery(ctx, conn, authority)
		}
	}()
	operator := CustomerPreviewOperator{Key: authority.Key, MinimumInvalidThrough: authority.MinimumInvalidThrough, Socket: socket}
	if inputs != nil {
		*inputs = CustomerFixtureInputs{Scope: scope, Path: path, Socket: socket, Pin: pin, Key: operator.Key, Floor: operator.MinimumInvalidThrough}
	}
	return func() (*CustomerPreview, error) {
		return s.LoadCustomerPreviewFile(ctx, scope, dashboard, shared, operator, path, pin)
	}
}

// Accept only a nonce from the caller. The fixture retains the full
// reviewed decision independently of the file supplied to the loader.
func answerCustomerHTTPQuery(ctx context.Context, conn *net.UnixConn, authority customerAuthority) {
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return
	}
	const prefix = "shapebox/customer-preview-query/v1\x00"
	const size = len(prefix) + 32
	query, err := io.ReadAll(io.LimitReader(conn, int64(size)+1))
	if err != nil || len(query) != size || string(query[:len(prefix)]) != prefix {
		return
	}
	nonce := [32]byte(query[len(prefix):])
	approval, sig, err := authority.Fetch(ctx, nonce)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return
	}
	msg, err := approval.message(nonce)
	if err != nil {
		return
	}
	conn.Write(append(msg, sig...))
}

// CustomerCommandFixture exposes the disposable operator and assignment
// inputs so a separate control-plane process can repeat the real load.
func CustomerCommandFixture(t *testing.T, s *Store, p auth.Principal, ctx context.Context, project, dashboard, shared, origin string) CustomerFixtureInputs {
	t.Helper()
	var inputs CustomerFixtureInputs
	customerHTTPFixture(t, s, p, ctx, project, dashboard, shared, origin, false, &inputs)
	return inputs
}
