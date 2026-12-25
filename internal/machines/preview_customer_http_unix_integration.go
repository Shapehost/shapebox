//go:build integration && unix

package machines

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/previeworigin"
)

func customerHTTPRecordLoader(t *testing.T, s *Store, ctx context.Context, scope previeworigin.CustomerScope, dashboard, shared string, authority customerAuthority, review customerDNSReview, receipt [32]byte, expires int64, raw []byte, pin [32]byte, inputs *CustomerFixtureInputs) func() (*CustomerPreview, error) {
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
			review.respondCustomerQuery(ctx, conn, authority, receipt, expires, nil)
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

// CustomerCommandFixture exposes the disposable operator and assignment
// inputs so a separate control-plane process can repeat the real load.
func CustomerCommandFixture(t *testing.T, s *Store, p auth.Principal, ctx context.Context, project, dashboard, shared, origin string) CustomerFixtureInputs {
	t.Helper()
	inputs, _ := CustomerReplicaFixture(t, s, p, ctx, project, dashboard, shared, origin, false)
	return inputs
}

// CustomerReplicaFixture exposes one signed approval endpoint and a common
// record for independent loads before withdrawing either source of approval.
func CustomerReplicaFixture(t *testing.T, s *Store, p auth.Principal, ctx context.Context, project, dashboard, shared, origin string, operatorOnly bool) (CustomerFixtureInputs, func()) {
	t.Helper()
	var inputs CustomerFixtureInputs
	_, withdraw := customerHTTPFixture(t, s, p, ctx, project, dashboard, shared, origin, operatorOnly, &inputs)
	return inputs, withdraw
}
