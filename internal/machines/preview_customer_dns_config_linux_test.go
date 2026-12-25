package machines

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/previeworigin"
	"golang.org/x/sys/unix"
)

func dnsConfigFixture(t *testing.T) (string, previeworigin.CustomerScope, customerDNSConfig) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	scope := previeworigin.CustomerScope{Installation: [32]byte{1}, Project: strings.Repeat("a", 32),
		Binding: strings.Repeat("b", 32), Origin: "https://apps.example.org", Generation: 4}
	a := customerPreviewAssignment{Installation: scope.Installation, Revision: [32]byte{2}, Project: scope.Project,
		Dashboard: "https://example.com", Shared: "https://shared.example.net", Origin: scope.Origin,
		Registration: "example.org", Generation: 4, Expires: time.Now().UTC().Add(time.Hour)}
	// Only the offline loader sees these addresses. No DNS lookup is performed.
	cfg := customerDNSConfig{Version: 1, Assignment: a, BindingID: scope.Binding, InvalidThrough: 3,
		Servers: []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("2606:4700:4700::1111")}}
	return filepath.Join(dir, "dns"), scope, cfg
}

func TestCustomerDNSConfig(t *testing.T) {
	for _, name := range []string{"stable", "identical replacement"} {
		t.Run(name, func(t *testing.T) {
			path, scope, cfg := dnsConfigFixture(t)
			pin := writeCustomerOperatorJSON(t, path, cfg)
			other, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer other.Close()
			lock := func() error { return unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB) }
			load := func() (customerDNSReview, func(), error) {
				return loadCustomerDNSReview(t.Context(), scope, cfg.Assignment.Dashboard, cfg.Assignment.Shared, path, pin, 3)
			}
			if err := lock(); err != nil {
				t.Fatal(err)
			}
			if r, closeReview, err := load(); err != ErrConflict || closeReview != nil || r.source != nil || r.set != nil {
				t.Fatal("loaded during exclusive update", err)
			}
			if err := unix.Flock(int(other.Fd()), unix.LOCK_UN); err != nil {
				t.Fatal(err)
			}
			r, closeReview, err := load()
			if err != nil || closeReview == nil {
				t.Fatal("cannot load DNS review", err)
			}
			func() {
				defer closeReview()
				if !r.current() || r.set.assignment != cfg.Assignment || r.set.installation != scope.Installation ||
					r.set.project != scope.Project || r.set.origin != scope.Origin ||
					r.set.binding != (customerReservation{BindingID: scope.Binding, Generation: int64(scope.Generation)}) ||
					!slices.Equal(r.set.servers, cfg.Servers) {
					t.Fatal("DNS review differs from pinned configuration")
				}
				if err := lock(); !errors.Is(err, unix.EWOULDBLOCK) {
					t.Fatal("missing shared review lock", err)
				}
				if name == "identical replacement" {
					if writeCustomerOperatorJSON(t, path+".new", cfg) != pin {
						t.Fatal("replacement bytes differ")
					}
					if err := os.Rename(path+".new", path); err != nil {
						t.Fatal(err)
					}
					if r.current() {
						t.Fatal("review survived replacement")
					}
				}
			}()
			if r.source.active != nil || r.current() {
				t.Fatal("review survived cleanup")
			}
			if err := lock(); err != nil {
				t.Fatal("cleanup retained the original file lock", err)
			}
		})
	}
}

func TestCustomerDNSConfigRefusals(t *testing.T) {
	for _, name := range []string{"version", "negative minimum", "stale floor", "withdrawn", "installation", "binding",
		"project", "generation", "origin", "dashboard", "shared", "expired", "empty servers", "duplicate server",
		"private server", "too many servers", "wrong pin", "duplicate field", "newline", "file mode", "directory mode", "canceled"} {
		t.Run(name, func(t *testing.T) {
			path, scope, cfg := dnsConfigFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			dashboard, shared, minimum := cfg.Assignment.Dashboard, cfg.Assignment.Shared, int64(3)
			switch name {
			case "version":
				cfg.Version++
			case "negative minimum":
				minimum = -1
			case "stale floor":
				cfg.InvalidThrough--
			case "withdrawn":
				cfg.InvalidThrough = cfg.Assignment.Generation
			case "installation":
				scope.Installation[0]++
			case "binding":
				scope.Binding = strings.Repeat("c", 32)
			case "project":
				scope.Project = strings.Repeat("c", 32)
			case "generation":
				scope.Generation++
			case "origin":
				scope.Origin = "https://other.example.org"
			case "dashboard":
				dashboard = "https://other.example.com"
			case "shared":
				shared = "https://other.example.net"
			case "expired":
				cfg.Assignment.Expires = time.Now().UTC().Add(-time.Hour)
			case "empty servers":
				cfg.Servers = []netip.Addr{}
			case "duplicate server":
				cfg.Servers[1] = cfg.Servers[0]
			case "private server":
				cfg.Servers[1] = netip.MustParseAddr("10.0.0.1")
			case "too many servers":
				for len(cfg.Servers) < 9 {
					cfg.Servers = append(cfg.Servers, cfg.Servers[len(cfg.Servers)-1].Next())
				}
			case "canceled":
				cancel()
			}
			raw, err := json.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			switch name {
			case "duplicate field":
				raw = append([]byte(`{"Version":1,`), raw[1:]...)
			case "newline":
				raw = append(raw, '\n')
			}
			pin := sha256.Sum256(raw)
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			switch name {
			case "wrong pin":
				pin[0] ^= 1
			case "file mode":
				err = os.Chmod(path, 0644)
			case "directory mode":
				err = os.Chmod(filepath.Dir(path), 0755)
			}
			if err != nil {
				t.Fatal(err)
			}
			r, closeReview, err := loadCustomerDNSReview(ctx, scope, dashboard, shared, path, pin, minimum)
			if err != ErrConflict || closeReview != nil || r.source != nil || r.set != nil {
				t.Fatal("expected empty DNS review refusal", err)
			}
			f, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
				t.Fatal("refusal leaked the review lock", err)
			}
		})
	}
}
