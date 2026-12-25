//go:build integration && (darwin || linux)

// Package pgtestcluster runs isolated, socket-only databases for integration tests.
package pgtestcluster

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// These clusters belong exclusively to this test. Never start, stop or
// modify a server supplied by a database URL. A private socket directory
// also avoids sharing a port with a concurrently running package.
type Cluster struct {
	dir, bin string
	Database string
}

func (s *Cluster) run(tool string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(s.bin, tool), args...)
	cmd.Dir = s.dir
	cmd.Env = []string{"HOME=" + s.dir, "PATH=/usr/bin:/bin", "LC_ALL=C"}
	return cmd.Run()
}

func (s *Cluster) Stop() error {
	return s.run("pg_ctl", "-D", "data", "-w", "-t", "20", "-m", "fast", "stop")
}

// Interrupt requests immediate shutdown, forcing crash recovery on restart.
func (s *Cluster) Interrupt() error {
	return s.run("pg_ctl", "-D", "data", "-w", "-t", "20", "-m", "immediate", "stop")
}

func (s *Cluster) Start(t *testing.T) {
	t.Helper()
	if err := s.run("pg_ctl", "-D", "data", "-w", "-t", "20", "-l", "postgres.log", "start"); err != nil {
		t.Fatal("cannot start disposable publisher database", err)
	}
}

func New(t *testing.T) *Cluster {
	t.Helper()
	return newCluster(t, false)
}

// NewWithRoleLogins requires SCRAM for application roles. Only the local
// postgres account uses trust on the private Unix socket.
func NewWithRoleLogins(t *testing.T) *Cluster {
	t.Helper()
	return newCluster(t, true)
}

func newCluster(t *testing.T, roles bool) *Cluster {
	t.Helper()
	bin := os.Getenv("SHAPEBOX_TEST_POSTGRES_BIN")
	if bin == "" || os.Geteuid() == 0 {
		t.Skip("requires non-root and SHAPEBOX_TEST_POSTGRES_BIN with PostgreSQL 16 server tools")
	}
	if !filepath.IsAbs(bin) {
		t.Fatal("expected an absolute PostgreSQL bin directory")
	}
	for _, tool := range []string{"pg_ctl", "initdb", "postgres"} {
		if _, err := os.Stat(filepath.Join(bin, tool)); os.IsNotExist(err) {
			t.Skip("requires PostgreSQL server tools, missing " + tool)
		}
	}
	// The socket path is also used in a libpq connection string and
	// unix_socket_directories. Keep it absolute and free of delimiters.
	parent := os.Getenv("SHAPEBOX_SCRATCH")
	if parent == "" {
		parent = "/tmp"
	}
	if !regexp.MustCompile(`^/[a-zA-Z0-9_./-]+$`).MatchString(parent) || filepath.Clean(parent) != parent {
		t.Fatal("expected a clean absolute scratch path for PostgreSQL")
	}
	dir, err := os.MkdirTemp(parent, "shapebox-pg-")
	if err != nil {
		t.Fatal(err)
	}
	s := &Cluster{dir: dir, bin: bin, Database: "postgres"}
	t.Cleanup(func() {
		pid := filepath.Join(dir, "data", "postmaster.pid")
		if _, err := os.Stat(pid); !os.IsNotExist(err) {
			if err := s.Stop(); err != nil {
				t.Errorf("stop disposable server in %s: %v", dir, err)
				return
			}
		}
		if _, err := os.Stat(pid); !os.IsNotExist(err) {
			t.Errorf("cannot confirm server stop in %s", dir)
			return
		}
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	if err := s.run("initdb", "-D", "data", "-U", "postgres", "-E", "UTF8", "--no-locale",
		"--auth-host=reject", "--auth-local=trust", "-c", "listen_addresses=",
		"-c", "unix_socket_directories="+dir, "-c", "unix_socket_permissions=0700"); err != nil {
		t.Fatal("cannot initialize disposable PostgreSQL 16 cluster", err)
	}
	if roles {
		hba := []byte("local all postgres trust\nlocal all all scram-sha-256\n")
		if err := os.WriteFile(filepath.Join(dir, "data", "pg_hba.conf"), hba, 0600); err != nil {
			t.Fatal(err)
		}
	}
	s.Start(t)
	return s
}

func (s *Cluster) Open(ctx context.Context) (*pgx.Conn, error) {
	return pgx.Connect(ctx, "host="+s.dir+" port=5432 user=postgres dbname="+s.Database+" sslmode=disable connect_timeout=2")
}

type Instance struct {
	System  string
	Started time.Time
}

func (s *Cluster) Instance(t *testing.T, ctx context.Context) Instance {
	t.Helper()
	c, err := s.Open(ctx)
	if err != nil {
		t.Fatal("cluster unavailable", err)
	}
	defer c.Close(ctx)
	var id Instance
	var durable bool
	err = c.QueryRow(ctx, `SELECT system_identifier::text,pg_postmaster_start_time(),
 current_setting('fsync')='on' AND current_setting('synchronous_commit')='on' AND current_setting('listen_addresses')=''
 FROM pg_control_system()`).Scan(&id.System, &id.Started, &durable)
	if err != nil || !durable {
		t.Fatal("expected a durable socket-only cluster", err)
	}
	return id
}

func (s *Cluster) Exec(t *testing.T, ctx context.Context, query string, args ...any) {
	t.Helper()
	c, err := s.Open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	if _, err := c.Exec(ctx, query, args...); err != nil {
		t.Fatal(err)
	}
}
