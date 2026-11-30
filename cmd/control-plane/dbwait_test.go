package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

var errRefused = errors.New("dial tcp 127.0.0.1:5432: connect: connection refused")

// fakeClock drives databaseWaiter without real time: sleep advances now.
type fakeClock struct {
	t      time.Time
	sleeps []time.Duration
}

func (c *fakeClock) now() time.Time { return c.t }
func (c *fakeClock) sleep(_ context.Context, d time.Duration) error {
	c.sleeps = append(c.sleeps, d)
	c.t = c.t.Add(d)
	return nil
}

func testWaiter(c *fakeClock, ping func(context.Context) error, log io.Writer) databaseWaiter {
	return databaseWaiter{ping: ping, now: c.now, sleep: c.sleep, budget: 2 * time.Second, interval: 500 * time.Millisecond, log: log}
}

func TestDatabaseNotReadyClassification(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"refused", errRefused, true},
		{"timeout", context.DeadlineExceeded, true},
		{"starting up", &pgconn.PgError{Code: "57P03"}, true},
		{"wrapped starting up", fmt.Errorf("connect: %w", &pgconn.PgError{Code: "57P03"}), true},
		{"bad password", &pgconn.PgError{Code: "28P01"}, false},
		{"no role", fmt.Errorf("connect: %w", &pgconn.PgError{Code: "28000"}), false},
		{"no database", fmt.Errorf("connect: %w", &pgconn.PgError{Code: "3D000"}), false},
		{"too many connections", &pgconn.PgError{Code: "53300"}, false},
		{"name not resolved yet", fmt.Errorf("hostname resolving error: %w", &net.DNSError{Err: "no such host", Name: "db.example", IsNotFound: true}), true},
		{"certificate not verified", fmt.Errorf("tls error: %w", &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}), false},
		{"unknown authority", fmt.Errorf("tls error: %w", x509.UnknownAuthorityError{}), false},
		{"wrong host name", fmt.Errorf("tls error: %w", x509.HostnameError{Host: "db.example"}), false},
		{"expired certificate", fmt.Errorf("tls error: %w", x509.CertificateInvalidError{Reason: x509.Expired}), false},
	} {
		if got := databaseNotReady(tc.err); got != tc.want {
			t.Errorf("%s: databaseNotReady = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestDatabaseWaitReadyFirstTimeIsSilent(t *testing.T) {
	c := &fakeClock{t: time.Now()}
	pings := 0
	var log bytes.Buffer
	err := testWaiter(c, func(context.Context) error { pings++; return nil }, &log).wait(context.Background())
	if err != nil || pings != 1 || len(c.sleeps) != 0 || log.Len() != 0 {
		t.Fatalf("err=%v pings=%d sleeps=%v log=%q", err, pings, c.sleeps, log.String())
	}
}

func TestDatabaseWaitRetriesUntilReady(t *testing.T) {
	c := &fakeClock{t: time.Now()}
	pings := 0
	var log bytes.Buffer
	err := testWaiter(c, func(context.Context) error {
		pings++
		if pings < 3 {
			return errRefused
		}
		return nil
	}, &log).wait(context.Background())
	if err != nil || pings != 3 {
		t.Fatalf("err=%v pings=%d", err, pings)
	}
	if len(c.sleeps) != 2 || c.sleeps[0] != 500*time.Millisecond || c.sleeps[1] != 500*time.Millisecond {
		t.Fatalf("sleeps %v", c.sleeps)
	}
	want := "database not reachable yet; retrying for up to 2s\ndatabase reachable after 3 attempts\n"
	if log.String() != want {
		t.Fatalf("log %q, want %q", log.String(), want)
	}
	if strings.Contains(log.String(), "refused") || strings.Contains(log.String(), "127.0.0.1") {
		t.Fatal("ping error text logged")
	}
}

func TestDatabaseWaitStartingUpIsRetried(t *testing.T) {
	c := &fakeClock{t: time.Now()}
	pings := 0
	err := testWaiter(c, func(context.Context) error {
		pings++
		if pings == 1 {
			return &pgconn.PgError{Code: "57P03", Message: "the database system is starting up"}
		}
		return nil
	}, io.Discard).wait(context.Background())
	if err != nil || pings != 2 {
		t.Fatalf("err=%v pings=%d", err, pings)
	}
}

func TestDatabaseWaitConfigurationFaultIsNotRetried(t *testing.T) {
	c := &fakeClock{t: time.Now()}
	pings := 0
	var log bytes.Buffer
	auth := &pgconn.PgError{Code: "28P01"}
	err := testWaiter(c, func(context.Context) error { pings++; return auth }, &log).wait(context.Background())
	if !errors.Is(err, auth) || pings != 1 || len(c.sleeps) != 0 || log.Len() != 0 {
		t.Fatalf("err=%v pings=%d sleeps=%v log=%q", err, pings, c.sleeps, log.String())
	}
}

func TestDatabaseWaitIsBounded(t *testing.T) {
	start := time.Now()
	c := &fakeClock{t: start}
	pings := 0
	var deadlines []time.Time
	err := testWaiter(c, func(ctx context.Context) error {
		pings++
		d, ok := ctx.Deadline()
		if !ok {
			t.Fatal("ping context has no deadline")
		}
		deadlines = append(deadlines, d)
		return errRefused
	}, io.Discard).wait(context.Background())
	// Attempts at 0, 0.5, 1.0 and 1.5 s; a fifth would start at the 2 s bound.
	if !errors.Is(err, errRefused) || pings != 4 || len(c.sleeps) != 3 {
		t.Fatalf("err=%v pings=%d sleeps=%v", err, pings, c.sleeps)
	}
	if c.t.Sub(start) != 1500*time.Millisecond {
		t.Fatalf("waited %v", c.t.Sub(start))
	}
	for _, d := range deadlines {
		if !d.Equal(start.Add(2 * time.Second)) {
			t.Fatalf("ping deadline %v, want start+budget", d)
		}
	}
}

func TestDatabaseWaitStopsWhenSleepIsCancelled(t *testing.T) {
	c := &fakeClock{t: time.Now()}
	w := testWaiter(c, func(context.Context) error { return errRefused }, io.Discard)
	sleeps := 0
	w.sleep = func(context.Context, time.Duration) error { sleeps++; return context.Canceled }
	if err := w.wait(context.Background()); !errors.Is(err, errRefused) || sleeps != 1 {
		t.Fatalf("err=%v sleeps=%d", err, sleeps)
	}
}

func TestSleepContext(t *testing.T) {
	if err := sleepContext(context.Background(), time.Millisecond); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	if err := sleepContext(ctx, time.Hour); !errors.Is(err, context.Canceled) || time.Since(start) > 5*time.Second {
		t.Fatalf("err=%v after %v", err, time.Since(start))
	}
}

// The production bounds: the wait must end before systemd's stop timeout
// would escalate, and it must try more than once.
func TestDatabaseWaitBoundsFitTheShippedUnit(t *testing.T) {
	w := newDatabaseWaiter(func(context.Context) error { return nil }, io.Discard)
	if w.budget != 30*time.Second || w.interval != 500*time.Millisecond || w.now == nil || w.sleep == nil {
		t.Fatalf("waiter %+v", w)
	}
	// The production clock and sleep are real: a no-op sleep would spin.
	start := time.Now()
	if err := w.sleep(context.Background(), 50*time.Millisecond); err != nil || time.Since(start) < 50*time.Millisecond {
		t.Fatalf("sleep err=%v after %v", err, time.Since(start))
	}
	if d := time.Since(w.now()); d < 0 || d > time.Minute {
		t.Fatalf("now() is %v from the wall clock", d)
	}
	unit, err := os.ReadFile(filepath.Join("..", "..", "packaging", "systemd", "agents-cloud-control-plane.service"))
	if err != nil {
		t.Fatal(err)
	}
	var stop time.Duration
	for _, line := range strings.Split(string(unit), "\n") {
		if v, ok := strings.CutPrefix(line, "TimeoutStopSec="); ok {
			if stop, err = time.ParseDuration(v); err != nil {
				t.Fatal(err)
			}
		}
	}
	if stop == 0 || w.budget >= stop {
		t.Fatalf("budget %v not below TimeoutStopSec %v", w.budget, stop)
	}
}

// A real pgx connection to a closed port is classified as not ready yet.
func TestDatabaseNotReadyRealRefusal(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	db, err := sql.Open("pgx", "postgres://u:p@"+addr+"/d?sslmode=disable&connect_timeout=5")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	err = db.PingContext(context.Background())
	if err == nil || !databaseNotReady(err) {
		t.Fatalf("refusal classified not-retryable: %v", err)
	}
}

// A real server's authentication and missing-database answers are
// configuration faults and end the wait at once.
func TestDatabaseWaitRealConfigurationFaults(t *testing.T) {
	dsn := os.Getenv("AGENTS_CLOUD_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("disposable PostgreSQL required")
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal("invalid database configuration")
	}
	good, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer good.Close()
	if err = newDatabaseWaiter(good.PingContext, io.Discard).wait(context.Background()); err != nil {
		t.Fatal("reachable database not accepted")
	}
	badPassword := *u
	badPassword.User = url.UserPassword(u.User.Username(), "wrong-"+fmt.Sprint(time.Now().UnixNano()))
	missingDB := *u
	missingDB.Path = "/agents_cloud_missing_db"
	for name, bad := range map[string]url.URL{"password": badPassword, "database": missingDB} {
		db, err := sql.Open("pgx", bad.String())
		if err != nil {
			t.Fatal(err)
		}
		pings := 0
		start := time.Now()
		err = newDatabaseWaiter(func(ctx context.Context) error { pings++; return db.PingContext(ctx) }, io.Discard).wait(context.Background())
		db.Close()
		if err == nil || databaseNotReady(err) || pings != 1 || time.Since(start) > 10*time.Second {
			t.Fatalf("%s: pings=%d notReady=%v", name, pings, databaseNotReady(err))
		}
	}
}

// run() itself waits for the database before migrating: with nothing
// listening, it logs the wait, spends the (shortened) budget and then fails
// with the unchanged startup error.
func TestRunWaitsForDatabaseBeforeFailing(t *testing.T) {
	oldBudget, oldInterval := databaseReadyBudget, databaseReadyInterval
	databaseReadyBudget, databaseReadyInterval = 1500*time.Millisecond, 100*time.Millisecond
	defer func() { databaseReadyBudget, databaseReadyInterval = oldBudget, oldInterval }()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	dir := t.TempDir()
	dbURL := filepath.Join(dir, "database.url")
	if err = os.WriteFile(dbURL, []byte("postgres://u:p@"+addr+"/d?sslmode=disable&connect_timeout=5\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "control-plane.json")
	cfg := fmt.Sprintf(`{"listen":"127.0.0.1:18443","external_origin":"http://127.0.0.1:18443","database_url_file":%q,"dev_loopback":true}`, dbURL)
	if err = os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldArgs, oldFlags, oldStderr := os.Args, flag.CommandLine, os.Stderr
	defer func() { os.Args, flag.CommandLine, os.Stderr = oldArgs, oldFlags, oldStderr }()
	os.Args = []string{"control-plane", "--config", cfgPath}
	flag.CommandLine = flag.NewFlagSet("test", flag.ContinueOnError)
	os.Stderr = w
	out := make(chan string)
	go func() { b, _ := io.ReadAll(r); out <- string(b) }()
	start := time.Now()
	runErr := run()
	elapsed := time.Since(start)
	os.Stderr = oldStderr
	w.Close()
	log := <-out
	if runErr == nil || runErr.Error() != "database initialization failed" {
		t.Fatalf("run() = %v", runErr)
	}
	if !strings.Contains(log, "database not reachable yet; retrying for up to 1.5s") {
		t.Fatalf("no wait logged: %q", log)
	}
	if elapsed < 1300*time.Millisecond || elapsed > 20*time.Second {
		t.Fatalf("run() failed after %v, want about the 1.5s budget", elapsed)
	}
}

// A server certificate that fails verification is a configuration fault: a
// real pgx connection to a server presenting an untrusted certificate ends
// the wait after one attempt.
func TestDatabaseWaitRealUntrustedCertificateIsNotRetried(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var req [8]byte // SSLRequest
				if _, err := io.ReadFull(c, req[:]); err != nil {
					return
				}
				if _, err := c.Write([]byte{'S'}); err != nil {
					return
				}
				_ = tls.Server(c, cfg).Handshake()
			}(c)
		}
	}()
	db, err := sql.Open("pgx", "postgres://u:p@"+l.Addr().String()+"/d?sslmode=verify-full&connect_timeout=5")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	c := &fakeClock{t: time.Now()}
	pings := 0
	err = testWaiter(c, func(ctx context.Context) error { pings++; return db.PingContext(ctx) }, io.Discard).wait(context.Background())
	if err == nil || databaseNotReady(err) || pings != 1 || len(c.sleeps) != 0 {
		t.Fatalf("pings=%d sleeps=%v notReady=%v err=%v", pings, c.sleeps, databaseNotReady(err), err)
	}
}

// A server that accepts the connection and never answers (a hung host or
// PostgreSQL) uses up the wait, and run() then fails with the startup error
// at once: it does not try again under the 30 s migration deadline and report
// a migration timeout.
func TestRunStopsAfterTheWaitOnAnUnansweringServer(t *testing.T) {
	oldBudget, oldInterval := databaseReadyBudget, databaseReadyInterval
	databaseReadyBudget, databaseReadyInterval = 1500*time.Millisecond, 100*time.Millisecond
	defer func() { databaseReadyBudget, databaseReadyInterval = oldBudget, oldInterval }()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	held := make(chan net.Conn, 64)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			held <- c
		}
	}()
	defer func() {
		for {
			select {
			case c := <-held:
				c.Close()
			default:
				return
			}
		}
	}()
	dir := t.TempDir()
	dbURL := filepath.Join(dir, "database.url")
	if err = os.WriteFile(dbURL, []byte("postgres://u:p@"+l.Addr().String()+"/d?sslmode=disable\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "control-plane.json")
	cfg := fmt.Sprintf(`{"listen":"127.0.0.1:18443","external_origin":"http://127.0.0.1:18443","database_url_file":%q,"dev_loopback":true}`, dbURL)
	if err = os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	oldArgs, oldFlags := os.Args, flag.CommandLine
	defer func() { os.Args, flag.CommandLine = oldArgs, oldFlags }()
	os.Args = []string{"control-plane", "--config", cfgPath}
	flag.CommandLine = flag.NewFlagSet("test", flag.ContinueOnError)
	start := time.Now()
	runErr := run()
	elapsed := time.Since(start)
	if runErr == nil || runErr.Error() != "database initialization failed" {
		t.Fatalf("run() = %v after %v", runErr, elapsed)
	}
	if elapsed < 1300*time.Millisecond || elapsed > 10*time.Second {
		t.Fatalf("run() failed after %v, want about the 1.5s budget", elapsed)
	}
}
