package devcompose

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/nodepki"
	"golang.org/x/sys/unix"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func roots(t *testing.T) (string, string) {
	t.Helper()
	root := t.TempDir()
	a, b := filepath.Join(root, "config"), filepath.Join(root, "db")
	for _, p := range []string{a, b} {
		if e := os.Mkdir(p, 0755); e != nil {
			t.Fatal(e)
		}
		if e := os.Chmod(p, 0755); e != nil {
			t.Fatal(e)
		}
	}
	return a, b
}
func noChown(int, int, int) error { return nil }
func TestInitializeProtectedConfigTLSAndSeparatePassword(t *testing.T) {
	a, b := roots(t)
	start := time.Now()
	if e := initialize(context.Background(), a, b, 9443, noChown); e != nil {
		t.Fatal(e)
	}
	read := func(name string) []byte {
		raw, e := os.ReadFile(filepath.Join(a, name))
		if e != nil {
			t.Fatal(e)
		}
		return raw
	}
	var c config.Config
	if e := json.Unmarshal(read("config.json"), &c); e != nil || c.Validate() != nil {
		t.Fatal("invalid configuration", e)
	}
	if c.ExternalOrigin != "https://localhost:9443" || c.Listen != "0.0.0.0:8443" || c.DatabaseURLFile != "/run/shapebox/database-url" || c.DevLoopback {
		t.Fatal("configuration boundary changed")
	}
	u, e := url.Parse(string(read("database-url"))[:len(read("database-url"))-1])
	if e != nil {
		t.Fatal(e)
	}
	pass, e := os.ReadFile(filepath.Join(b, "password"))
	if e != nil {
		t.Fatal(e)
	}
	password, ok := u.User.Password()
	if !ok || password != string(pass) || len(pass) != 43 || u.Host != "postgres:5432" || u.Path != "/shapebox" || u.User.Username() != "shapebox" || u.RawQuery != "sslmode=disable" {
		t.Fatal("DSN/password binding")
	}
	if c.NodeCACertFile != "/run/shapebox/node-ca.crt" || c.NodeCAKeyFile != "/run/shapebox/node-ca.key" || c.ExecutionSigningKeyFile != "/run/shapebox/execution.key" {
		t.Fatal("authority paths")
	}
	issuer, e := nodepki.LoadIssuer(read("node-ca.crt"), read("node-ca.key"))
	if e != nil {
		t.Fatal("invalid node issuer", e)
	}
	// OPS-05 K3: the Compose node CA has the three-year default.
	if issuer.NotAfter().Before(start.AddDate(3, 0, 0).Truncate(time.Second)) || issuer.NotAfter().After(time.Now().AddDate(3, 0, 0)) {
		t.Fatal("node issuer validity is not three years", issuer.NotAfter())
	}
	signer, e := executiongrant.NewSigner(read("execution.key"))
	if e != nil {
		t.Fatal("invalid execution key", e)
	}
	caBlock, _ := pem.Decode(read("node-ca.crt"))
	if caBlock == nil {
		t.Fatal("CA PEM")
	}
	ca, e := x509.ParseCertificate(caBlock.Bytes)
	if e != nil {
		t.Fatal(e)
	}
	caPublic, ok := ca.PublicKey.(ed25519.PublicKey)
	if !ok || base64.RawURLEncoding.EncodeToString(caPublic) == signer.PublicKey() {
		t.Fatal("node CA and execution authority are not separate")
	}
	pair, e := tls.X509KeyPair(read("tls.crt"), read("tls.key"))
	if e != nil {
		t.Fatal(e)
	}
	cert, e := x509.ParseCertificate(pair.Certificate[0])
	if e != nil {
		t.Fatal(e)
	}
	for _, host := range []string{"localhost", "127.0.0.1", "::1"} {
		if e = cert.VerifyHostname(host); e != nil {
			t.Fatal(e)
		}
	}
	if cert.VerifyHostname("other.example") == nil {
		t.Fatal("foreign SAN")
	}
	block, _ := pem.Decode(read("tls.key"))
	if block == nil || block.Type != "PRIVATE KEY" {
		t.Fatal("key encoding")
	}
	for _, name := range []string{"config.json", "database-url", "tls.crt", "tls.key", "node-ca.crt", "node-ca.key", "execution.key", "initialized.json"} {
		st, e := os.Stat(filepath.Join(a, name))
		if e != nil || st.Mode().Perm() != 0600 {
			t.Fatal("nonprivate config", name, e)
		}
	}
	for _, p := range []string{a, b, filepath.Join(a, "bootstrap")} {
		st, e := os.Stat(p)
		if e != nil || st.Mode().Perm() != 0700 {
			t.Fatal("nonprivate directory", e)
		}
	}
	dbEntries, e := os.ReadDir(b)
	if e != nil || len(dbEntries) != 1 || dbEntries[0].Name() != "password" {
		t.Fatal("database sees unrelated secrets")
	}
	before := string(read("database-url"))
	if initialize(context.Background(), a, b, 9443, noChown) == nil {
		t.Fatal("adopted existing volume")
	}
	if string(read("database-url")) != before {
		t.Fatal("regenerated secret")
	}
}
func TestInitializationRefusesForeignContentsBeforeMutation(t *testing.T) {
	for _, which := range []int{0, 1} {
		a, b := roots(t)
		paths := []string{a, b}
		if e := os.WriteFile(filepath.Join(paths[which], "foreign"), []byte("preserve"), 0644); e != nil {
			t.Fatal(e)
		}
		if initialize(context.Background(), a, b, 8443, noChown) == nil {
			t.Fatal("adopted volume")
		}
		for _, p := range paths {
			st, e := os.Stat(p)
			if e != nil || st.Mode().Perm() != 0755 {
				t.Fatal("changed foreign root mode", e)
			}
		}
		entries, e := os.ReadDir(paths[1-which])
		if e != nil || len(entries) != 0 {
			t.Fatal("mutated other empty volume")
		}
	}
}
func TestInitializationFailureCleansOnlyOwnedEntries(t *testing.T) {
	a, b := roots(t)
	calls := 0
	bad := func(int, int, int) error {
		calls++
		if calls == 3 {
			return errors.New("injected ownership failure")
		}
		return nil
	}
	if initialize(context.Background(), a, b, 8443, bad) == nil {
		t.Fatal("failure ignored")
	}
	for _, p := range []string{a, b} {
		entries, e := os.ReadDir(p)
		if e != nil || len(entries) != 0 {
			t.Fatal("owned failure leftovers", e)
		}
	}
}
func TestInitializationBoundsCancellationAndSymlink(t *testing.T) {
	a, b := roots(t)
	for _, port := range []int{0, 65536, -1} {
		if initialize(context.Background(), a, b, port, noChown) == nil {
			t.Fatal("invalid port")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if initialize(ctx, a, b, 8443, noChown) == nil {
		t.Fatal("ignored cancellation")
	}
	link := filepath.Join(filepath.Dir(a), "link")
	if e := os.Symlink(a, link); e != nil {
		t.Fatal(e)
	}
	if initialize(context.Background(), link, b, 8443, noChown) == nil {
		t.Fatal("symlink volume")
	}
	if initialize(context.Background(), a, a, 8443, noChown) == nil {
		t.Fatal("same volume")
	}
}

func TestConcurrentInitializationCannotUndoWinner(t *testing.T) {
	a, b := roots(t)
	entered, resume := make(chan struct{}), make(chan struct{})
	finished := make(chan error, 1)
	calls := 0
	chown := func(int, int, int) error {
		calls++
		if calls == 1 {
			close(entered)
			<-resume
		}
		return nil
	}
	go func() { finished <- initialize(context.Background(), a, b, 8443, chown) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("initializer did not reach controlled boundary")
	}
	loserChowns := 0
	loserErr := initialize(context.Background(), a, b, 9443, func(int, int, int) error { loserChowns++; return nil })
	close(resume)
	if err := <-finished; err != nil {
		t.Fatal("winner failed", err)
	}
	if loserErr == nil || loserChowns != 0 {
		t.Fatal("concurrent loser mutated volume ownership")
	}
	for _, p := range []string{a, b} {
		st, err := os.Stat(p)
		if err != nil || st.Mode().Perm() != 0700 {
			t.Fatal("winner root metadata changed", err)
		}
	}
	raw, err := os.ReadFile(filepath.Join(a, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg config.Config
	if err = json.Unmarshal(raw, &cfg); err != nil || cfg.ExternalOrigin != "https://localhost:8443" {
		t.Fatal("winner configuration changed", err)
	}
	if initialize(context.Background(), a, b, 8443, noChown) == nil {
		t.Fatal("completed winner adopted")
	}
}

func TestInitializationLocksDatabaseRootBeforeAnyMutation(t *testing.T) {
	a, b := roots(t)
	held, err := openVolume(b)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(held.fd)
	calls := 0
	if initialize(context.Background(), a, b, 8443, func(int, int, int) error { calls++; return nil }) == nil || calls != 0 {
		t.Fatal("busy database volume admitted")
	}
	for _, p := range []string{a, b} {
		entries, err := os.ReadDir(p)
		if err != nil || len(entries) != 0 {
			t.Fatal("busy-root refusal wrote files", err)
		}
	}
}

func TestInitializationCanceledDuringRootHandoff(t *testing.T) {
	testCanceledHandoff(t, noChown)
}

func testCanceledHandoff(t *testing.T, transfer func(int, int, int) error) {
	for _, name := range []string{"database", "config"} {
		t.Run(name, func(t *testing.T) {
			a, b := roots(t)
			var config, database unix.Stat_t
			if err := unix.Stat(a, &config); err != nil {
				t.Fatal(err)
			}
			if err := unix.Stat(b, &database); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			handoff := false
			chown := func(fd, uid, gid int) error {
				var st unix.Stat_t
				if err := unix.Fstat(fd, &st); err != nil {
					return err
				}
				if err := transfer(fd, uid, gid); err != nil {
					return err
				}
				// Distinguish the two roots from files and the bootstrap
				// directory. Cleanup also restores the original owners.
				if st.Dev == config.Dev && st.Ino == config.Ino && uid == UID && gid == UID {
					if name == "database" && handoff && (config.Uid != UID || config.Gid != UID) {
						t.Error("configuration handed off after cancellation")
					}
					if name == "config" {
						handoff = true
						cancel()
					}
				}
				if name == "database" && st.Dev == database.Dev && st.Ino == database.Ino && uid == 0 && gid == 0 {
					handoff = true
					cancel()
				}
				return nil
			}
			if err := initialize(ctx, a, b, 8443, chown); !handoff || err != ErrInitialization {
				t.Fatal("canceled handoff did not fail", err)
			}
			for path, original := range map[string]unix.Stat_t{a: config, b: database} {
				var st unix.Stat_t
				if err := unix.Stat(path, &st); err != nil || st.Mode != original.Mode || st.Uid != original.Uid || st.Gid != original.Gid {
					t.Fatal("root ownership or mode was not restored", err)
				}
				if entries, err := os.ReadDir(path); err != nil || len(entries) != 0 {
					t.Fatal("partial initialization survived cancellation", err)
				}
			}
			if err := initialize(t.Context(), a, b, 8443, transfer); err != nil {
				t.Fatal("retry after cleanup failed", err)
			}
			if err := initialize(t.Context(), a, b, 8443, transfer); err != ErrInitialization {
				t.Fatal("second initialization was not refused", err)
			}
		})
	}
}
