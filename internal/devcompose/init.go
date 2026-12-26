// Package devcompose initializes fresh development volumes and separately
// supports renewal of the localhost certificate on initialized volumes.
package devcompose

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/nodepki"
	"golang.org/x/sys/unix"
)

const ConfigRoot = "/run/shapebox-init/config"
const DatabaseRoot = "/run/shapebox-init/database-secret"
const UID = 61003

var ErrInitialization = errors.New("development volume initialization failed; fresh empty volumes required")

func Initialize(ctx context.Context, port int) error {
	return initialize(ctx, ConfigRoot, DatabaseRoot, port, unix.Fchown)
}

type volume struct {
	fd    int
	files []string
	dirs  []string
}

func openVolume(path string) (*volume, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, ErrInitialization
	}
	// Root mount paths are fixed in production. Refuse a final symlink and pin
	// each opened root for all subsequent creation/cleanup operations.
	fd, e := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, ErrInitialization
	}
	// Pin exclusive ownership before observing emptiness. Keep the lock on
	// this descriptor through all writes, handoff and failure cleanup; a losing
	// initializer must never restore metadata belonging to a winning initializer.
	if unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		unix.Close(fd)
		return nil, ErrInitialization
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != uint32(os.Geteuid()) {
		unix.Close(fd)
		return nil, ErrInitialization
	}
	dup, e := unix.Dup(fd)
	if e != nil {
		unix.Close(fd)
		return nil, ErrInitialization
	}
	f := os.NewFile(uintptr(dup), path)
	entries, e := f.Readdirnames(1)
	f.Close()
	if e != io.EOF || len(entries) != 0 {
		unix.Close(fd)
		return nil, ErrInitialization
	}
	return &volume{fd: fd}, nil
}
func (v *volume) cleanup() {
	for _, name := range v.files {
		unix.Unlinkat(v.fd, name, 0)
	}
	for _, name := range v.dirs {
		unix.Unlinkat(v.fd, name, unix.AT_REMOVEDIR)
	}
}
func (v *volume) write(name string, b []byte, uid int, chown func(int, int, int) error) error {
	fd, e := unix.Openat(v.fd, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if e != nil {
		return e
	}
	v.files = append(v.files, name)
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	if n, err := f.Write(b); err != nil || n != len(b) {
		return ErrInitialization
	}
	if e = f.Chmod(0600); e != nil {
		return e
	}
	if e = chown(fd, uid, uid); e != nil {
		return e
	}
	return f.Sync()
}
func initialize(ctx context.Context, configPath, databasePath string, port int, chown func(int, int, int) error) (err error) {
	if ctx == nil || ctx.Err() != nil || port < 1 || port > 65535 || configPath == databasePath {
		return ErrInitialization
	}
	cv, e := openVolume(configPath)
	if e != nil {
		return e
	}
	defer unix.Close(cv.fd)
	dv, e := openVolume(databasePath)
	if e != nil {
		return e
	}
	defer unix.Close(dv.fd)
	var cs, ds unix.Stat_t
	if unix.Fstat(cv.fd, &cs) != nil || unix.Fstat(dv.fd, &ds) != nil || cs.Dev == ds.Dev && cs.Ino == ds.Ino || cs.Uid != uint32(os.Geteuid()) || ds.Uid != uint32(os.Geteuid()) {
		return ErrInitialization
	}
	success := false
	defer func() {
		if !success {
			// CAP_CHOWN lets root regain its still-open owned roots after a late
			// fsync failure, before removing only this invocation's entries.
			_ = chown(cv.fd, int(cs.Uid), int(cs.Gid))
			_ = chown(dv.fd, int(ds.Uid), int(ds.Gid))
			cv.cleanup()
			dv.cleanup()
			_ = unix.Fchmod(cv.fd, uint32(cs.Mode)&0777)
			_ = unix.Fchmod(dv.fd, uint32(ds.Mode)&0777)
			err = ErrInitialization
		}
	}()
	passwordBytes := make([]byte, 32)
	if _, e = rand.Read(passwordBytes); e != nil {
		return e
	}
	password := base64.RawURLEncoding.EncodeToString(passwordBytes)
	clear(passwordBytes)
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return e
	}
	certPEM, e := localhostCertificate(key, time.Now().UTC())
	if e != nil {
		return e
	}
	keyDER, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		return e
	}
	defer clear(keyDER)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	defer clear(keyPEM)
	caCert, caKey, e := nodepki.GenerateCA()
	if e != nil {
		return e
	}
	defer clear(caKey)
	executionKey, e := executiongrant.GenerateKey()
	if e != nil {
		return e
	}
	defer clear(executionKey)
	cfg := config.Config{NodeCACertFile: "/run/shapebox/node-ca.crt", NodeCAKeyFile: "/run/shapebox/node-ca.key", ExecutionSigningKeyFile: "/run/shapebox/execution.key", Listen: "0.0.0.0:8443", ExternalOrigin: "https://localhost:" + strconv.Itoa(port), DatabaseURLFile: "/run/shapebox/database-url", TLSCertFile: "/run/shapebox/tls.crt", TLSKeyFile: "/run/shapebox/tls.key"}
	if e = cfg.Validate(); e != nil {
		return e
	}
	raw, e := json.Marshal(cfg)
	if e != nil {
		return e
	}
	dsn := url.URL{Scheme: "postgres", User: url.UserPassword("shapebox", password), Host: "postgres:5432", Path: "/shapebox", RawQuery: "sslmode=disable"}
	for _, item := range []struct {
		name string
		b    []byte
	}{{"config.json", append(raw, '\n')}, {"database-url", []byte(dsn.String() + "\n")}, {"tls.crt", certPEM}, {"tls.key", keyPEM}, {"node-ca.crt", caCert}, {"node-ca.key", caKey}, {"execution.key", executionKey}} {
		if e = ctx.Err(); e != nil {
			return e
		}
		if e = cv.write(item.name, item.b, UID, chown); e != nil {
			return e
		}
	}
	if e = dv.write("password", []byte(password), 0, chown); e != nil {
		return e
	}
	if e = unix.Mkdirat(cv.fd, "bootstrap", 0700); e != nil {
		return e
	}
	cv.dirs = append(cv.dirs, "bootstrap")
	child, e := unix.Openat(cv.fd, "bootstrap", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	e = unix.Fchmod(child, 0700)
	if e == nil {
		e = chown(child, UID, UID)
	}
	if e == nil {
		e = unix.Fsync(child)
	}
	unix.Close(child)
	if e != nil {
		return e
	}
	// This non-secret marker is the final file. The roots are handed to their
	// owners only after all content is complete; no later path creation is needed.
	if e = cv.write("initialized.json", []byte(initializedMarker), UID, chown); e != nil {
		return e
	}
	if e = ctx.Err(); e != nil {
		return e
	}
	for _, v := range []*volume{cv, dv} {
		if e = unix.Fchmod(v.fd, 0700); e != nil {
			return e
		}
	}
	// Ownership transfer and directory sync can outlast the initialization
	// deadline. Keep failure cleanup armed through the last sync.
	if ctx.Err() != nil || chown(dv.fd, 0, 0) != nil {
		return ErrInitialization
	}
	if ctx.Err() != nil || chown(cv.fd, UID, UID) != nil {
		return ErrInitialization
	}
	for _, v := range []*volume{dv, cv} {
		if ctx.Err() != nil || unix.Fsync(v.fd) != nil {
			return ErrInitialization
		}
	}
	if e = ctx.Err(); e != nil {
		return e
	}
	success = true
	return nil
}

const initializedMarker = "{\"format\":1,\"scope\":\"local-development\"}\n"

func localhostCertificate(key *ecdsa.PrivateKey, now time.Time) ([]byte, error) {
	serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if e != nil {
		return nil, e
	}
	cert := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "Shapebox local development"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(30 * 24 * time.Hour), DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	der, e := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if e != nil {
		return nil, e
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}
