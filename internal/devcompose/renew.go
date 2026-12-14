package devcompose

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

var errRenewal = errors.New("development certificate renewal failed")

// RenewTLS replaces just the development certificate. Keeping the key allows
// a single atomic rename even if the control plane reads the pair mid-renewal.
func RenewTLS(ctx context.Context) error {
	if os.Geteuid() != UID {
		return errRenewal
	}
	return renewTLS(ctx, ConfigRoot, time.Now().UTC())
}

func readPrivate(fd int, name string) ([]byte, error) {
	child, err := unix.Openat(fd, name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, errRenewal
	}
	f := os.NewFile(uintptr(child), name)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(child, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG ||
		st.Mode&07777 != 0600 || st.Uid != uint32(os.Geteuid()) ||
		st.Nlink != 1 || st.Size <= 0 || st.Size > 16384 {
		return nil, errRenewal
	}
	b, err := io.ReadAll(io.LimitReader(f, st.Size+1))
	if err != nil || int64(len(b)) != st.Size {
		return nil, errRenewal
	}
	return b, nil
}

func renewTLS(ctx context.Context, path string, now time.Time) error {
	if ctx == nil || ctx.Err() != nil {
		return errRenewal
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return errRenewal
	}
	defer unix.Close(fd)
	var root unix.Stat_t
	if unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil || unix.Fstat(fd, &root) != nil ||
		root.Uid != uint32(os.Geteuid()) || root.Mode&07777 != 0700 {
		return errRenewal
	}
	marker, err := readPrivate(fd, "initialized.json")
	if err != nil || string(marker) != initializedMarker {
		return errRenewal
	}
	cert, err := readPrivate(fd, "tls.crt")
	if err != nil {
		return errRenewal
	}
	secret, err := readPrivate(fd, "tls.key")
	if err != nil {
		return errRenewal
	}
	defer clear(secret)
	pair, err := tls.X509KeyPair(cert, secret)
	if err != nil || len(pair.Certificate) != 1 {
		return errRenewal
	}
	key, ok := pair.PrivateKey.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return errRenewal
	}
	// An expired development leaf is a valid renewal input.
	old, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || old.IsCA || old.Subject.CommonName != "Shapebox local development" ||
		len(old.DNSNames) != 1 || old.DNSNames[0] != "localhost" || len(old.IPAddresses) != 2 ||
		old.VerifyHostname("127.0.0.1") != nil || old.VerifyHostname("::1") != nil ||
		old.CheckSignature(old.SignatureAlgorithm, old.RawTBSCertificate, old.Signature) != nil {
		return errRenewal
	}
	leaf, err := localhostCertificate(key, now)
	if err != nil {
		return errRenewal
	}
	tmp := ".renew-" + rand.Text()
	v := volume{fd: fd}
	// The unprivileged process already owns the new file.
	err = v.write(tmp, leaf, os.Geteuid(), func(int, int, int) error { return nil })
	if err != nil || ctx.Err() != nil || unix.Renameat(fd, tmp, fd, "tls.crt") != nil {
		v.cleanup()
		return errRenewal
	}
	if unix.Fsync(fd) != nil {
		return errRenewal
	}
	return nil
}
