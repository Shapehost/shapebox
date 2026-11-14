package release

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// openAbsolute walks every component without following symlinks. Protected
// ancestry additionally excludes directories writable by other users.
func openAbsolute(path string, flags int, protected bool) (int, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return -1, ErrInvalid
	}
	fd, e := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		return -1, e
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for i, p := range parts {
		if p == "" {
			unix.Close(fd)
			return -1, ErrInvalid
		}
		f := unix.O_RDONLY | unix.O_DIRECTORY
		if i == len(parts)-1 {
			f = flags
		}
		next, e := unix.Openat(fd, p, f|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		unix.Close(fd)
		if e != nil {
			return -1, e
		}
		fd = next
		if protected {
			var st unix.Stat_t
			if unix.Fstat(fd, &st) != nil || st.Uid != 0 && st.Uid != uint32(os.Geteuid()) || st.Mode&0022 != 0 {
				unix.Close(fd)
				return -1, ErrInvalid
			}
		}
	}
	return fd, nil
}
func openRegular(path string, max int64) (*os.File, error) {
	fd, e := openAbsolute(path, unix.O_RDONLY|unix.O_NONBLOCK, false)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), path)
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() < 0 || st.Size() > max {
		f.Close()
		return nil, ErrInvalid
	}
	return f, nil
}
func readBounded(path string, max int64) ([]byte, error) {
	f, e := openRegular(path, max)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || int64(len(b)) > max {
		return nil, ErrInvalid
	}
	return b, nil
}
func readKey(path string, secret bool) ([]byte, error) {
	f, e := openRegular(path, 16<<10)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(int(f.Fd()), &st) != nil || st.Nlink != 1 || st.Uid != 0 && st.Uid != uint32(os.Geteuid()) || st.Mode&0022 != 0 {
		return nil, ErrInvalid
	}
	if secret && (st.Mode&07777 != 0600 || st.Uid != uint32(os.Geteuid())) {
		return nil, ErrInvalid
	}
	b, e := io.ReadAll(io.LimitReader(f, 16<<10+1))
	if e != nil || len(b) > 16<<10 {
		return nil, ErrInvalid
	}
	return b, nil
}
func ReadSigningKey(path string) (ed25519.PrivateKey, error) {
	b, e := readKey(path, true)
	if e != nil {
		return nil, e
	}
	defer clear(b)
	block, rest := pem.Decode(b)
	if block == nil || block.Type != "PRIVATE KEY" || len(block.Headers) != 0 || len(strings.TrimSpace(string(rest))) != 0 {
		return nil, ErrInvalid
	}
	defer clear(block.Bytes)
	v, e := x509.ParsePKCS8PrivateKey(block.Bytes)
	if e != nil {
		return nil, ErrInvalid
	}
	key, ok := v.(ed25519.PrivateKey)
	if !ok {
		return nil, ErrInvalid
	}
	return key, nil
}
func ReadTrustedKey(path string) (ed25519.PublicKey, error) {
	b, e := readKey(path, false)
	if e != nil {
		return nil, e
	}
	block, rest := pem.Decode(b)
	if block == nil || block.Type != "PUBLIC KEY" || len(block.Headers) != 0 || len(strings.TrimSpace(string(rest))) != 0 {
		return nil, ErrInvalid
	}
	v, e := x509.ParsePKIXPublicKey(block.Bytes)
	if e != nil {
		return nil, ErrInvalid
	}
	key, ok := v.(ed25519.PublicKey)
	if !ok {
		return nil, ErrInvalid
	}
	return key, nil
}
